// Package resumable implements a local, bounded tus-style upload state store.
// Not an HTTP handler: the caller must authorize every request and supply a
// verified, exclusively managed anchored root. Only a single Store/writer may
// manage a staging directory; no routes may expose its reserved name or aliases.
package resumable

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

const StageName = ".mounvix-upload-staging"
const maxMetadata = 4096

var (
	ErrInvalid    = errors.New("invalid upload request")
	ErrNotFound   = errors.New("upload not found")
	ErrExpired    = errors.New("upload expired")
	ErrOffset     = errors.New("upload offset mismatch")
	ErrChecksum   = errors.New("upload checksum mismatch")
	ErrQuota      = errors.New("upload quota exceeded")
	ErrCollision  = errors.New("destination already exists")
	ErrBusy       = errors.New("upload store busy")
	ErrCorrupt    = errors.New("upload staging state invalid")
	ErrIncomplete = errors.New("upload incomplete")
)

type Limits struct {
	MaxUploads            int
	MaxOwnerUploads       int
	MaxFileBytes          int64
	MaxChunkBytes         int64
	MaxReservedBytes      int64
	MaxOwnerReservedBytes int64
	TTL                   time.Duration
}

type State struct {
	ID                  string
	Owner               string
	Name                string
	Length              int64
	Offset              int64
	Expires             time.Time
	ExpectedSHA256      string
	Metadata            string `json:",omitempty"`
	Published           bool
	PublishIntentSHA256 string `json:",omitempty"`
	SHA256              string
	Completion          CompletionStamp `json:",omitzero"`
}

type Checksum struct {
	Algorithm string
	Sum       []byte
}

type Store struct {
	// A failed stamped metadata save may have renamed before failed fsync.
	// Never emit a completion proof from this handle until reopened.
	completionUncertain bool
	root                uploadFS
	reserve             func(int64) error
	limits              Limits
	now                 func() time.Time
	mu                  sync.Mutex
}

// Open creates only the private staging directory (if absent). Root ownership
// stays with the caller. The caller must enforce mount identity, disk reserve,
// external writer isolation and process exclusivity before using this store.
// No background worker or unbounded scan is started.
func Open(root *os.Root, limits Limits, now func() time.Time) (*Store, error) {
	if root == nil {
		return nil, ErrInvalid
	}
	return openFS(root, limits, now, nil)
}

type uploadFS interface {
	Mkdir(string, os.FileMode) error
	Lstat(string) (os.FileInfo, error)
	Open(string) (*os.File, error)
	OpenFile(string, int, os.FileMode) (*os.File, error)
	Remove(string) error
	Rename(string, string) error
	Link(string, string) error
}

func openFS(root uploadFS, limits Limits, now func() time.Time, reserve func(int64) error) (*Store, error) {
	if root == nil || limits.MaxUploads <= 0 || limits.MaxUploads > 4096 ||
		limits.MaxOwnerUploads <= 0 || limits.MaxOwnerUploads > limits.MaxUploads ||
		limits.MaxFileBytes < 0 || limits.MaxChunkBytes <= 0 || limits.MaxChunkBytes > 8<<20 ||
		limits.MaxReservedBytes <= 0 || limits.MaxOwnerReservedBytes <= 0 ||
		limits.MaxOwnerReservedBytes > limits.MaxReservedBytes ||
		limits.TTL <= 0 || limits.TTL > 30*24*time.Hour {
		return nil, ErrInvalid
	}
	if now == nil {
		now = time.Now
	}
	if err := root.Mkdir(StageName, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	} else if err == nil {
		if err = syncDir(root, "."); err != nil {
			return nil, err
		}
	}
	info, err := root.Lstat(StageName)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrCorrupt
	}
	s := &Store{root: root, limits: limits, now: now, reserve: reserve}
	if _, err = s.states(); err != nil {
		return nil, err
	}
	return s, nil
}

func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && strings.ToLower(s) == s
}
func validOwner(s string) bool {
	return len(s) > 0 && len(s) <= 128 && !strings.ContainsAny(s, "\x00\r\n")
}
func validName(s string) bool {
	return len(s) > 0 && len(s) <= 255 && s != "." && s != ".." && !strings.HasPrefix(s, ".mounvix-") &&
		!strings.ContainsAny(s, "/\\:\x00\r\n") && path.Base(s) == s
}
func validDigest(s string) bool {
	if s == "" {
		return true
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func dir(id string) string  { return path.Join(StageName, id) }
func meta(id string) string { return path.Join(dir(id), "meta.json") }
func data(id string) string { return path.Join(dir(id), "data") }
func syncDir(root uploadFS, name string) error {
	f, e := root.Open(name)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func (s *Store) regular(name string) (os.FileInfo, error) {
	st, e := s.root.Lstat(name)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, ErrCorrupt
	}
	return st, nil
}

func (s *Store) openRegular(name string, flags int) (*os.File, error) {
	before, e := s.regular(name)
	if e != nil {
		return nil, e
	}
	f, e := s.root.OpenFile(name, flags, 0600)
	if e != nil {
		return nil, e
	}
	after, e := f.Stat()
	if e != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		f.Close()
		return nil, ErrCorrupt
	}
	return f, nil
}

// load recovers uncommitted trailing bytes left by a crash after data sync
// but before the atomic metadata update. A short file never gets padded.
func (s *Store) load(id string) (State, error) { return s.readState(id, true) }

// readState can inspect the committed state without performing private recovery.
func (s *Store) readState(id string, repair bool) (State, error) {
	var st State
	if !validID(id) {
		return st, ErrNotFound
	}
	d, e := s.root.Lstat(dir(id))
	if errors.Is(e, os.ErrNotExist) {
		return st, ErrNotFound
	}
	if e != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return st, ErrCorrupt
	}
	f, e := s.openRegular(meta(id), os.O_RDONLY)
	if e != nil {
		return st, ErrCorrupt
	}
	b, e := io.ReadAll(io.LimitReader(f, maxMetadata+1))
	f.Close()
	if e != nil || len(b) > maxMetadata || json.Unmarshal(b, &st) != nil || st.ID != id ||
		!validOwner(st.Owner) || !validName(st.Name) || !validDigest(st.ExpectedSHA256) || !validMetadataHeader(st.Metadata) ||
		st.Length < 0 || st.Length > s.limits.MaxFileBytes || st.Offset < 0 || st.Offset > st.Length ||
		st.Expires.IsZero() || !st.Completion.valid(st) || (!st.Published && st.SHA256 != "") ||
		(st.PublishIntentSHA256 != "" && (st.Offset != st.Length || !validDigest(st.PublishIntentSHA256) || (st.ExpectedSHA256 != "" && st.ExpectedSHA256 != st.PublishIntentSHA256) || (st.Published && st.SHA256 != st.PublishIntentSHA256))) ||
		(st.Published && (st.Offset != st.Length || st.SHA256 == "" || !validDigest(st.SHA256))) {
		return State{}, ErrCorrupt
	}
	pending := path.Join(dir(id), "meta.next")
	if _, e = s.root.Lstat(pending); e == nil {
		if _, e = s.regular(pending); e != nil {
			return State{}, ErrCorrupt
		}
		if repair {
			if e = s.root.Remove(pending); e != nil {
				return State{}, e
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return State{}, e
	}
	info, e := s.regular(data(id))
	if e == nil {
		if g, ok := s.root.(interface {
			ValidateDataLink(string, string, string, bool, bool) error
		}); ok {
			if ge := g.ValidateDataLink(data(id), st.Name, st.PublishIntentSHA256, st.Offset == st.Length, st.Published); ge != nil {
				return State{}, ErrCorrupt
			}
		}
	}
	if st.Published {
		if e == nil && repair {
			if e = s.root.Remove(data(id)); e != nil {
				return State{}, e
			}
			if e = syncDir(s.root, dir(id)); e != nil {
				return State{}, e
			}
		}
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return State{}, e
		}
		return st, nil
	}
	if e != nil || info.Size() < st.Offset || info.Size() > st.Length {
		return State{}, ErrCorrupt
	}
	if repair && info.Size() > st.Offset {
		f, e := s.openRegular(data(id), os.O_RDWR)
		if e != nil {
			return State{}, e
		}
		// A published hard link from an interrupted Finish cannot be corrupted by
		// recovery; Finish only links a completely committed offset.
		e = f.Truncate(st.Offset)
		if e == nil {
			e = f.Sync()
		}
		f.Close()
		if e != nil {
			return State{}, e
		}
	}
	return st, nil
}

func (s *Store) save(st State) error {
	if s.reserve != nil {
		if e := s.reserve(0); e != nil {
			return e
		}
	}
	b, e := json.Marshal(st)
	if e != nil || len(b) > maxMetadata {
		return ErrInvalid
	}
	next := path.Join(dir(st.ID), "meta.next")
	f, e := s.root.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		_ = s.root.Remove(next)
		return e
	}
	if e = s.root.Rename(next, meta(st.ID)); e != nil {
		_ = s.root.Remove(next)
		return e
	}
	return syncDir(s.root, dir(st.ID))
}

// states bounds directory enumeration by configured maximum. Unknown entries
// fail closed; an interrupted create is cleaned only if it has our exact
// temporary-name shape and only the known regular files.
func (s *Store) states() ([]State, error) {
	d, e := s.root.Open(StageName)
	if e != nil {
		return nil, e
	}
	entries, e := d.ReadDir(s.limits.MaxUploads + 2)
	d.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > s.limits.MaxUploads+1 {
		return nil, ErrCorrupt
	}
	out := make([]State, 0, len(entries))
	for _, entry := range entries {
		n := entry.Name()
		if strings.HasPrefix(n, ".new-") && validID(strings.TrimPrefix(n, ".new-")) {
			if e = s.cleanupDir(path.Join(StageName, n)); e != nil {
				return nil, e
			}
			continue
		}
		if !validID(n) || !entry.IsDir() {
			return nil, ErrCorrupt
		}
		st, e := s.load(n)
		if e != nil {
			return nil, e
		}
		out = append(out, st)
	}
	if len(out) > s.limits.MaxUploads {
		return nil, ErrCorrupt
	}
	return out, nil
}

func (s *Store) cleanupDir(d string) error {
	st, e := s.root.Lstat(d)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return ErrCorrupt
	}
	f, e := s.root.Open(d)
	if e != nil {
		return e
	}
	entries, e := f.ReadDir(4)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	if len(entries) > 3 {
		return ErrCorrupt
	}
	for _, entry := range entries {
		if entry.Name() != "data" && entry.Name() != "meta.json" && entry.Name() != "meta.next" {
			return ErrCorrupt
		}
		if _, e = s.regular(path.Join(d, entry.Name())); e != nil {
			return ErrCorrupt
		}
	}
	for _, entry := range entries {
		if e = s.root.Remove(path.Join(d, entry.Name())); e != nil {
			return e
		}
	}
	if e = s.root.Remove(d); e != nil {
		return e
	}
	return syncDir(s.root, StageName)
}

func (s *Store) lock() error {
	if !s.mu.TryLock() {
		return ErrBusy
	}
	return nil
}
func (s *Store) ownedRead(owner, id string) (State, error) {
	st, e := s.readState(id, false)
	if e != nil {
		return State{}, e
	}
	if st.Owner != owner {
		return State{}, ErrNotFound
	}
	if !s.now().Before(st.Expires) {
		return State{}, ErrExpired
	}
	return st, nil
}
func (s *Store) authorized(owner, id string) (State, error) {
	st, e := s.ownedRead(owner, id)
	if e != nil {
		return State{}, e
	}
	after, e := s.load(id)
	if e != nil {
		return State{}, e
	}
	if st != after {
		return State{}, ErrCorrupt
	}
	return after, nil
}

// Create reserves length (including empty files) until completion or expiry.
// Stage receipts also count against MaxUploads until explicit expiry cleanup.
func (s *Store) Create(owner, name string, length int64, expectedSHA256 string) (State, error) {
	return s.create(owner, name, length, expectedSHA256, "")
}

// create persists only a bounded, previously validated protocol metadata header.
func (s *Store) create(owner, name string, length int64, expectedSHA256, metadata string) (State, error) {
	if !validOwner(owner) || !validName(name) || length < 0 || length > s.limits.MaxFileBytes || !validDigest(expectedSHA256) || !validMetadataHeader(metadata) {
		return State{}, ErrInvalid
	}
	if e := s.lock(); e != nil {
		return State{}, e
	}
	defer s.mu.Unlock()
	states, e := s.states()
	if e != nil {
		return State{}, e
	}
	var total, owned int64
	var ownerCount int
	for _, st := range states {
		if st.Owner == owner {
			ownerCount++
		}
		if st.Published {
			continue
		}
		if st.Length > s.limits.MaxReservedBytes-total {
			return State{}, ErrCorrupt
		}
		total += st.Length
		if st.Owner == owner {
			if st.Length > s.limits.MaxOwnerReservedBytes-owned {
				return State{}, ErrCorrupt
			}
			owned += st.Length
		}
	}
	if len(states) >= s.limits.MaxUploads || ownerCount >= s.limits.MaxOwnerUploads ||
		length > s.limits.MaxReservedBytes-total || length > s.limits.MaxOwnerReservedBytes-owned {
		return State{}, ErrQuota
	}
	if _, e = s.root.Lstat(name); e == nil {
		return State{}, ErrCollision
	} else if !errors.Is(e, os.ErrNotExist) {
		return State{}, e
	}
	// Two active uploads may never reserve the same final leaf.
	for _, st := range states {
		if !st.Published && st.Name == name {
			return State{}, ErrCollision
		}
	}
	if s.reserve != nil {
		if e = s.reserve(length); e != nil {
			return State{}, e
		}
	}
	var raw [16]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return State{}, e
	}
	id := hex.EncodeToString(raw[:])
	temp := path.Join(StageName, ".new-"+id)
	if e = s.root.Mkdir(temp, 0700); e != nil {
		return State{}, e
	}
	committed := false
	defer func() {
		if !committed {
			_ = s.cleanupDir(temp)
		}
	}()
	st := State{ID: id, Owner: owner, Name: name, Length: length, Expires: s.now().UTC().Add(s.limits.TTL), ExpectedSHA256: expectedSHA256, Metadata: metadata}
	b, e := json.Marshal(st)
	if e != nil {
		return State{}, e
	}
	for _, f := range []struct {
		name string
		body []byte
	}{{"data", nil}, {"meta.json", b}} {
		h, e := s.root.OpenFile(path.Join(temp, f.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return State{}, e
		}
		_, e = h.Write(f.body)
		if e == nil {
			e = h.Sync()
		}
		ce := h.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			return State{}, e
		}
	}
	if e = syncDir(s.root, temp); e != nil {
		return State{}, e
	}
	if _, e = s.root.Lstat(dir(id)); !errors.Is(e, os.ErrNotExist) {
		return State{}, ErrCollision
	}
	if e = s.root.Rename(temp, dir(id)); e != nil {
		return State{}, e
	}
	committed = true
	if e = syncDir(s.root, StageName); e != nil {
		return State{}, e
	}
	return st, nil
}

// peek is the HTTP-safe metadata lookup: it never truncates an uncommitted
// tail or removes recovery aliases. Mutators recover after access admission.
func (s *Store) peek(owner, id string) (State, error) {
	if e := s.lock(); e != nil {
		return State{}, e
	}
	defer s.mu.Unlock()
	st, e := s.readState(id, false)
	if e != nil {
		return State{}, e
	}
	if st.Owner != owner {
		return State{}, ErrNotFound
	}
	if !s.now().Before(st.Expires) {
		return State{}, ErrExpired
	}
	return st, nil
}

func (s *Store) Head(owner, id string) (State, error) {
	if e := s.lock(); e != nil {
		return State{}, e
	}
	defer s.mu.Unlock()
	return s.authorized(owner, id)
}

// Append verifies a bounded chunk in memory before changing disk and only
// publishes the new offset after syncing data. Callers must bound body read
// deadlines; a blocked reader holds this exclusive store gate, other calls
// return ErrBusy rather than queueing goroutines or allocating buffers.
func (s *Store) Append(owner, id string, offset, length int64, r io.Reader, check *Checksum) (State, error) {
	if r == nil || length < 0 || length > s.limits.MaxChunkBytes || offset < 0 {
		return State{}, ErrInvalid
	}
	if e := s.lock(); e != nil {
		return State{}, e
	}
	defer s.mu.Unlock()
	st, e := s.authorized(owner, id)
	if e != nil {
		return State{}, e
	}
	if st.Published || offset != st.Offset {
		return st, ErrOffset
	}
	if length > st.Length-st.Offset {
		return st, ErrInvalid
	}
	b, e := readExactChunk(r, length)
	if e != nil {
		return st, e
	}
	if check != nil {
		var h hash.Hash
		switch check.Algorithm {
		case "sha1":
			h = sha1.New()
		case "sha256":
			h = sha256.New()
		default:
			return st, ErrInvalid
		}
		_, _ = h.Write(b)
		if subtle.ConstantTimeCompare(h.Sum(nil), check.Sum) != 1 {
			return st, ErrChecksum
		}
	}
	if length == 0 {
		return st, nil
	}
	if !s.now().Before(st.Expires) {
		return State{}, ErrExpired
	}
	if s.reserve != nil {
		if e = s.reserve(length); e != nil {
			return st, e
		}
	}
	f, e := s.openRegular(data(id), os.O_RDWR)
	if e != nil {
		return st, e
	}
	n, e := f.WriteAt(b, offset)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	f.Close()
	// On error leave metadata untouched; load truncates an uncommitted tail.
	if e != nil {
		return st, e
	}
	st.Offset += length
	if e = s.save(st); e != nil {
		return State{}, e
	}
	return st, nil
}

// readExactChunk allocates one operation-local bounded buffer, rather than a
// growing io.ReadAll buffer. The extra byte is the overlength sentinel. No
// pool, retained memory, or cross-request reuse. Caller already holds the
// exclusive Store lock and has validated the configured chunk bound.
func readExactChunk(r io.Reader, length int64) ([]byte, error) {
	if r == nil || length < 0 || length > 8<<20 {
		return nil, ErrInvalid
	}
	b := make([]byte, int(length)+1)
	n, empty := 0, 0
	for n < len(b) {
		got, err := r.Read(b[n:])
		if got < 0 || got > len(b)-n {
			return nil, ErrInvalid
		}
		n += got
		// Preserve underlying non-EOF errors even when the declared length
		// has arrived (e.g. socket deadline or explicit unexpected EOF).
		if err != nil {
			if err != io.EOF {
				return nil, err
			}
			break
		}
		if got == 0 {
			empty++
			if empty >= 100 {
				return nil, io.ErrNoProgress
			}
		} else {
			empty = 0
		}
	}
	if int64(n) != length {
		return nil, ErrInvalid
	}
	return b[:n], nil
}

// Finish verifies exact completed content with bounded streaming SHA256,
// then uses a same-filesystem no-replace hard link as an atomic publication.
// The private alias is removed only after a durable published receipt.
// A retry after a crash between link and receipt recognizes the same inode.
// This is not a deduplication scheme; no staged writes are possible after
// Length bytes have been committed, and the final leaf must not be modified
// externally while Finish is pending. A context can cancel hash verification.
func (s *Store) Finish(ctx context.Context, owner, id string) (State, error) {
	return s.finish(ctx, owner, id, nil)
}

// finish obtains current publication authorization only after hashing. For a
// guarded backend, an explicit stable grant is mandatory. The caller must
// hold it through the link, durable receipt, and staging alias reconciliation.
func (s *Store) finish(ctx context.Context, owner, id string, acquire func(State) (func(), error)) (State, error) {
	return s.finishWithCompletion(ctx, owner, id, acquire, nil)
}

func (s *Store) finishWithCompletion(ctx context.Context, owner, id string, acquire func(State) (func(), error), completionScope func(State) (CompletionScope, error)) (State, error) {
	if completionScope != nil && acquire == nil {
		return State{}, ErrForbidden
	}
	if _, ok := s.root.(interface {
		LinkVerified(string, string, *os.File) error
	}); ok && acquire == nil {
		return State{}, ErrForbidden
	}
	if ctx == nil {
		return State{}, ErrInvalid
	}
	if e := s.lock(); e != nil {
		return State{}, e
	}
	defer s.mu.Unlock()
	st, e := s.ownedRead(owner, id)
	if e != nil {
		return State{}, e
	}
	if st.Published {
		return st, nil
	}
	if st.Offset != st.Length {
		return st, ErrIncomplete
	}
	f, e := s.openRegular(data(id), os.O_RDONLY)
	if e != nil {
		return st, e
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 32<<10)
	var total int64
	for {
		if e = ctx.Err(); e != nil {
			return st, e
		}
		n, re := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > st.Length {
				return st, ErrCorrupt
			}
			_, _ = h.Write(buf[:n])
		}
		if errors.Is(re, io.EOF) {
			break
		}
		if re != nil {
			return st, re
		}
	}
	if total != st.Length {
		return st, ErrCorrupt
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if st.ExpectedSHA256 != "" && st.ExpectedSHA256 != digest {
		return st, ErrChecksum
	}
	if !s.now().Before(st.Expires) {
		return State{}, ErrExpired
	}
	if e = ctx.Err(); e != nil {
		return st, e
	}
	if st.PublishIntentSHA256 != "" && st.PublishIntentSHA256 != digest {
		return st, ErrCorrupt
	}
	if acquire != nil {
		release, err := acquire(st)
		if err != nil {
			return st, err
		}
		if release == nil {
			return st, ErrForbidden
		}
		defer release()
	}
	if ctx.Err() != nil {
		return st, ctx.Err()
	}
	if !s.now().Before(st.Expires) {
		return State{}, ErrExpired
	}
	// Capture the trusted root revision while the actual late publication grant is held.
	var scope CompletionScope
	if completionScope != nil {
		scope, e = completionScope(st)
		if e != nil {
			return st, e
		}
		if !scope.valid() {
			return st, ErrForbidden
		}
		// Verify the largest possible timestamp encoding fits before linking.
		candidate := st
		candidate.Published = true
		candidate.SHA256 = digest
		candidate.PublishIntentSHA256 = digest
		candidate.Completion = CompletionStamp{Scope: scope, CompletedAt: time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)}
		b, err := json.Marshal(candidate)
		if err != nil || len(b) > maxMetadata {
			return st, ErrInvalid
		}
	}
	// Only an authorized mutation may discard an interrupted private metadata
	// temp. Recheck that the committed record still matches the hashed state.
	fresh, err := s.authorized(owner, id)
	if err != nil {
		return st, err
	}
	if fresh != st {
		return State{}, ErrCorrupt
	}
	// Persist the exact completed hash BEFORE linking. An unexpected extra hard
	// link without this durable intent is not a trusted recovery receipt.
	if st.PublishIntentSHA256 == "" {
		st.PublishIntentSHA256 = digest
		if e = s.save(st); e != nil {
			return st, e
		}
	}
	if e = ctx.Err(); e != nil {
		return st, e
	}
	// The durable intent's admission and sync can cross the transfer TTL.
	// Keep an expired intent private; never attempt a new public link after
	// the last expiry check fails. The check is not atomic with the syscall.
	if !s.now().Before(st.Expires) {
		return State{}, ErrExpired
	}
	if guarded, ok := s.root.(interface {
		LinkVerified(string, string, *os.File) error
	}); ok {
		e = guarded.LinkVerified(data(id), st.Name, f)
	} else {
		e = s.root.Link(data(id), st.Name)
	}
	if e != nil {
		if !errors.Is(e, os.ErrExist) {
			return st, e
		}
		a, ae := s.regular(data(id))
		b, be := s.regular(st.Name)
		if ae != nil || be != nil || !os.SameFile(a, b) {
			return st, ErrCollision
		}
	}
	if e = syncDir(s.root, "."); e != nil {
		return st, e
	}
	st.Published = true
	st.SHA256 = digest
	// This is the first authoritative committed-receipt timestamp, not the
	// possible earlier link time after crash recovery or an HTTP response.
	if completionScope != nil {
		completed := s.now().UTC()
		if !completed.IsZero() && completed.Before(st.Expires) {
			st.Completion = CompletionStamp{Scope: scope, CompletedAt: completed}
		}
	}
	if e = s.save(st); e != nil {
		if st.Completion != (CompletionStamp{}) {
			s.completionUncertain = true
		}
		return State{}, e
	}
	if e = s.root.Remove(data(id)); e != nil {
		return State{}, e
	}
	if e = syncDir(s.root, dir(id)); e != nil {
		return State{}, e
	}
	return st, nil
}

// retire moves an active record or receipt out of the visible ID namespace
// first. A crash during cleanup leaves only our recognized private scratch,
// recoverable without interpreting a missing metadata file as an active upload.
func (s *Store) retire(st State) error {
	temp := path.Join(StageName, ".new-"+st.ID)
	if _, e := s.root.Lstat(temp); !errors.Is(e, os.ErrNotExist) {
		return ErrCorrupt
	}
	if e := s.root.Rename(dir(st.ID), temp); e != nil {
		return e
	}
	if e := syncDir(s.root, StageName); e != nil {
		return e
	}
	return s.cleanupDir(temp)
}

// Cancel explicitly terminates an owned, unpublished transfer. If an
// interrupted Finish already linked the public destination, cancellation
// fails and the caller must reconcile Finish. A public file is never removed.
func (s *Store) Cancel(owner, id string) error {
	if e := s.lock(); e != nil {
		return e
	}
	defer s.mu.Unlock()
	st, e := s.authorized(owner, id)
	if e != nil {
		return e
	}
	if st.Published {
		return ErrCollision
	}
	staged, e := s.regular(data(id))
	if e != nil {
		return e
	}
	destination, e := s.root.Lstat(st.Name)
	if e == nil && os.SameFile(staged, destination) {
		return ErrCollision
	}
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return s.retire(st)
}

// SweepExpired only removes known private stage records; it never removes a
// published destination. The caller chooses when to run it and records errors.
func (s *Store) SweepExpired() (int, error) {
	if e := s.lock(); e != nil {
		return 0, e
	}
	defer s.mu.Unlock()
	states, e := s.states()
	if e != nil {
		return 0, e
	}
	n := 0
	for _, st := range states {
		if s.now().Before(st.Expires) {
			continue
		}
		if e = s.retire(st); e != nil {
			return n, fmt.Errorf("expire staging: %w", e)
		}
		n++
	}
	return n, nil
}
