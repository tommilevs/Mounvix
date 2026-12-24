// Package trash provides an opt-in recoverable regular-file trash store.
// Only an authorized, verified, exclusive local volume may be supplied. The
// caller owns the os.Root and MUST prevent access to private staging aliases
// and coordinate external writers. No production routes or permanent-delete
// operation exist here. Directory trees and hardlinks deliberately fail closed.
package trash

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const StageName = ".mounvix-trash"
const MarkerName = ".mounvix-volume-id"
const maxRecordBytes = 4096

var (
	ErrInvalid         = errors.New("invalid trash request")
	ErrUnavailable     = errors.New("trash volume unavailable")
	ErrForbidden       = errors.New("trash access forbidden")
	ErrNotFound        = errors.New("trash record not found")
	ErrCollision       = errors.New("trash destination exists")
	ErrBusy            = errors.New("trash store busy")
	ErrCorrupt         = errors.New("trash state invalid")
	ErrQuota           = errors.New("trash quota exceeded")
	ErrUnsupportedFile = errors.New("unsupported trash file type or alias")
	ErrPending         = errors.New("trash operation pending reconciliation")
)

type Operation string

const (
	OpInitialize Operation = "initialize"
	OpMove       Operation = "move"
	OpRestore    Operation = "restore"
	OpInspect    Operation = "inspect"
	OpPlan       Operation = "plan"
)

type Access struct {
	Operation   Operation
	Owner       string
	ID          string
	Original    string
	Destination string
	Size        int64
}
type Limits struct {
	// ScanLimit is the absolute bounded record count; MaxEntries is the policy
	// budget, permitting dry-run pressure reports if policy was reduced.
	ScanLimit  int
	MaxEntries int
	MaxBytes   int64
	Retention  time.Duration
}
type Options struct {
	Limits Limits
	Now    func() time.Time
	// VerifyMount must prove current configured UUID/marker against the anchored
	// root. It must not infer mounted storage from ordinary path existence.
	VerifyMount func(context.Context, *os.Root) error
	// Authorize evaluates the exact owner and both original/destination scopes.
	Authorize func(context.Context, Access) error
	// MutationGrant establishes stable current owner and exact original/destination ACL.
	// Required for guarded stores; held from intent through namespace move/receipt.
	MutationGrant func(context.Context, Access) (func(), error)
}
type Phase string

const (
	Moving    Phase = "moving"
	Trashed   Phase = "trashed"
	Restoring Phase = "restoring"
	Restored  Phase = "restored"
)

type identity struct {
	Dev, Ino, Links uint64
	UID, GID        uint32
}
type stamp struct {
	Ino      uint64
	Size     int64
	Mode     uint32
	UID, GID uint32
	MtimeNS  int64
}
type Record struct {
	ID          string
	Owner       string
	Original    string
	Destination string
	Phase       Phase
	Size        int64
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RestoredAt  time.Time
	// The persisted inode stamp is stable across a verified remount. Current
	// device numbers are checked against the pinned root, not persisted as
	// physical identity (USB device numbers can change across remount).
	Stamp stamp
}
type Store struct {
	root                            trashFS
	verify                          func(context.Context) error
	reserve                         func() error
	opts                            Options
	activeGrant                     *Access
	mu                              sync.Mutex
	rootInfo, markerInfo, stageInfo os.FileInfo
	dev                             uint64
}

func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && strings.ToLower(s) == s
}
func validText(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func validName(s string) bool {
	return validText(s, 255) && s != "." && s != ".." && s != StageName && s != MarkerName &&
		s != ".mounvix-upload-staging" && !strings.HasPrefix(s, ".mounvix-") &&
		!strings.ContainsAny(s, "/\\:\x00") && path.Base(s) == s
}
func validLimits(l Limits) bool {
	return l.ScanLimit > 0 && l.ScanLimit <= 4096 && l.MaxEntries > 0 && l.MaxEntries <= l.ScanLimit &&
		l.MaxBytes > 0 && l.Retention > 0 && l.Retention <= 365*24*time.Hour
}
func entry(id string) string   { return path.Join(StageName, id) }
func meta(id string) string    { return path.Join(entry(id), "record.json") }
func payload(id string) string { return path.Join(entry(id), "payload") }
func sourceStamp(info os.FileInfo) (stamp, error) {
	if info == nil || !info.Mode().IsRegular() {
		return stamp{}, ErrUnsupportedFile
	}
	id, e := getIdentity(info)
	if e != nil || id.Links != 1 {
		return stamp{}, ErrUnsupportedFile
	}
	return stamp{Ino: id.Ino, Size: info.Size(), Mode: uint32(info.Mode()), UID: id.UID, GID: id.GID, MtimeNS: info.ModTime().UnixNano()}, nil
}
func deviceMatches(info os.FileInfo, dev uint64) bool {
	id, e := getIdentity(info)
	return e == nil && id.Dev == dev
}
func syncDir(root trashFS, name string) error {
	f, e := root.Open(name)
	if e != nil {
		return ErrUnavailable
	}
	defer f.Close()
	if e = f.Sync(); e != nil {
		return ErrUnavailable
	}
	return nil
}

// Open creates only the private store directory, after mount verification and
// explicit initialization authorization. No automatic expiry or user data
// deletion is performed. Unsupported platform fails before touching storage.
func Open(ctx context.Context, root *os.Root, opts Options) (*Store, error) {
	if root == nil || opts.VerifyMount == nil {
		return nil, ErrInvalid
	}
	return openFS(ctx, root, opts, func(c context.Context) error { return opts.VerifyMount(c, root) }, nil)
}

type trashFS interface {
	Stat(string) (os.FileInfo, error)
	Lstat(string) (os.FileInfo, error)
	Mkdir(string, os.FileMode) error
	Open(string) (*os.File, error)
	OpenFile(string, int, os.FileMode) (*os.File, error)
	Remove(string) error
	Rename(string, string) error
}

func openFS(ctx context.Context, root trashFS, opts Options, verify func(context.Context) error, reserve func() error) (*Store, error) {
	if !platformSupported() {
		return nil, ErrUnavailable
	}
	if ctx == nil || root == nil || verify == nil || opts.Authorize == nil || !validLimits(opts.Limits) {
		return nil, ErrInvalid
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if ctx.Err() != nil || verify(ctx) != nil {
		return nil, ErrUnavailable
	}
	if e := opts.Authorize(ctx, Access{Operation: OpInitialize}); e != nil {
		return nil, ErrForbidden
	}
	ri, e := root.Stat(".")
	if e != nil || !ri.IsDir() {
		return nil, ErrUnavailable
	}
	id, e := getIdentity(ri)
	if e != nil {
		return nil, ErrUnavailable
	}
	mi, e := root.Lstat(MarkerName)
	if e != nil || !mi.Mode().IsRegular() || !deviceMatches(mi, id.Dev) {
		return nil, ErrUnavailable
	}
	if e = root.Mkdir(StageName, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return nil, ErrUnavailable
	} else if e == nil {
		if e = syncDir(root, "."); e != nil {
			return nil, e
		}
	}
	si, e := root.Lstat(StageName)
	if e != nil || !si.IsDir() || si.Mode().Perm()&0077 != 0 || !deviceMatches(si, id.Dev) {
		return nil, ErrUnavailable
	}
	return &Store{root: root, opts: opts, rootInfo: ri, markerInfo: mi, stageInfo: si, dev: id.Dev, verify: verify, reserve: reserve}, nil
}

func (s *Store) guardStorage(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || s.verify(ctx) != nil {
		return ErrUnavailable
	}
	ri, e := s.root.Stat(".")
	if e != nil || !os.SameFile(ri, s.rootInfo) || !deviceMatches(ri, s.dev) {
		return ErrUnavailable
	}
	mi, e := s.root.Lstat(MarkerName)
	if e != nil || !mi.Mode().IsRegular() || !os.SameFile(mi, s.markerInfo) || !deviceMatches(mi, s.dev) {
		return ErrUnavailable
	}
	si, e := s.root.Lstat(StageName)
	if e != nil || !si.IsDir() || si.Mode().Perm()&0077 != 0 || !os.SameFile(si, s.stageInfo) || !deviceMatches(si, s.dev) {
		return ErrUnavailable
	}
	return nil
}
func (s *Store) guard(ctx context.Context, a Access) error {
	if e := s.guardStorage(ctx); e != nil {
		return e
	}
	if s.activeGrant != nil {
		if *s.activeGrant != a {
			return ErrForbidden
		}
		return nil
	}
	if e := s.opts.Authorize(ctx, a); e != nil {
		return ErrForbidden
	}
	return nil
}

// All callers hold Store.mu. A nested movePending/restorePending may reuse
// only the exact same stable grant, avoiding recursive ACL-lock acquisition.
func (s *Store) ensureGrant(ctx context.Context, a Access) (func(), error) {
	if s.opts.MutationGrant == nil {
		return func() {}, nil
	}
	if s.activeGrant != nil {
		if *s.activeGrant != a {
			return nil, ErrForbidden
		}
		return func() {}, nil
	}
	if e := s.guard(ctx, a); e != nil {
		return nil, e
	}
	release, e := s.opts.MutationGrant(ctx, a)
	if e != nil || release == nil {
		if release != nil {
			release()
		}
		return nil, ErrForbidden
	}
	s.activeGrant = &a
	done := func() { s.activeGrant = nil; release() }
	if e = s.guardStorage(ctx); e != nil {
		done()
		return nil, e
	}
	return done, nil
}
func (s *Store) lock() error {
	if !s.mu.TryLock() {
		return ErrBusy
	}
	return nil
}
func (s *Store) release()                          { s.mu.Unlock() }
func rootAccess(op Operation, owner string) Access { return Access{Operation: op, Owner: owner} }
func recordAccess(op Operation, r Record) Access {
	return Access{Operation: op, Owner: r.Owner, ID: r.ID, Original: r.Original, Destination: r.Destination, Size: r.Size}
}

func (s *Store) dirFD(name string) (*os.File, error) {
	before, e := s.root.Lstat(name)
	if e != nil || !before.IsDir() || !deviceMatches(before, s.dev) {
		return nil, ErrCorrupt
	}
	f, e := s.root.Open(name)
	if e != nil {
		return nil, ErrUnavailable
	}
	after, e := f.Stat()
	if e != nil || !after.IsDir() || !os.SameFile(before, after) || !deviceMatches(after, s.dev) {
		f.Close()
		return nil, ErrCorrupt
	}
	return f, nil
}
func (s *Store) regular(name string) (os.FileInfo, error) {
	info, e := s.root.Lstat(name)
	if errors.Is(e, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if e != nil {
		return nil, ErrUnavailable
	}
	if !deviceMatches(info, s.dev) || os.SameFile(info, s.markerInfo) {
		return nil, ErrUnsupportedFile
	}
	if _, e = sourceStamp(info); e != nil {
		return nil, e
	}
	return info, nil
}
func (s *Store) actual(name string) (stamp, bool, error) {
	info, e := s.regular(name)
	if errors.Is(e, ErrNotFound) {
		return stamp{}, false, nil
	}
	if e != nil {
		return stamp{}, false, e
	}
	st, e := sourceStamp(info)
	return st, true, e
}
func (s *Store) openRegular(name string) (*os.File, error) {
	before, e := s.regular(name)
	if e != nil {
		return nil, e
	}
	f, e := s.root.OpenFile(name, readFlags(), 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	after, e := f.Stat()
	if e != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		f.Close()
		return nil, ErrCorrupt
	}
	return f, nil
}

func validRecord(r Record, id string) bool {
	if r.ID != id || !validID(id) || !validText(r.Owner, 128) || !validName(r.Original) ||
		r.Size < 0 || r.Stamp.Size != r.Size || r.Stamp.Ino == 0 || r.CreatedAt.IsZero() ||
		r.ExpiresAt.Before(r.CreatedAt) || !os.FileMode(r.Stamp.Mode).IsRegular() {
		return false
	}
	switch r.Phase {
	case Moving, Trashed:
		return r.Destination == "" && r.RestoredAt.IsZero()
	case Restoring:
		return validName(r.Destination) && r.RestoredAt.IsZero()
	case Restored:
		return validName(r.Destination) && !r.RestoredAt.IsZero()
	}
	return false
}
func (s *Store) load(id string) (Record, error) {
	if !validID(id) {
		return Record{}, ErrNotFound
	}
	d, e := s.root.Lstat(entry(id))
	if errors.Is(e, os.ErrNotExist) {
		return Record{}, ErrNotFound
	}
	if e != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 || !deviceMatches(d, s.dev) {
		return Record{}, ErrCorrupt
	}
	fd, e := s.dirFD(entry(id))
	if e != nil {
		return Record{}, e
	}
	children, e := fd.ReadDir(4)
	fd.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return Record{}, ErrUnavailable
	}
	if len(children) > 3 {
		return Record{}, ErrCorrupt
	}
	for _, c := range children {
		if c.Name() != "record.json" && c.Name() != "record.next" && c.Name() != "payload" {
			return Record{}, ErrCorrupt
		}
		if _, e = s.regular(path.Join(entry(id), c.Name())); e != nil {
			return Record{}, ErrCorrupt
		}
	}
	f, e := s.openRegular(meta(id))
	if e != nil {
		return Record{}, ErrCorrupt
	}
	b, e := io.ReadAll(io.LimitReader(f, maxRecordBytes+1))
	f.Close()
	var r Record
	if e != nil || len(b) > maxRecordBytes || json.Unmarshal(b, &r) != nil || !validRecord(r, id) {
		return Record{}, ErrCorrupt
	}
	return r, nil
}
func (s *Store) owned(owner, id string) (Record, error) {
	if !validText(owner, 128) {
		return Record{}, ErrForbidden
	}
	r, e := s.load(id)
	if e != nil {
		return Record{}, e
	}
	if r.Owner != owner {
		return Record{}, ErrNotFound
	}
	return r, nil
}
func (s *Store) save(r Record) error {
	if s.opts.MutationGrant != nil {
		op := OpMove
		if r.Phase == Restoring || r.Phase == Restored {
			op = OpRestore
		}
		if s.activeGrant == nil || *s.activeGrant != recordAccess(op, r) {
			return ErrForbidden
		}
	}
	if s.reserve != nil {
		if e := s.reserve(); e != nil {
			return e
		}
	}
	if !validRecord(r, r.ID) {
		return ErrCorrupt
	}
	b, e := json.Marshal(r)
	if e != nil || len(b) > maxRecordBytes {
		return ErrCorrupt
	}
	next := path.Join(entry(r.ID), "record.next")
	if _, e = s.root.Lstat(next); e == nil {
		// Discard only our known private metadata temp from an interrupted atomic
		// metadata update. No payload or destination is ever deleted.
		if _, e = s.regular(next); e != nil {
			return ErrCorrupt
		}
		if e = s.root.Remove(next); e != nil {
			return ErrUnavailable
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return ErrUnavailable
	}
	f, e := s.root.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ErrUnavailable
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
		return ErrUnavailable
	}
	// Only the private record's metadata is replaced. User file moves never
	// use replacing rename.
	if e = s.root.Rename(next, meta(r.ID)); e != nil {
		return ErrUnavailable
	}
	return syncDir(s.root, entry(r.ID))
}
func (s *Store) scan() ([]Record, error) {
	f, e := s.dirFD(StageName)
	if e != nil {
		return nil, e
	}
	entries, e := f.ReadDir(s.opts.Limits.ScanLimit + 1)
	f.Close()
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, ErrUnavailable
	}
	if len(entries) > s.opts.Limits.ScanLimit {
		return nil, ErrCorrupt
	}
	out := make([]Record, 0, len(entries))
	for _, d := range entries {
		// An interrupted intent before its metadata was durably published is
		// never treated as an empty trash or inferred deletion.
		if !d.IsDir() || !validID(d.Name()) {
			return nil, ErrCorrupt
		}
		r, e := s.load(d.Name())
		if e != nil {
			return nil, e
		}
		if e = s.validatePayload(r); e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, nil
}
func (s *Store) validatePayload(r Record) error {
	st, exists, e := s.actual(payload(r.ID))
	if e != nil {
		return ErrCorrupt
	}
	if exists && st != r.Stamp {
		return ErrCorrupt
	}
	if r.Phase == Trashed && !exists {
		return ErrCorrupt
	}
	if r.Phase == Restored && exists {
		return ErrCorrupt
	}
	// Pending phases are not deletion inference; the explicit reconciler
	// checks both namespace entries before committing a receipt.
	return nil
}
func usage(records []Record) (int64, error) {
	var n int64
	for _, r := range records {
		if r.Phase == Restored {
			continue
		}
		if r.Size > math.MaxInt64-n {
			return 0, ErrCorrupt
		}
		n += r.Size
	}
	return n, nil
}

// Move admits only one managed regular leaf. The durable intent is written
// before atomic no-replace rename. On an interrupted operation, the returned
// record ID or an owner-scoped Plan can be used to call Resume explicitly.
func (s *Store) Move(ctx context.Context, owner, name string) (Record, error) {
	if !validText(owner, 128) || !validName(name) {
		return Record{}, ErrInvalid
	}
	if e := s.lock(); e != nil {
		return Record{}, e
	}
	defer s.release()
	if e := s.guard(ctx, Access{Operation: OpMove, Owner: owner, Original: name}); e != nil {
		return Record{}, e
	}
	info, e := s.regular(name)
	if e != nil {
		return Record{}, e
	}
	st, e := sourceStamp(info)
	if e != nil {
		return Record{}, e
	}
	records, e := s.scan()
	if e != nil {
		return Record{}, e
	}
	for _, r := range records {
		if r.Phase == Moving && r.Original == name {
			return Record{}, ErrPending
		}
	}
	used, e := usage(records)
	if e != nil {
		return Record{}, e
	}
	if len(records) >= s.opts.Limits.MaxEntries || used > s.opts.Limits.MaxBytes || st.Size > s.opts.Limits.MaxBytes-used {
		return Record{}, ErrQuota
	}
	var raw [16]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return Record{}, ErrUnavailable
	}
	id := hex.EncodeToString(raw[:])
	now := s.opts.Now().UTC()
	r := Record{ID: id, Owner: owner, Original: name, Phase: Moving, Size: st.Size, Stamp: st, CreatedAt: now, ExpiresAt: now.Add(s.opts.Limits.Retention)}
	// Reauthorize the exact discovered file size before reserving intent.
	if e = s.guard(ctx, recordAccess(OpMove, r)); e != nil {
		return Record{}, e
	}
	if s.reserve != nil {
		if e = s.reserve(); e != nil {
			return Record{}, e
		}
	}
	release, e := s.ensureGrant(ctx, recordAccess(OpMove, r))
	if e != nil {
		return Record{}, e
	}
	defer release()
	if e = s.root.Mkdir(entry(id), 0700); e != nil {
		return Record{}, ErrUnavailable
	}
	if e = syncDir(s.root, StageName); e != nil {
		return r, e
	}
	if e = s.save(r); e != nil {
		return r, e
	}
	return s.movePending(ctx, r)
}

func (s *Store) rename(ctx context.Context, r Record, op Operation, reverse bool) error {
	if s.opts.MutationGrant != nil && (s.activeGrant == nil || *s.activeGrant != recordAccess(op, r)) {
		return ErrForbidden
	}
	f, e := s.dirFD(".")
	if e != nil {
		return e
	}
	defer f.Close()
	d, e := s.dirFD(entry(r.ID))
	if e != nil {
		return e
	}
	defer d.Close()
	// Check again immediately before the namespace mutation.
	if e = s.guard(ctx, recordAccess(op, r)); e != nil {
		return e
	}
	src := r.Original
	if reverse {
		src = payload(r.ID)
	}
	source, e := s.openRegular(src)
	if e != nil {
		return e
	}
	info, e := source.Stat()
	if e != nil {
		source.Close()
		return ErrUnavailable
	}
	st, e := sourceStamp(info)
	if e != nil || st != r.Stamp {
		source.Close()
		return ErrCorrupt
	}
	if e = source.Sync(); e != nil {
		source.Close()
		return ErrUnavailable
	}
	source.Close()
	// This validates against concurrent changes before syscall; it is not an
	// inode-conditional rename primitive. Exclusive writer scope is required.
	st2, exists, e := s.actual(src)
	if e != nil || !exists || st2 != r.Stamp {
		return ErrCorrupt
	}
	if e = s.guard(ctx, recordAccess(op, r)); e != nil {
		return e
	}
	if reverse {
		e = renameNoReplace(d, "payload", f, r.Destination)
	} else {
		e = renameNoReplace(f, r.Original, d, "payload")
	}
	if e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return ErrUnavailable
	}
	if e = d.Sync(); e != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Store) movePending(ctx context.Context, r Record) (Record, error) {
	if e := s.guard(ctx, recordAccess(OpMove, r)); e != nil {
		return r, e
	}
	release, e := s.ensureGrant(ctx, recordAccess(OpMove, r))
	if e != nil {
		return r, e
	}
	defer release()
	dst, hasDst, e := s.actual(payload(r.ID))
	if e != nil {
		return r, ErrCorrupt
	}
	if hasDst {
		if dst != r.Stamp {
			return r, ErrCorrupt
		}
		// A new unrelated file at the original name is left intact. The durable
		// payload's identity proves the original inode was moved.
		if original, e := s.root.Lstat(r.Original); e == nil {
			p, e := s.root.Lstat(payload(r.ID))
			if e != nil || os.SameFile(original, p) {
				return r, ErrCorrupt
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return r, ErrUnavailable
		}
	} else {
		src, exists, e := s.actual(r.Original)
		if e != nil || !exists || src != r.Stamp {
			return r, ErrCorrupt
		}
		if e = s.rename(ctx, r, OpMove, false); e != nil {
			return r, e
		}
		dst, hasDst, e = s.actual(payload(r.ID))
		if e != nil || !hasDst || dst != r.Stamp {
			return r, ErrCorrupt
		}
	}
	if e = syncDir(s.root, "."); e != nil {
		return r, e
	}
	if e = syncDir(s.root, entry(r.ID)); e != nil {
		return r, e
	}
	r.Phase = Trashed
	if e = s.save(r); e != nil {
		return r, e
	}
	return r, nil
}

// Restore never replaces an existing leaf. An interrupted restore may be
// retried at its original target, or retargeted while the intact private
// payload still exists. Once restored, the durable receipt remains historical.
func (s *Store) Restore(ctx context.Context, owner, id, target string) (Record, error) {
	if target != "" && !validName(target) {
		return Record{}, ErrInvalid
	}
	if e := s.lock(); e != nil {
		return Record{}, e
	}
	defer s.release()
	if e := s.guard(ctx, rootAccess(OpInspect, owner)); e != nil {
		return Record{}, e
	}
	r, e := s.owned(owner, id)
	if e != nil {
		return Record{}, e
	}
	if target == "" {
		if r.Destination != "" {
			target = r.Destination
		} else {
			target = r.Original
		}
	}
	if r.Phase == Moving {
		return r, ErrPending
	}
	if r.Phase == Restored {
		if target != r.Destination {
			return r, ErrCollision
		}
		if e = s.guard(ctx, recordAccess(OpRestore, r)); e != nil {
			return Record{}, e
		}
		return r, nil
	}
	if r.Phase == Restoring && target == r.Destination {
		return s.restorePending(ctx, r)
	}
	// New/retargeted restore requires private intact inode. Unknown or absent
	// payload may only be reconciled against the previously recorded destination.
	p, has, e := s.actual(payload(r.ID))
	if e != nil || !has || p != r.Stamp {
		return r, ErrCorrupt
	}
	intended := r
	intended.Destination = target
	intended.Phase = Restoring
	if e = s.guard(ctx, recordAccess(OpRestore, intended)); e != nil {
		return r, e
	}
	if _, e = s.root.Lstat(target); e == nil {
		return r, ErrCollision
	} else if !errors.Is(e, os.ErrNotExist) {
		return r, ErrUnavailable
	}
	release, e := s.ensureGrant(ctx, recordAccess(OpRestore, intended))
	if e != nil {
		return r, e
	}
	defer release()
	if e = s.save(intended); e != nil {
		return intended, e
	}
	return s.restorePending(ctx, intended)
}

func (s *Store) restorePending(ctx context.Context, r Record) (Record, error) {
	if e := s.guard(ctx, recordAccess(OpRestore, r)); e != nil {
		return r, e
	}
	release, e := s.ensureGrant(ctx, recordAccess(OpRestore, r))
	if e != nil {
		return r, e
	}
	defer release()
	p, has, e := s.actual(payload(r.ID))
	if e != nil {
		return r, ErrCorrupt
	}
	if has {
		if p != r.Stamp {
			return r, ErrCorrupt
		}
		if _, e = s.root.Lstat(r.Destination); e == nil {
			return r, ErrCollision
		} else if !errors.Is(e, os.ErrNotExist) {
			return r, ErrUnavailable
		}
		if e = s.rename(ctx, r, OpRestore, true); e != nil {
			return r, e
		}
	}
	dest, exists, e := s.actual(r.Destination)
	if e != nil || !exists || dest != r.Stamp {
		return r, ErrCorrupt
	}
	if _, e = s.root.Lstat(payload(r.ID)); !errors.Is(e, os.ErrNotExist) {
		return r, ErrCorrupt
	}
	if e = syncDir(s.root, "."); e != nil {
		return r, e
	}
	if e = syncDir(s.root, entry(r.ID)); e != nil {
		return r, e
	}
	r.Phase = Restored
	r.RestoredAt = s.opts.Now().UTC()
	if e = s.save(r); e != nil {
		return r, e
	}
	return r, nil
}

// Resume explicitly reconciles a previously authorized pending transfer,
// rechecking current mount and ACL. There is no automatic startup mutation.
func (s *Store) Resume(ctx context.Context, owner, id string) (Record, error) {
	if e := s.lock(); e != nil {
		return Record{}, e
	}
	defer s.release()
	if e := s.guard(ctx, rootAccess(OpInspect, owner)); e != nil {
		return Record{}, e
	}
	r, e := s.owned(owner, id)
	if e != nil {
		return Record{}, e
	}
	switch r.Phase {
	case Moving:
		return s.movePending(ctx, r)
	case Restoring:
		return s.restorePending(ctx, r)
	default:
		if e = s.guard(ctx, recordAccess(OpInspect, r)); e != nil {
			return Record{}, e
		}
		if e = s.validatePayload(r); e != nil {
			return Record{}, e
		}
		return r, nil
	}
}

type Candidate struct {
	ID     string
	Reason string
	Bytes  int64
}
type Plan struct {
	Records    []Record    // authorized owner's records only
	Candidates []Candidate // informational; no purge API
	OwnerBytes int64
	Pressure   bool
	Pending    int
}

// DryRun reports expiry/size/count pressure and the owner's eligible oldest
// records. No file, receipt, marker or metadata is modified. Pending or
// unknown records are never proposed for permanent deletion.
func (s *Store) DryRun(ctx context.Context, owner string) (Plan, error) {
	if !validText(owner, 128) {
		return Plan{}, ErrForbidden
	}
	if e := s.lock(); e != nil {
		return Plan{}, e
	}
	defer s.release()
	if e := s.guard(ctx, rootAccess(OpPlan, owner)); e != nil {
		return Plan{}, e
	}
	records, e := s.scan()
	if e != nil {
		return Plan{}, e
	}
	total, e := usage(records)
	if e != nil {
		return Plan{}, e
	}
	count := len(records)
	result := Plan{Pressure: total > s.opts.Limits.MaxBytes || count > s.opts.Limits.MaxEntries}
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt.Equal(records[j].CreatedAt) {
			return records[i].ID < records[j].ID
		}
		return records[i].CreatedAt.Before(records[j].CreatedAt)
	})
	chosen := map[string]bool{}
	add := func(r Record, why string) {
		n := r.Size
		if r.Phase == Restored {
			n = 0
		}
		result.Candidates = append(result.Candidates, Candidate{ID: r.ID, Reason: why, Bytes: n})
		chosen[r.ID] = true
		total -= n
		count--
	}
	now := s.opts.Now()
	for _, r := range records {
		if r.Owner != owner {
			continue
		}
		if e = s.guard(ctx, recordAccess(OpPlan, r)); e != nil {
			return Plan{}, e
		}
		result.Records = append(result.Records, r)
		if r.Phase != Restored {
			result.OwnerBytes += r.Size
		}
		if r.Phase == Moving || r.Phase == Restoring {
			result.Pending++
			continue
		}
		if !now.Before(r.ExpiresAt) {
			add(r, "expired")
		}
	}
	for _, r := range result.Records {
		if total <= s.opts.Limits.MaxBytes && count <= s.opts.Limits.MaxEntries {
			break
		}
		if chosen[r.ID] || r.Phase == Moving || r.Phase == Restoring {
			continue
		}
		add(r, "budget")
	}
	return result, nil
}
