// Package guestdrop is the Linux local-volume, upload-only core. It does not
// register HTTP routes or grant an ACL. A bearer token is returned once and
// only its SHA-256 digest is persisted. Quota reservations are durable before
// body IO; after a crash they remain conservatively charged, never refunded
// merely because an in-memory operation was lost.
package guestdrop

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalid         = errors.New("invalid drop request")
	ErrUnavailable     = errors.New("drop unavailable")
	ErrQuota           = errors.New("drop quota exhausted")
	ErrSpace           = errors.New("drop storage reserve unavailable")
	ErrBusy            = errors.New("drop busy")
	ErrCollision       = errors.New("drop destination already exists")
	ErrSize            = errors.New("drop body length mismatch")
	ErrCommitUncertain = errors.New("drop published but durability not confirmed")
)

const (
	maxLinks  = 256
	maxFiles  = 10000
	maxBytes  = int64(16) << 40
	maxTTL    = 30 * 24 * time.Hour
	maxState  = 1 << 20
	stateName = "guest-drops.json"
)

// Target is a creator-selected directory within a configured root, not a
// guest-supplied path. Directory "." denotes the configured root itself.
type Target struct{ Root, Directory, Creator, VolumeBinding string }
type Limits struct{ Bytes, Files int64 }
type Created struct {
	ID, Token string
	ExpiresAt time.Time
}
type Receipt struct {
	Bytes     int64
	Published bool
}

// TargetBinder optionally binds the creator-selected identity before any grant
// is persisted. Manager verifies that identity fields were not changed.
type TargetBinder interface {
	BindTarget(context.Context, Target) (Target, error)
}

// Policy is supplied by the future authenticated route. OpenDrop must return
// an owned pinned directory handle AFTER checking the creator's current write
// ACL, root protection and mounted identity. WithWriteGrant must revalidate
// all of these against that exact handle and call publish once synchronously
// while preventing concurrent policy changes. Neither method may reenter the
// Manager from the publish callback. No ambient-path fallback is permitted.
type Policy interface {
	OpenDrop(context.Context, Target) (*os.Root, error)
	WithWriteGrant(context.Context, Target, *os.Root, func() error) error
}

type Options struct {
	ReserveBytes  uint64 // zero selects minimum 64 MiB reserve
	MaxConcurrent int    // zero selects two, bounded to eight
}

type record struct {
	Target                     Target
	ExpiresAt                  time.Time
	PasswordHash               string
	Limits                     Limits
	ChargedBytes, ChargedFiles int64
}
type persisted struct {
	Version int
	Links   map[string]*record
}
type Manager struct {
	mu             sync.Mutex
	state          *os.Root
	lock           *os.File
	links          map[string]*record
	policy         Policy
	reserve        uint64
	slots          chan struct{}
	active         int
	activeBytes    uint64
	activeLinks    map[string]int
	broken, closed bool
	now            func() time.Time
	space          func(*os.File) (uint64, error)
}

// New uses a private, trusted state directory outside every guest drop target.
// A process lock prevents concurrent managers from changing the same state.
// Malformed or oversized existing state fails closed; it is never overwritten.
func New(dir string, opt Options, policy Policy) (*Manager, error) {
	if policy == nil {
		return nil, ErrInvalid
	}
	if opt.MaxConcurrent == 0 {
		opt.MaxConcurrent = 2
	}
	if opt.MaxConcurrent < 1 || opt.MaxConcurrent > 8 {
		return nil, ErrInvalid
	}
	if opt.ReserveBytes < 64<<20 {
		opt.ReserveBytes = 64 << 20
	}
	if opt.ReserveBytes > uint64(maxBytes) {
		return nil, ErrInvalid
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, ErrUnavailable
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, ErrUnavailable
	}
	lock, err := lockState(root)
	if err != nil {
		root.Close()
		return nil, ErrUnavailable
	}
	m := &Manager{state: root, lock: lock, links: make(map[string]*record), policy: policy,
		reserve: opt.ReserveBytes, slots: make(chan struct{}, opt.MaxConcurrent),
		activeLinks: make(map[string]int), now: time.Now, space: freeBytes}
	if err = m.load(); err != nil {
		lock.Close()
		root.Close()
		return nil, ErrUnavailable
	}
	return m, nil
}
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	if m.active != 0 || len(m.slots) != 0 {
		return ErrBusy
	}
	m.closed = true
	return errors.Join(m.lock.Close(), m.state.Close())
}
func validID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func tokenID(s string) (string, bool) {
	if len(s) != 43 {
		return "", false
	}
	b, e := base64.RawURLEncoding.DecodeString(s)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != s {
		return "", false
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), true
}
func identity(s string) bool {
	if !utf8.ValidString(s) || len(s) == 0 || len(s) > 128 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func leaf(s string) bool {
	if !utf8.ValidString(s) || len(s) == 0 || len(s) > 255 || strings.TrimSpace(s) != s ||
		strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.ContainsAny(s, "/\\<>:\"|?*") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	stem := strings.ToUpper(strings.SplitN(s, ".", 2)[0])
	if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
		(len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9') {
		return false
	}
	return true
}
func validTarget(t Target) bool {
	if t.VolumeBinding != "" && !validID(t.VolumeBinding) {
		return false
	}
	if !identity(t.Root) || !identity(t.Creator) || len(t.Directory) > 4096 {
		return false
	}
	if t.Directory == "." {
		return true
	}
	if t.Directory == "" || path.Clean(t.Directory) != t.Directory || strings.HasPrefix(t.Directory, "/") {
		return false
	}
	parts := strings.Split(t.Directory, "/")
	if len(parts) > 128 {
		return false
	}
	for _, p := range parts {
		if !leaf(p) {
			return false
		}
	}
	return true
}
func validLimits(l Limits) bool {
	return l.Bytes > 0 && l.Bytes <= maxBytes && l.Files > 0 && l.Files <= maxFiles
}
func (m *Manager) load() error {
	fi, e := m.state.Lstat(stateName)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > maxState {
		return ErrUnavailable
	}
	f, e := m.state.Open(stateName)
	if e != nil {
		return e
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, maxState+1))
	dec.DisallowUnknownFields()
	var p persisted
	if e = dec.Decode(&p); e != nil {
		return e
	}
	var extra any
	if e = dec.Decode(&extra); !errors.Is(e, io.EOF) {
		return ErrUnavailable
	}
	if p.Version != 1 || p.Links == nil || len(p.Links) > maxLinks {
		return ErrUnavailable
	}
	for id, r := range p.Links {
		if r == nil || !validID(id) || !validTarget(r.Target) || !validLimits(r.Limits) || r.ExpiresAt.IsZero() ||
			r.ChargedBytes < 0 || r.ChargedBytes > r.Limits.Bytes || r.ChargedFiles < 0 || r.ChargedFiles > r.Limits.Files {
			return ErrUnavailable
		}
		if r.PasswordHash != "" {
			cost, e := bcrypt.Cost([]byte(r.PasswordHash))
			if e != nil || cost != bcrypt.DefaultCost {
				return ErrUnavailable
			}
		}
	}
	m.links = p.Links
	return nil
}

// A failed save poisons this manager. If a rename happened but directory fsync
// failed, we must not continue with a potentially rolled-back quota snapshot.
func (m *Manager) saveLocked() (err error) {
	defer func() {
		if err != nil {
			m.broken = true
			err = ErrUnavailable
		}
	}()
	b, e := json.Marshal(persisted{1, m.links})
	if e != nil {
		return e
	}
	if len(b) > maxState {
		return ErrUnavailable
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	name := ".state-" + hex.EncodeToString(nonce[:])
	f, e := m.state.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer m.state.Remove(name)
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = m.state.Rename(name, stateName); e != nil {
		return e
	}
	d, e := m.state.Open(".")
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (m *Manager) usableLocked() bool { return !m.closed && !m.broken }
func (m *Manager) liveLocked(id string) *record {
	r := m.links[id]
	if !m.usableLocked() || r == nil || !m.now().Before(r.ExpiresAt) {
		return nil
	}
	return r
}

// Create is for the authenticated creator path only. It also checks the
// current ACL and destination through Policy before persisting a grant.
func (m *Manager) Create(ctx context.Context, target Target, ttl time.Duration, password string, limits Limits) (Created, error) {
	if !validTarget(target) || ttl <= 0 || ttl > maxTTL || len(password) > 72 || !validLimits(limits) {
		return Created{}, ErrInvalid
	}
	if ctx.Err() != nil {
		return Created{}, ctx.Err()
	}
	if binder, ok := m.policy.(TargetBinder); ok {
		bound, e := binder.BindTarget(ctx, target)
		if e != nil || bound.Root != target.Root || bound.Directory != target.Directory || bound.Creator != target.Creator || bound.VolumeBinding == "" || !validTarget(bound) {
			return Created{}, ErrUnavailable
		}
		target = bound
	}
	root, e := m.policy.OpenDrop(ctx, target)
	if e != nil || root == nil {
		return Created{}, ErrUnavailable
	}
	root.Close()
	var h []byte
	if password != "" {
		h, e = bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if e != nil {
			return Created{}, ErrInvalid
		}
	}
	var raw [32]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return Created{}, ErrUnavailable
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	id, _ := tokenID(token)
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return Created{}, e
	}
	if !m.usableLocked() {
		return Created{}, ErrUnavailable
	}
	now := m.now()
	for k, r := range m.links {
		if !now.Before(r.ExpiresAt) && m.activeLinks[k] == 0 {
			delete(m.links, k)
		}
	}
	if len(m.links) >= maxLinks || m.links[id] != nil {
		return Created{}, ErrBusy
	}
	r := &record{Target: target, ExpiresAt: now.Add(ttl).UTC(), PasswordHash: string(h), Limits: limits}
	m.links[id] = r
	// Oversized admin grant is a capacity refusal, not state damage.
	if b, err := json.Marshal(persisted{1, m.links}); err != nil || len(b) > maxState {
		delete(m.links, id)
		return Created{}, ErrBusy
	}
	if e = m.saveLocked(); e != nil {
		return Created{}, e
	}
	return Created{ID: id, Token: token, ExpiresAt: r.ExpiresAt}, nil
}

// Revoke is an owner-side operation. An active stream is refused publication
// once revocation returns successfully. It does not delete already uploaded files.
func (m *Manager) Revoke(id, creator string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.usableLocked() {
		return false, ErrUnavailable
	}
	r := m.links[id]
	if r == nil || r.Target.Creator != creator {
		return false, nil
	}
	delete(m.links, id)
	if e := m.saveLocked(); e != nil {
		return false, e
	}
	return true, nil
}
func (m *Manager) hasSpace(dir *os.File, needed uint64) bool {
	free, e := m.space(dir)
	return e == nil && free >= m.reserve && free-m.reserve >= needed
}
func (m *Manager) hold(id string, size int64, dir *os.File) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.liveLocked(id)
	if r == nil {
		return ErrUnavailable
	}
	if r.ChargedFiles >= r.Limits.Files || size > r.Limits.Bytes-r.ChargedBytes {
		return ErrQuota
	}
	// Conservatively count all active reservations across even distinct volumes;
	// written bytes may already reduce free space. Never overcommit based on that.
	if !m.hasSpace(dir, m.activeBytes+uint64(size)) {
		return ErrSpace
	}
	r.ChargedFiles++
	r.ChargedBytes += size
	if e := m.saveLocked(); e != nil {
		return e
	}
	m.active++
	m.activeBytes += uint64(size)
	m.activeLinks[id]++
	return nil
}
func (m *Manager) finish(id string, size int64, published bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active--
	m.activeBytes -= uint64(size)
	m.activeLinks[id]--
	if m.activeLinks[id] == 0 {
		delete(m.activeLinks, id)
	}
	if !published && m.usableLocked() {
		if r := m.links[id]; r != nil {
			r.ChargedFiles--
			r.ChargedBytes -= size
			_ = m.saveLocked()
		}
	}
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(b)
}

// Upload is deliberately the only bearer-token operation. No guest list,
// read, download, destination metadata or overwrite primitive is exposed.
// Caller must enforce network request deadlines and abuse/rate limits. The
// known body length is reserved exactly, and EOF must follow exactly size.
func (m *Manager) Upload(ctx context.Context, token, password, name string, size int64, body io.Reader) (receipt Receipt, err error) {
	if !leaf(name) || size < 0 || size > maxBytes || body == nil {
		return receipt, ErrInvalid
	}
	id, ok := tokenID(token)
	if !ok || len(password) > 72 {
		return receipt, ErrUnavailable
	}
	if ctx.Err() != nil {
		return receipt, ctx.Err()
	}
	m.mu.Lock()
	if !m.usableLocked() {
		m.mu.Unlock()
		return receipt, ErrUnavailable
	}
	select {
	case m.slots <- struct{}{}:
	default:
		m.mu.Unlock()
		return receipt, ErrBusy
	}
	r := m.liveLocked(id)
	if r == nil {
		<-m.slots
		m.mu.Unlock()
		return receipt, ErrUnavailable
	}
	target, hash := r.Target, r.PasswordHash
	m.mu.Unlock()
	defer func() { <-m.slots }()
	if hash != "" && bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return receipt, ErrUnavailable
	}
	root, e := m.policy.OpenDrop(ctx, target)
	if e != nil || root == nil {
		return receipt, ErrUnavailable
	}
	defer root.Close()
	dir, e := root.Open(".")
	if e != nil {
		return receipt, ErrUnavailable
	}
	defer dir.Close()
	if e = m.hold(id, size, dir); e != nil {
		return receipt, e
	}
	published := false
	defer func() { m.finish(id, size, published) }()
	f, e := anonymousFile(dir)
	if e != nil {
		return receipt, ErrUnavailable
	}
	defer f.Close()
	reader := contextReader{ctx, body}
	n, e := io.CopyN(f, reader, size)
	if e != nil || n != size {
		if ctx.Err() != nil {
			return receipt, ctx.Err()
		}
		if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) {
			return receipt, ErrSize
		}
		return receipt, ErrUnavailable
	}
	var extra [1]byte
	n2, e2 := io.ReadFull(reader, extra[:])
	if n2 != 0 || !errors.Is(e2, io.EOF) {
		if ctx.Err() != nil {
			return receipt, ctx.Err()
		}
		if n2 != 0 {
			return receipt, ErrSize
		}
		return receipt, ErrUnavailable
	}
	if e = f.Sync(); e != nil {
		return receipt, ErrUnavailable
	}
	commitErr := m.policy.WithWriteGrant(ctx, target, root, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if published {
			return ErrCommitUncertain
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if m.liveLocked(id) == nil {
			return ErrUnavailable
		}
		if !m.hasSpace(dir, m.activeBytes-uint64(size)) {
			return ErrSpace
		}
		if e := publishFile(f, dir, name); e != nil {
			return e
		}
		// A published complete file is never removed or refunded on an ambiguous
		// post-link error. Returning its receipt prevents unsafe retry/overwrite.
		published = true
		receipt = Receipt{Bytes: size, Published: true}
		if e := dir.Sync(); e != nil {
			return ErrCommitUncertain
		}
		return nil
	})
	if published {
		if commitErr != nil {
			return receipt, ErrCommitUncertain
		}
		return receipt, nil
	}
	if commitErr != nil {
		// Policy implementations may include private paths in their errors. Only
		// the core's fixed errors/cancellation are safe to return to a caller.
		for _, known := range []error{ErrUnavailable, ErrSpace, ErrCollision, ErrCommitUncertain, context.Canceled, context.DeadlineExceeded} {
			if errors.Is(commitErr, known) {
				return receipt, known
			}
		}
	}
	return receipt, ErrUnavailable
}
