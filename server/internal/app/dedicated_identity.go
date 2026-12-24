package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

const maxDedicatedUsers = 256
const maxDedicatedShares = 512
const maxDedicatedSessions = 256

// DedicatedIdentityStore is an isolated contract for existing users.json and
// shares.json. It never bootstraps credentials, loads ambient paths, persists
// session bearer tokens, or registers auth/share routes. A single trusted
// provisioner must own one DedicatedState and this adapter for its lifetime.
// All config/user/share operations serialize on the same state mutex.
type DedicatedIdentityStore struct {
	state    *DedicatedState
	sessions map[[32]byte]dedicatedSession
}
type dedicatedSession struct {
	user    string
	stamp   [32]byte
	expires time.Time
	browser bool
}

// Public projection deliberately excludes password hash and session token.
type DedicatedPrincipal struct {
	Name    string
	Role    string
	ACL     map[string]string
	Browser bool
}
type identitySnapshot struct {
	users  []*User
	shares []*share.Share
	roots  map[string]Root
}

func NewDedicatedIdentityStore(state *DedicatedState) (*DedicatedIdentityStore, error) {
	if state == nil || state.io == nil {
		return nil, ErrDedicatedState
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.authClaimed {
		return nil, ErrDedicatedState
	}
	d := &DedicatedIdentityStore{state: state, sessions: make(map[[32]byte]dedicatedSession)}
	if _, e := d.snapshot(); e != nil {
		return nil, e
	}
	state.authClaimed = true
	return d, nil
}

func boundedHash(h string) bool {
	if len(h) != 60 {
		return false
	}
	cost, e := bcrypt.Cost([]byte(h))
	return e == nil && cost >= bcrypt.MinCost && cost <= 12
}
func validSharePath(p string) bool {
	if p == "" {
		return true
	}
	if len(p) > 4096 || strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == ".." || part == "." || volumeguard.ReservedRootEntry(part) {
			return false
		}
	}
	return true
}
func validToken(t string, n int) bool {
	if len(t) != n*2 {
		return false
	}
	b, e := hex.DecodeString(t)
	return e == nil && len(b) == n && hex.EncodeToString(b) == t
}
func (d *DedicatedIdentityStore) snapshot() (identitySnapshot, error) {
	var s identitySnapshot
	cfg := DefaultConfig()
	b, e := d.state.io.Read(dedicatedConfigFile)
	if e != nil || json.Unmarshal(b, &cfg) != nil || !d.state.validConfig(cfg) {
		return s, ErrDedicatedState
	}
	s.roots = make(map[string]Root, len(cfg.Roots))
	for _, r := range cfg.Roots {
		s.roots[r.Name] = r
	}
	b, e = d.state.io.Read("users.json")
	if e != nil || json.Unmarshal(b, &s.users) != nil || !validUsers(s.users, s.roots) {
		return identitySnapshot{}, ErrDedicatedState
	}
	b, e = d.state.io.Read("shares.json")
	if e != nil || json.Unmarshal(b, &s.shares) != nil || !validShares(s.shares, s.roots) {
		return identitySnapshot{}, ErrDedicatedState
	}
	return s, nil
}
func validUsers(us []*User, roots map[string]Root) bool {
	if len(us) == 0 || len(us) > maxDedicatedUsers {
		return false
	}
	seen := map[string]bool{}
	admin := false
	for _, u := range us {
		if u == nil || len(u.Name) == 0 || len(u.Name) > 128 || seen[u.Name] || !boundedHash(u.PassHash) || (u.Role != "admin" && u.Role != "user") || len(u.ACL) > 32 {
			return false
		}
		seen[u.Name] = true
		if u.Role == "admin" && !u.Disabled {
			admin = true
		}
		for n, p := range u.ACL {
			if _, ok := roots[n]; !ok || (p != "r" && p != "rw") {
				return false
			}
		}
	}
	return admin
}
func validShares(ss []*share.Share, roots map[string]Root) bool {
	if ss == nil || len(ss) > maxDedicatedShares {
		return false
	}
	seen := map[string]bool{}
	for _, s := range ss {
		if s == nil || !validToken(s.Token, 16) || seen[s.Token] || !validSharePath(s.Path) || len(s.CreatedBy) == 0 || len(s.CreatedBy) > 128 || s.CreatedAt.IsZero() || !s.ExpiresAt.After(s.CreatedAt) || s.PasswordHash != "" && !boundedHash(s.PasswordHash) {
			return false
		}
		if _, ok := roots[s.Root]; !ok {
			return false
		}
		seen[s.Token] = true
	}
	return true
}
func (s identitySnapshot) find(name string) *User {
	for _, u := range s.users {
		if u.Name == name {
			return u
		}
	}
	return nil
}
func userStamp(u *User) [32]byte { b, _ := json.Marshal(u); return sha256.Sum256(b) }
func principal(u *User, browser bool) DedicatedPrincipal {
	p := DedicatedPrincipal{Name: u.Name, Role: u.Role, Browser: browser, ACL: make(map[string]string, len(u.ACL))}
	for k, v := range u.ACL {
		p.ACL[k] = v
	}
	return p
}
func permission(u *User, r Root, write bool) bool {
	if u == nil || u.Disabled || write && r.ReadOnly {
		return false
	}
	if u.IsAdmin() {
		return true
	}
	p := u.ACL[r.Name]
	return p == "rw" || !write && p == "r"
}

// Login creates a bounded ephemeral session only after current password
// verification. Raw token is returned once and never persisted; restart
// revokes all sessions exactly as legacy Store.
func (d *DedicatedIdentityStore) Login(name, password string, browser bool) (string, error) {
	if d == nil || d.state == nil || len(password) > 72 {
		return "", ErrDedicatedState
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return "", e
	}
	u := s.find(name)
	if u == nil || u.Disabled || bcrypt.CompareHashAndPassword([]byte(u.PassHash), []byte(password)) != nil {
		return "", ErrDedicatedState
	}
	now := time.Now()
	for k, v := range d.sessions {
		if !now.Before(v.expires) {
			delete(d.sessions, k)
		}
	}
	if len(d.sessions) >= maxDedicatedSessions {
		return "", ErrDedicatedState
	}
	var raw [24]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return "", ErrDedicatedState
	}
	tok := hex.EncodeToString(raw[:])
	key := sha256.Sum256([]byte(tok))
	if _, ok := d.sessions[key]; ok {
		return "", ErrDedicatedState
	}
	d.sessions[key] = dedicatedSession{user: name, stamp: userStamp(u), expires: now.Add(12 * time.Hour), browser: browser}
	return tok, nil
}
func (d *DedicatedIdentityStore) session(s identitySnapshot, tok string) (*User, dedicatedSession, bool) {
	k := sha256.Sum256([]byte(tok))
	v, ok := d.sessions[k]
	u := s.find(v.user)
	if !ok || !time.Now().Before(v.expires) || u == nil || u.Disabled || v.stamp != userStamp(u) {
		delete(d.sessions, k)
		return nil, dedicatedSession{}, false
	}
	return u, v, true
}
func (d *DedicatedIdentityStore) Authorize(tok, root string, write bool) (DedicatedPrincipal, error) {
	if d == nil || d.state == nil || !validToken(tok, 24) {
		return DedicatedPrincipal{}, ErrDedicatedState
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return DedicatedPrincipal{}, e
	}
	u, v, ok := d.session(s, tok)
	r, exists := s.roots[root]
	if !ok || !exists || !permission(u, r, write) {
		return DedicatedPrincipal{}, ErrDedicatedState
	}
	return principal(u, v.browser), nil
}
func (d *DedicatedIdentityStore) RevokeSession(tok string) {
	if d == nil || d.state == nil || !validToken(tok, 24) {
		return
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	delete(d.sessions, sha256.Sum256([]byte(tok)))
}
func (d *DedicatedIdentityStore) admin(s identitySnapshot, tok string) bool {
	u, _, ok := d.session(s, tok)
	return ok && u.IsAdmin()
}

// SaveUser is explicitly admin-only; it accepts bcrypt hashes, not plaintext,
// and either adds a unique name or replaces that exact named record.
func (d *DedicatedIdentityStore) SaveUser(tok string, user User, replace bool) error {
	if d == nil || d.state == nil || !validToken(tok, 24) {
		return ErrDedicatedState
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil || !d.admin(s, tok) {
		return ErrDedicatedState
	}
	i := -1
	for n, u := range s.users {
		if u.Name == user.Name {
			i = n
			break
		}
	}
	if (i >= 0) != replace {
		return ErrDedicatedState
	}
	if i >= 0 {
		s.users[i] = &user
	} else {
		s.users = append(s.users, &user)
	}
	if !validUsers(s.users, s.roots) {
		return ErrDedicatedState
	}
	b, e := json.MarshalIndent(s.users, "", "  ")
	if e != nil || len(b) > 1<<20 {
		return ErrDedicatedState
	}
	// Do not preserve an old session if a write outcome is uncertain.
	for k, v := range d.sessions {
		if v.user == user.Name {
			delete(d.sessions, k)
		}
	}
	if d.state.io.Replace("users.json", b) != nil {
		return ErrDedicatedState
	}
	return nil
}

// Share authorization validates the creator's current root ACL and root
// read-only flag; existing bearer token/password never bypasses revocation.
// Returned record excludes both token and password hash. Actual path
// resolution and mount identity still require guarded I/O at use time.
func (d *DedicatedIdentityStore) AuthorizeShare(tok, password string, write bool) (share.Share, error) {
	if d == nil || d.state == nil || !validToken(tok, 16) || len(password) > 72 {
		return share.Share{}, ErrDedicatedState
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return share.Share{}, e
	}
	for _, v := range s.shares {
		if v.Token != tok {
			continue
		}
		r := s.roots[v.Root]
		if !time.Now().Before(v.ExpiresAt) || write && !v.AllowUpload || !permission(s.find(v.CreatedBy), r, write) || v.PasswordHash != "" && bcrypt.CompareHashAndPassword([]byte(v.PasswordHash), []byte(password)) != nil {
			return share.Share{}, ErrDedicatedState
		}
		out := *v
		out.Token = ""
		out.PasswordHash = ""
		return out, nil
	}
	return share.Share{}, ErrDedicatedState
}

// RevokeShare durably rewrites the existing schema, preserving unrelated
// entries and requiring creator or admin under a current session. No file
// deletion, share creation, cookie authentication or route registration.
func (d *DedicatedIdentityStore) RevokeShare(sessionToken, shareToken string) error {
	if d == nil || d.state == nil || !validToken(sessionToken, 24) || !validToken(shareToken, 16) {
		return ErrDedicatedState
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return e
	}
	u, _, ok := d.session(s, sessionToken)
	if !ok {
		return ErrDedicatedState
	}
	for i, v := range s.shares {
		if v.Token != shareToken {
			continue
		}
		if !u.IsAdmin() && v.CreatedBy != u.Name {
			return ErrDedicatedState
		}
		s.shares = append(s.shares[:i], s.shares[i+1:]...)
		b, e := json.MarshalIndent(s.shares, "", "  ")
		if e != nil || len(b) > 1<<20 || d.state.io.Replace("shares.json", b) != nil {
			return ErrDedicatedState
		}
		return nil
	}
	return ErrDedicatedState
}
