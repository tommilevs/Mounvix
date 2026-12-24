package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

const dedicatedSessionCookie = "__Host-mvx-dedicated"
const dedicatedShareCookie = "__Host-mvx-share"

// DedicatedCookieAuth is an explicit dedicated fixture/service contract.
// It does not register routes, trust forwarded headers or enable App.New.
// Its session and share cookie keys expire on restart, as legacy sessions.
type DedicatedCookieAuth struct {
	store *DedicatedIdentityStore
	key   [32]byte
	pin   func(Root, string) (func() error, func() error, error)
}

func NewDedicatedCookieAuth(store *DedicatedIdentityStore) (*DedicatedCookieAuth, error) {
	if store == nil || store.state == nil {
		return nil, ErrDedicatedState
	}
	a := &DedicatedCookieAuth{store: store, pin: pinDedicatedShare}
	if _, e := rand.Read(a.key[:]); e != nil {
		return nil, ErrDedicatedState
	}
	return a, nil
}

// The actual guard verifies root UUID/marker and the current exact mount.
// The bound descriptor stays open until publication has been rechecked.
func pinDedicatedShare(root Root, rel string) (func() error, func() error, error) {
	if root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || !validSharePath(rel) {
		return nil, nil, ErrDedicatedState
	}
	p, e := volumeguard.Open(*root.VolumeGuard)
	if e != nil {
		return nil, nil, ErrDedicatedState
	}
	info, e := p.Stat(rel)
	if e != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
		_ = p.Close()
		return nil, nil, ErrDedicatedState
	}
	verify := func() error {
		if p.VerifyCurrentMount(*root.VolumeGuard) != nil {
			return ErrDedicatedState
		}
		now, e := p.Stat(rel)
		if e != nil || !volumeguard.SameProofMetadata(info, now) {
			return ErrDedicatedState
		}
		return nil
	}
	return verify, p.Close, nil
}

func secureDedicatedRequest(r *http.Request, mutation bool) bool {
	if r == nil || r.TLS == nil || r.Host == "" || strings.ContainsAny(r.Host, "/\\\r\n") {
		return false
	}
	if mutation {
		return r.Header.Get("Origin") == "https://"+r.Host
	}
	return true
}
func oneDedicatedCookie(r *http.Request, name string) (string, bool) {
	if !secureDedicatedRequest(r, false) {
		return "", false
	}
	cs := r.CookiesNamed(name)
	if len(cs) != 1 || cs[0].Value == "" {
		return "", false
	}
	return cs[0].Value, true
}
func newDedicatedCookie(name, value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge}
}

// LoginCookie must be invoked by an explicit POST handler over direct HTTPS
// with exact same Origin. No raw bearer outside the returned HttpOnly cookie.
func (a *DedicatedCookieAuth) LoginCookie(r *http.Request, name, password string) (*http.Cookie, error) {
	if a == nil || !secureDedicatedRequest(r, true) || r.Method != http.MethodPost {
		return nil, ErrDedicatedState
	}
	tok, e := a.store.Login(name, password, true)
	if e != nil {
		return nil, e
	}
	return newDedicatedCookie(dedicatedSessionCookie, tok, 12*60*60), nil
}
func (a *DedicatedCookieAuth) AuthorizeRequest(r *http.Request, root string, write bool) (DedicatedPrincipal, error) {
	if a == nil || !secureDedicatedRequest(r, write) {
		return DedicatedPrincipal{}, ErrDedicatedState
	}
	tok, ok := oneDedicatedCookie(r, dedicatedSessionCookie)
	if !ok {
		return DedicatedPrincipal{}, ErrDedicatedState
	}
	p, e := a.store.Authorize(tok, root, write)
	if e != nil || !p.Browser {
		return DedicatedPrincipal{}, ErrDedicatedState
	}
	return p, nil
}
func (a *DedicatedCookieAuth) LogoutCookie(r *http.Request) (*http.Cookie, error) {
	if a == nil || !secureDedicatedRequest(r, true) || r.Method != http.MethodPost {
		return nil, ErrDedicatedState
	}
	tok, ok := oneDedicatedCookie(r, dedicatedSessionCookie)
	if !ok {
		return nil, ErrDedicatedState
	}
	a.store.RevokeSession(tok)
	return newDedicatedCookie(dedicatedSessionCookie, "", -1), nil
}

type DedicatedShareCreate struct {
	Root        string
	Path        string
	TTL         time.Duration
	Password    string
	AllowUpload bool
}

// CreateShare validates current browser session/ACL under the same mutex as
// config and users, pins and rechecks the exact guarded path, creates one
// bounded read-only share, and exposes the bearer only in the creation result.
// Existing guarded write admission is disabled: AllowUpload fails closed.
func (a *DedicatedCookieAuth) CreateShare(r *http.Request, in DedicatedShareCreate) (share.Share, error) {
	if a == nil || !secureDedicatedRequest(r, true) || r.Method != http.MethodPost || in.AllowUpload || !validSharePath(in.Path) || in.TTL <= 0 || in.TTL > 7*24*time.Hour || len(in.Password) > 72 {
		return share.Share{}, ErrDedicatedState
	}
	tok, ok := oneDedicatedCookie(r, dedicatedSessionCookie)
	if !ok {
		return share.Share{}, ErrDedicatedState
	}
	d := a.store
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return share.Share{}, e
	}
	u, v, ok := d.session(s, tok)
	root, exists := s.roots[in.Root]
	if !ok || !v.browser || !exists || !permission(u, root, false) || len(s.shares) >= maxDedicatedShares {
		return share.Share{}, ErrDedicatedState
	}
	verify, closePin, e := a.pin(root, in.Path)
	if e != nil || verify == nil || closePin == nil {
		return share.Share{}, ErrDedicatedState
	}
	defer closePin()
	var raw [16]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return share.Share{}, ErrDedicatedState
	}
	newToken := hex.EncodeToString(raw[:])
	for _, v := range s.shares {
		if v.Token == newToken {
			return share.Share{}, ErrDedicatedState
		}
	}
	now := time.Now()
	entry := share.Share{Token: newToken, Root: in.Root, Path: in.Path, CreatedBy: u.Name, CreatedAt: now, ExpiresAt: now.Add(in.TTL)}
	if in.Password != "" {
		hash, e := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if e != nil {
			return share.Share{}, ErrDedicatedState
		}
		entry.PasswordHash = string(hash)
	}
	s.shares = append(s.shares, &entry)
	b, e := json.MarshalIndent(s.shares, "", "  ")
	if e != nil || len(b) > 1<<20 || verify() != nil {
		return share.Share{}, ErrDedicatedState
	}
	if e = d.state.io.Replace("shares.json", b); e != nil {
		return share.Share{}, ErrDedicatedState
	}
	if verify() != nil {
		// Do not return an uncertain bearer. Best-effort revoke exact new record
		// under the same mutex; if storage disappeared, caller must reconcile.
		prior, _ := json.MarshalIndent(s.shares[:len(s.shares)-1], "", "  ")
		_ = d.state.io.Replace("shares.json", prior)
		return share.Share{}, ErrDedicatedState
	}
	entry.PasswordHash = ""
	return entry, nil
}
func (a *DedicatedCookieAuth) shareMAC(v *share.Share, u *User) string {
	// Authenticate full current record and creator fingerprint. No bearer or
	// raw user hash is embedded in the resulting cookie.
	mac := hmac.New(sha256.New, a.key[:])
	b, _ := json.Marshal(v)
	mac.Write(b)
	stamp := userStamp(u)
	mac.Write(stamp[:])
	return hex.EncodeToString(mac.Sum(nil))
}
func (a *DedicatedCookieAuth) shareRecord(s identitySnapshot, tok string) (*share.Share, *User, bool) {
	if !validToken(tok, 16) {
		return nil, nil, false
	}
	for _, v := range s.shares {
		if v.Token != tok {
			continue
		}
		u := s.find(v.CreatedBy)
		if !time.Now().Before(v.ExpiresAt) || !permission(u, s.roots[v.Root], false) {
			return nil, nil, false
		}
		return v, u, true
	}
	return nil, nil, false
}

// UnlockShareCookie checks password (when configured) and current creator
// access, then returns a short-lived session cookie bound to this record.
func (a *DedicatedCookieAuth) UnlockShareCookie(r *http.Request, tok, password string) (*http.Cookie, error) {
	if a == nil || !secureDedicatedRequest(r, true) || r.Method != http.MethodPost || len(password) > 72 {
		return nil, ErrDedicatedState
	}
	d := a.store
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return nil, e
	}
	v, u, ok := a.shareRecord(s, tok)
	if !ok || v.PasswordHash != "" && bcrypt.CompareHashAndPassword([]byte(v.PasswordHash), []byte(password)) != nil {
		return nil, ErrDedicatedState
	}
	return newDedicatedCookie(dedicatedShareCookie, a.shareMAC(v, u), 0), nil
}
func (a *DedicatedCookieAuth) AuthorizeShareRequest(r *http.Request, tok string) (share.Share, error) {
	if a == nil || !secureDedicatedRequest(r, false) || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return share.Share{}, ErrDedicatedState
	}
	cookie, ok := oneDedicatedCookie(r, dedicatedShareCookie)
	if !ok || !validToken(cookie, 32) {
		return share.Share{}, ErrDedicatedState
	}
	d := a.store
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return share.Share{}, e
	}
	v, u, ok := a.shareRecord(s, tok)
	if !ok || !hmac.Equal([]byte(cookie), []byte(a.shareMAC(v, u))) {
		return share.Share{}, ErrDedicatedState
	}
	// Current mount/path proof is checked here and must again be held during
	// actual content I/O; no ambient path read or content response occurs here.
	verify, closePin, e := a.pin(s.roots[v.Root], v.Path)
	if e != nil || verify == nil || closePin == nil {
		return share.Share{}, ErrDedicatedState
	}
	defer closePin()
	if verify() != nil {
		return share.Share{}, ErrDedicatedState
	}
	out := *v
	out.Token = ""
	out.PasswordHash = ""
	return out, nil
}
