//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/eventrules"
)

const automationInboxPath = "/api/v1/automation/inbox"
const automationInboxDirectory = "automation-admin-inbox"

var errAutomationInboxUnavailable = errors.New("automation admin inbox unavailable")

// Explicit opt-in local panel. No App.New changes, default route registration,
// worker/timer, dispatch or notification delivery. The caller deliberately
// mounts this exact handler; provisioning is explicit and never recreates
// a missing/corrupt existing inbox. NotifyEnabled is a separate opt-in.
type AutomationInboxOptions struct {
	Enabled, NotifyEnabled, Provision bool
	ActorID                           string // trusted configured local admin account for automation
	Capacity                          int
	Retention, AuthorizationMaxAge    time.Duration
	Outbox                            *eventrules.Outbox
	Now                               func() time.Time
}
type AutomationInboxPanel struct {
	mu                                              sync.RWMutex // policy/enable state lease; never hold across inbox.Close
	app                                             *App
	store                                           *Store
	inbox                                           *eventrules.AdminInbox
	outbox                                          *eventrules.Outbox
	enabled, notify                                 bool
	actor, base, targetPath, targetRevision, digest string
	targetInfo                                      os.FileInfo
	now                                             func() time.Time
}

var _ eventrules.InboxAuthority = (*AutomationInboxPanel)(nil)
var _ eventrules.Authorizer = (*AutomationInboxPanel)(nil)

func automationToken(s string, max int) bool {
	if len(s) == 0 || len(s) > max || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func automationDataDir(raw string) (string, error) {
	if raw == "" {
		return "", errAutomationInboxUnavailable
	}
	abs, e := filepath.Abs(raw)
	if e != nil {
		return "", errAutomationInboxUnavailable
	}
	actual, e := filepath.EvalSymlinks(abs)
	if e != nil || actual != abs {
		return "", errAutomationInboxUnavailable
	}
	st, e := os.Lstat(abs)
	if e != nil || !st.IsDir() {
		return "", errAutomationInboxUnavailable
	}
	return abs, nil
}
func automationTarget(path string) (os.FileInfo, string, error) {
	actual, e := filepath.EvalSymlinks(path)
	if e != nil || actual != path {
		return nil, "", errAutomationInboxUnavailable
	}
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, "", errAutomationInboxUnavailable
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || raw.Uid != uint32(os.Geteuid()) {
		return nil, "", errAutomationInboxUnavailable
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(path, &fs) != nil {
		return nil, "", errAutomationInboxUnavailable
	}
	switch uint32(fs.Type) {
	case 0xef53, 0x58465342, 0x9123683e, 0xf2f52010, 0x24051905: // local ext/XFS/BTRFS/F2FS/UBIFS
	default:
		return nil, "", errAutomationInboxUnavailable
	}
	after, e := os.Lstat(path)
	if e != nil || !os.SameFile(st, after) || after.Mode().Perm() != 0700 {
		return nil, "", errAutomationInboxUnavailable
	}
	// Only opaque digest reaches backend config. No raw target path or actor
	// enters the public projection. Changed inode/device/path requires explicit
	// replacement/rebind, never silently reuse another local target.
	b, _ := json.Marshal(struct {
		Kind, Path    string
		Device, Inode uint64
	}{"local-admin-inbox-v1", path, uint64(raw.Dev), uint64(raw.Ino)})
	h := sha256.Sum256(b)
	return st, hex.EncodeToString(h[:]), nil
}
func (a *App) NewAutomationInboxPanel(opt AutomationInboxOptions) (*AutomationInboxPanel, error) {
	// Disabled path touches no app, state directory, auth, or outbox.
	if !opt.Enabled {
		return &AutomationInboxPanel{}, nil
	}
	if a == nil || a.store == nil || opt.Outbox == nil || opt.Now == nil || !automationToken(opt.ActorID, 64) {
		return nil, errAutomationInboxUnavailable
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	base, e := automationDataDir(a.cfg.DataDir)
	if e != nil {
		return nil, e
	}
	target := filepath.Join(base, automationInboxDirectory)
	info, revision, e := automationTarget(target)
	if e != nil {
		return nil, e
	}
	policy, digest, e := opt.Outbox.ConfigurationSnapshot()
	if e != nil {
		return nil, errAutomationInboxUnavailable
	}
	// The appointed writer identity is explicit. Check actual current role
	// at each write; disabled writes need not keep this actor active for reads.
	if opt.NotifyEnabled {
		a.store.mu.Lock()
		ok := automationAdminLocked(a.store, opt.ActorID)
		a.store.mu.Unlock()
		if !ok {
			return nil, errAutomationInboxUnavailable
		}
	}
	p := &AutomationInboxPanel{app: a, store: a.store, outbox: opt.Outbox, enabled: true, notify: opt.NotifyEnabled, actor: opt.ActorID, base: base, targetPath: target, targetRevision: revision, digest: digest, targetInfo: info, now: opt.Now}
	cfg := eventrules.InboxConfig{Policy: policy, ConfigDigest: digest, TargetRevision: revision, Capacity: opt.Capacity, Retention: opt.Retention, AuthorizationMaxAge: opt.AuthorizationMaxAge}
	if opt.Provision {
		p.inbox, e = eventrules.CreateAdminInbox(target, cfg, p, opt.Now)
	} else {
		p.inbox, e = eventrules.OpenAdminInbox(target, cfg, p, opt.Now)
	}
	if e != nil {
		return nil, errAutomationInboxUnavailable
	}
	return p, nil
}
func automationAdminLocked(s *Store, name string) bool {
	count := 0
	valid := false
	for _, u := range s.users {
		if u != nil && u.Name == name {
			count++
			valid = u.IsAdmin() && !u.Disabled
		}
	}
	return count == 1 && valid
}

type automationSessionKey struct{}
type automationSession struct{ Token, Actor string }

func automationSessionLocked(s *Store, token, actor string, now time.Time) bool {
	sess, ok := s.sessions[token]
	return ok && sess.Browser && sess.User == actor && now.Before(sess.Exp) && automationAdminLocked(s, actor)
}
func (p *AutomationInboxPanel) targetLocked() bool {
	if p.app.store != p.store {
		return false
	}
	base, e := automationDataDir(p.app.cfg.DataDir)
	if e != nil || base != p.base {
		return false
	}
	st, revision, e := automationTarget(p.targetPath)
	return e == nil && revision == p.targetRevision && os.SameFile(st, p.targetInfo)
}

// Lock order: panel policy RLock -> App.cfgMu RLock -> Store.mu -> Outbox
// policy/claim mutex. Inbox takes its own lock first and invokes this
// authority; no path holding these locks may call back into the inbox.
// Role/session/config/claim updates cannot interleave with durable insert or
// authorized page snapshot. Use TryLock to fail closed under contention,
// rather than block incoming panel/automation calls on unrelated writers.
func (p *AutomationInboxPanel) grant(ctx context.Context, op eventrules.InboxOperation, actor, revision, digest string, intent *eventrules.Intent, bound bool) (eventrules.InboxGrant, error) {
	fail := func() (eventrules.InboxGrant, error) { return eventrules.InboxGrant{}, eventrules.ErrInboxDenied }
	if p == nil || ctx == nil || ctx.Err() != nil {
		return fail()
	}
	if !p.mu.TryRLock() {
		return fail()
	}
	if !p.enabled || p.app == nil || p.store == nil || p.outbox == nil || digest != p.digest || revision != p.targetRevision || !automationToken(actor, 64) {
		p.mu.RUnlock()
		return fail()
	}
	if !p.app.cfgMu.TryRLock() {
		p.mu.RUnlock()
		return fail()
	}
	if !p.store.mu.TryLock() {
		p.app.cfgMu.RUnlock()
		p.mu.RUnlock()
		return fail()
	}
	unlock := func() { p.store.mu.Unlock(); p.app.cfgMu.RUnlock(); p.mu.RUnlock() }
	if !p.targetLocked() || !automationAdminLocked(p.store, actor) {
		unlock()
		return fail()
	}
	now := p.now()
	switch op {
	case eventrules.InboxRead:
		s, ok := ctx.Value(automationSessionKey{}).(automationSession)
		if !ok || intent != nil || s.Actor != actor || !automationSessionLocked(p.store, s.Token, actor, now) {
			unlock()
			return fail()
		}
	case eventrules.InboxLookup, eventrules.InboxInsert:
		if !p.notify || actor != p.actor || intent == nil || intent.Action != (eventrules.Action{Kind: eventrules.NotifyAdmin}) {
			unlock()
			return fail()
		}
	default:
		unlock()
		return fail()
	}
	releaseOutbox, e := p.outbox.AcquireLocalNotifyAuthority(now, intent, digest, actor, revision, bound)
	if e != nil {
		unlock()
		return fail()
	}
	if ctx.Err() != nil {
		releaseOutbox()
		unlock()
		return fail()
	}
	var once sync.Once
	release := func() { once.Do(func() { releaseOutbox(); unlock() }) }
	return eventrules.InboxGrant{Admin: true, Release: release, Authorization: eventrules.Authorization{ActorID: actor, TargetRevision: revision, ConfigDigest: digest, CheckedAt: now, PolicyCurrent: true, ACLAllowed: true, LocalOnly: true, TargetVerified: true}}, nil
}
func (p *AutomationInboxPanel) AcquireInbox(ctx context.Context, access eventrules.InboxAccess) (eventrules.InboxGrant, error) {
	var in *eventrules.Intent
	if access.Operation != eventrules.InboxRead {
		in = &access.Intent
	}
	return p.grant(ctx, access.Operation, access.ActorID, access.TargetRevision, access.ConfigDigest, in, in != nil)
}

// Revalidate is the dispatcher's pre-binding authorization check. Actual
// inbox readback/insert repeats the same checks and holds the lease through
// durable I/O. Only a current claimed local NotifyAdmin plan can pass.
func (p *AutomationInboxPanel) Revalidate(ctx context.Context, i eventrules.Intent, digest string) (eventrules.Authorization, error) {
	if p == nil {
		return eventrules.Authorization{}, eventrules.ErrInboxDenied
	}
	g, e := p.grant(ctx, eventrules.InboxLookup, p.actor, p.targetRevision, digest, &i, false)
	if e != nil {
		return eventrules.Authorization{}, e
	}
	g.Release()
	return g.Authorization, nil
}

// LocalDispatcher exposes the local inbox and does not create/start a
// dispatch adapter. Caller must explicitly opt in; backup/index are denied
// by this backend. No external communication or production worker.
func (p *AutomationInboxPanel) LocalDispatcher() (eventrules.LocalDispatcher, error) {
	if p == nil {
		return nil, errAutomationInboxUnavailable
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.enabled || !p.notify || p.inbox == nil {
		return nil, errAutomationInboxUnavailable
	}
	return p.inbox, nil
}
func (p *AutomationInboxPanel) DisableNotify() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.notify = false
}
func (p *AutomationInboxPanel) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.enabled = false
	p.notify = false
	in := p.inbox
	p.mu.Unlock()
	if in == nil {
		return nil
	}
	return in.Close()
}

type automationInboxItem struct {
	Seq       uint64    `json:"seq"`
	RecordID  string    `json:"record_id"`
	RuleID    string    `json:"rule_id"`
	CreatedAt time.Time `json:"created_at"`
}
type automationInboxPage struct {
	Items     []automationInboxItem `json:"items"`
	NextSeq   uint64                `json:"next_seq"`
	LatestSeq uint64                `json:"latest_seq"`
	Reset     bool                  `json:"reset"`
	HasMore   bool                  `json:"has_more"`
}

func parseAutomationInboxQuery(raw string) (uint64, int, error) {
	if len(raw) > 256 {
		return 0, 0, errAutomationInboxUnavailable
	}
	q, e := url.ParseQuery(raw)
	if e != nil {
		return 0, 0, errAutomationInboxUnavailable
	}
	var after uint64
	limit := 50
	for k, v := range q {
		if len(v) != 1 {
			return 0, 0, errAutomationInboxUnavailable
		}
		n, e := strconv.ParseUint(v[0], 10, 64)
		if e != nil || strconv.FormatUint(n, 10) != v[0] {
			return 0, 0, errAutomationInboxUnavailable
		}
		switch k {
		case "after":
			after = n
		case "limit":
			if n < 1 || n > 100 {
				return 0, 0, errAutomationInboxUnavailable
			}
			limit = int(n)
		default:
			return 0, 0, errAutomationInboxUnavailable
		}
	}
	return after, limit, nil
}
func (p *AutomationInboxPanel) browserActor(r *http.Request) (automationSession, int) {
	var token string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == cookieName {
			count++
			token = c.Value
		}
	}
	if count != 1 || len(token) != 48 {
		return automationSession{}, http.StatusUnauthorized
	}
	if _, e := hex.DecodeString(token); e != nil {
		return automationSession{}, http.StatusUnauthorized
	}
	// Browser GET is also a bounded, fail-closed read. Do not wait behind
	// an unrelated store mutation before reaching the inbox authority lease.
	if !p.store.mu.TryLock() {
		return automationSession{}, http.StatusServiceUnavailable
	}
	defer p.store.mu.Unlock()
	sess, ok := p.store.sessions[token]
	if !ok || !sess.Browser || !p.now().Before(sess.Exp) {
		return automationSession{}, http.StatusUnauthorized
	}
	if !automationAdminLocked(p.store, sess.User) {
		return automationSession{}, http.StatusForbidden
	}
	return automationSession{token, sess.User}, 0
}
func (p *AutomationInboxPanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Cookie, Origin, Sec-Fetch-Site, Referer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if p == nil {
		http.NotFound(w, r)
		return
	}
	p.mu.RLock()
	enabled := p.enabled
	in := p.inbox
	p.mu.RUnlock()
	if !enabled || in == nil || r.URL.Path != automationInboxPath || r.URL.EscapedPath() != automationInboxPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if !p.app.browserMutationContextAllowed(r) || !p.app.sameOriginOrBrowserRead(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s, status := p.browserActor(r)
	if status != 0 {
		if status == http.StatusServiceUnavailable {
			http.Error(w, "automation inbox unavailable", status)
		} else {
			http.Error(w, http.StatusText(status), status)
		}
		return
	}
	after, limit, e := parseAutomationInboxQuery(r.URL.RawQuery)
	if e != nil {
		http.Error(w, "invalid cursor or limit", http.StatusBadRequest)
		return
	}
	// The session token stays in private request context only; backend
	// authorizes it again while holding the same actual current store lock.
	ctx := context.WithValue(r.Context(), automationSessionKey{}, s)
	page, e := in.Page(ctx, s.Actor, after, limit)
	if e != nil {
		http.Error(w, "automation inbox unavailable", http.StatusServiceUnavailable)
		return
	}
	out := automationInboxPage{Items: make([]automationInboxItem, 0, len(page.Items)), NextSeq: page.NextSeq, LatestSeq: page.LatestSeq, Reset: page.Reset, HasMore: page.HasMore}
	for _, i := range page.Items {
		out.Items = append(out.Items, automationInboxItem{i.Seq, i.RecordID, i.RuleID, i.CreatedAt})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(out)
}
