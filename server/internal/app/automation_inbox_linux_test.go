//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/eventrules"
)

func automationFixture(t *testing.T, notify bool) (*App, *eventrules.Outbox, *AutomationInboxPanel, AutomationInboxOptions) {
	t.Helper()
	dir := t.TempDir()
	s, e := NewStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if s.auditF != nil {
			s.auditF.Close()
		}
	})
	for _, u := range []struct{ name, role string }{{"fixture-writer", "admin"}, {"fixture-reader", "user"}} {
		if e = s.AddUser(u.name, "fixture-pass", u.role); e != nil {
			t.Fatal(e)
		}
	}
	a := &App{cfg: Config{DataDir: dir, PublicScheme: "http"}, store: s}
	outDir := filepath.Join(dir, "fixture-outbox")
	if e = os.Mkdir(outDir, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(dir, automationInboxDirectory), 0700); e != nil {
		t.Fatal(e)
	}
	policy := eventrules.DefaultPolicy()
	rules := []eventrules.Rule{{ID: "fixture-rule", Enabled: true, Kind: eventrules.UploadDone, Action: eventrules.Action{Kind: eventrules.NotifyAdmin}, PerMinute: policy.GlobalPerMinute, PerDay: policy.GlobalPerDay}}
	o, e := eventrules.CreateOutbox(outDir, policy, rules, eventrules.Catalog{}, eventrules.DeliveryPolicy{Lease: 30 * time.Second, MaxAttempts: 2, MaxRetry: time.Minute})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { o.Close() })
	opt := AutomationInboxOptions{Enabled: true, NotifyEnabled: notify, Provision: true, ActorID: "fixture-writer", Capacity: 8, Retention: 24 * time.Hour, AuthorizationMaxAge: time.Second, Outbox: o, Now: time.Now}
	p, e := a.NewAutomationInboxPanel(opt)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	return a, o, p, opt
}
func automationEvent(t *testing.T, o *eventrules.Outbox, id string) eventrules.Intent {
	t.Helper()
	now := time.Now()
	e := eventrules.NewRootEvent(id, eventrules.UploadDone, now, eventrules.Payload{Upload: &eventrules.UploadPayload{RootID: "private-root-fixture", SizeKnown: true, Bytes: 10, HTTPStatus: 201}})
	r, err := o.EvaluateAndCommit(now, e, eventrules.Admit)
	if err != nil || len(r.Intents) != 1 {
		t.Fatal(r, err)
	}
	return r.Intents[0]
}
func automationDispatch(t *testing.T, o *eventrules.Outbox, p *AutomationInboxPanel) *eventrules.DispatchAdapter {
	t.Helper()
	local, e := p.LocalDispatcher()
	if e != nil {
		t.Fatal(e)
	}
	d, e := eventrules.NewDispatchAdapter(o, p, local, time.Now, eventrules.DispatchConfig{Enabled: true, RetryDelay: time.Second, AuthorizationMaxAge: time.Second})
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func automationRequest(p http.Handler, method, path, cookie, origin, fetch string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://example.test"+path, nil)
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if fetch != "" {
		r.Header.Set("Sec-Fetch-Site", fetch)
	}
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	return w
}
func automationPage(t *testing.T, p http.Handler, token string) automationInboxPage {
	t.Helper()
	w := automationRequest(p, http.MethodGet, automationInboxPath, token, "", "same-origin")
	if w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body.String())
	}
	var page automationInboxPage
	if e := json.Unmarshal(w.Body.Bytes(), &page); e != nil {
		t.Fatal(e)
	}
	return page
}
func TestAutomationInboxPanelDisabledAndBrowserAdminOnly(t *testing.T) {
	off, e := (*App)(nil).NewAutomationInboxPanel(AutomationInboxOptions{})
	if e != nil {
		t.Fatal(e)
	}
	if w := automationRequest(off, http.MethodGet, automationInboxPath, "", "", "same-origin"); w.Code != 404 {
		t.Fatal(w.Code)
	}
	a, _, p, _ := automationFixture(t, false)
	admin := a.store.CreateBrowserSession("admin")
	reader := a.store.CreateBrowserSession("fixture-reader")
	native := a.store.CreateSession("admin")
	for _, tc := range []struct {
		method, path, token, origin, fetch string
		want                               int
	}{
		{http.MethodGet, automationInboxPath, "", "", "same-origin", 401},
		{http.MethodGet, automationInboxPath, reader, "", "same-origin", 403},
		{http.MethodGet, automationInboxPath, native, "", "same-origin", 401},
		{http.MethodGet, automationInboxPath, admin, "http://evil.test", "", 403},
		{http.MethodGet, automationInboxPath, admin, "", "", 403},
		{http.MethodGet, automationInboxPath, admin, "http://example.test", "same-site", 403},
		{http.MethodGet, automationInboxPath + "?limit=101", admin, "", "same-origin", 400},
		{http.MethodGet, automationInboxPath + "?after=0&after=1", admin, "", "same-origin", 400},
		{http.MethodGet, automationInboxPath + "?other=1", admin, "", "same-origin", 400},
		{http.MethodPost, automationInboxPath, admin, "", "same-origin", 405},
		{http.MethodGet, automationInboxPath + "/", admin, "", "same-origin", 404},
		{http.MethodGet, automationInboxPath, admin, "", "same-origin", 200},
	} {
		w := automationRequest(p, tc.method, tc.path, tc.token, tc.origin, tc.fetch)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(tc, w.Code, w.Body.String())
		}
	}
	if _, e = p.LocalDispatcher(); e == nil {
		t.Fatal("disabled notification dispatch available")
	}
	a.store.DropSession(admin)
	if w := automationRequest(p, http.MethodGet, automationInboxPath, admin, "", "same-origin"); w.Code != 401 {
		t.Fatal(w.Code)
	}
}
func TestAutomationInboxActualAuthorityDispatchAndDurableProjection(t *testing.T) {
	a, o, p, opt := automationFixture(t, true)
	intent := automationEvent(t, o, "private-trigger-fixture")
	// Even trusted code cannot insert an unclaimed/arbitrary plan through the
	// actual local backend. The typed dispatch path must bind the durable claim.
	local, e := p.LocalDispatcher()
	if e != nil {
		t.Fatal(e)
	}
	q := eventrules.DispatchRequest{Intent: intent, ActorID: "fixture-writer", TargetRevision: p.targetRevision}
	if _, e = local.NotifyAdmin(context.Background(), q); !errors.Is(e, eventrules.ErrInboxDenied) {
		t.Fatal(e)
	}
	d := automationDispatch(t, o, p)
	result, e := d.Step(context.Background())
	if e != nil || result.Delivery.Status != eventrules.Acknowledged || result.Delivery.ReceiptID == "" {
		t.Fatal(result, e)
	}
	if r, e := d.Step(context.Background()); e != nil || r.Claimed {
		t.Fatal(r, e)
	}
	admin := a.store.CreateBrowserSession("admin")
	page := automationPage(t, p, admin)
	if len(page.Items) != 1 || page.Items[0].RecordID != result.Delivery.ReceiptID || page.Items[0].RuleID != "fixture-rule" || page.LatestSeq != 1 {
		t.Fatal(page)
	}
	w := automationRequest(p, http.MethodGet, automationInboxPath, admin, "", "same-origin")
	for _, secret := range []string{"fixture-writer", "private-trigger-fixture", "private-root-fixture", p.targetPath, p.targetRevision, p.digest, intent.ID, admin} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("private field leaked")
		}
	}
	if e = p.Close(); e != nil {
		t.Fatal(e)
	}
	opt.Provision = false
	reopened, e := a.NewAutomationInboxPanel(opt)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	page = automationPage(t, reopened, admin)
	if len(page.Items) != 1 || page.Items[0].RecordID != result.Delivery.ReceiptID {
		t.Fatal(page)
	}
}
func TestAutomationInboxRoleRevocationAndPolicyTargetChanges(t *testing.T) {
	a, o, p, _ := automationFixture(t, true)
	admin := a.store.CreateBrowserSession("admin")
	first := automationEvent(t, o, "one")
	_ = first
	a.store.ToggleUser("fixture-writer")
	d := automationDispatch(t, o, p)
	r, e := d.Step(context.Background())
	if e != nil || r.Delivery.Status != eventrules.Quarantined {
		t.Fatal(r, e)
	}
	if page := automationPage(t, p, admin); len(page.Items) != 0 {
		t.Fatal(page)
	}
	a.store.ToggleUser("fixture-writer")
	automationEvent(t, o, "two")
	r, e = d.Step(context.Background())
	if e != nil || r.Delivery.Status != eventrules.Acknowledged {
		t.Fatal(r, e)
	}
	reader := a.store.CreateBrowserSession("fixture-writer")
	if page := automationPage(t, p, reader); len(page.Items) != 1 {
		t.Fatal(page)
	}
	a.store.ToggleUser("fixture-writer")
	if w := automationRequest(p, http.MethodGet, automationInboxPath, reader, "", "same-origin"); w.Code != 403 {
		t.Fatal(w.Code)
	}
	a.store.ToggleUser("fixture-writer")
	// Explicit policy revocation overrides any still-cached dispatcher handle.
	p.DisableNotify()
	automationEvent(t, o, "three")
	r, e = d.Step(context.Background())
	if e != nil || r.Delivery.Status != eventrules.Quarantined {
		t.Fatal(r, e)
	}
	if page := automationPage(t, p, admin); len(page.Items) != 1 {
		t.Fatal(page)
	}
	// Current target identity cannot be replaced with another private inode.
	old := p.targetPath + ".original"
	if e = os.Rename(p.targetPath, old); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(p.targetPath, 0700); e != nil {
		t.Fatal(e)
	}
	if w := automationRequest(p, http.MethodGet, automationInboxPath, admin, "", "same-origin"); w.Code != 503 {
		t.Fatal(w.Code)
	}
	if e = os.Remove(p.targetPath); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(old, p.targetPath); e != nil {
		t.Fatal(e)
	}
	a.cfgMu.Lock()
	original := a.cfg.DataDir
	a.cfg.DataDir = filepath.Join(original, "other")
	a.cfgMu.Unlock()
	if w := automationRequest(p, http.MethodGet, automationInboxPath, admin, "", "same-origin"); w.Code != 503 {
		t.Fatal(w.Code)
	}
	a.cfgMu.Lock()
	a.cfg.DataDir = original
	a.cfgMu.Unlock()
}
func TestAutomationInboxCurrentSessionAndStoreLease(t *testing.T) {
	a, _, p, _ := automationFixture(t, false)
	token := a.store.CreateBrowserSession("fixture-writer")
	ctx := context.WithValue(context.Background(), automationSessionKey{}, automationSession{token, "fixture-writer"})
	access := eventrules.InboxAccess{Operation: eventrules.InboxRead, ActorID: "fixture-writer", TargetRevision: p.targetRevision, ConfigDigest: p.digest}
	grant, e := p.AcquireInbox(ctx, access)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { a.store.ToggleUser("fixture-writer"); close(done) }()
	select {
	case <-done:
		t.Fatal("role revocation interleaved with authorization lease")
	case <-time.After(20 * time.Millisecond):
	}
	grant.Release()
	grant.Release() // idempotent lock release
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("role lock leaked")
	}
	if _, e = p.inbox.Page(ctx, "fixture-writer", 0, 10); !errors.Is(e, eventrules.ErrInboxDenied) {
		t.Fatal(e)
	}
	a.store.ToggleUser("fixture-writer")
	a.store.DropSession(token)
	if _, e = p.inbox.Page(ctx, "fixture-writer", 0, 10); !errors.Is(e, eventrules.ErrInboxDenied) {
		t.Fatal(e)
	}
}
