package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

type verificationFixtureFile struct {
	*bytes.Reader
	stamp backup.ScrubStamp
}

func (f verificationFixtureFile) Snapshot() (backup.ScrubStamp, error) { return f.stamp, nil }
func (f verificationFixtureFile) Close() error                         { return nil }
func verificationFixtureOpen(data []byte, token string, calls *int) backup.ScrubOpen {
	return func(_ context.Context, _ string) (backup.ScrubReadFile, error) {
		(*calls)++
		return verificationFixtureFile{Reader: bytes.NewReader(data), stamp: backup.ScrubStamp{Size: int64(len(data)), Token: token}}, nil
	}
}
func makeVerificationFixtureManifest(t *testing.T) ([]byte, []byte, backup.ScrubOpen, *int) {
	t.Helper()
	count := new(int)
	data := []byte("synthetic proof data")
	src := verificationFixtureOpen(data, "secret-source-token", count)
	dst := verificationFixtureOpen(data, "secret-target-token", count)
	key := bytes.Repeat([]byte{7}, 32)
	b, e := backup.NewManifestBuilder("fixture-gen", []backup.ManifestInput{{Path: "secret-file", Kind: backup.ScrubFileKind}})
	if e != nil {
		t.Fatal(e)
	}
	r, e := b.Step(context.Background(), backup.ManifestBuildCursor{}, backup.DefaultScrubBudget(), src, dst, key)
	if e != nil || r.Manifest == nil {
		t.Fatalf("fixture manifest %v", e)
	}
	raw, e := json.Marshal(r.Manifest)
	if e != nil {
		t.Fatal(e)
	}
	return raw, key, dst, count
}
func TestBackupVerificationDefaultDisabledAndAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	a.registerBackupVerificationAPI(false, nil)
	req := httptest.NewRequest(http.MethodGet, "http://example.test"+backupVerificationAPIPath, nil)
	if _, pattern := a.mux.Handler(req); pattern == backupVerificationAPIPath {
		t.Fatal("enabled by default")
	}
	a.registerBackupVerificationAPI(true, nil)
	if e := a.store.AddUser("qa-verification-reader", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	reader := a.store.CreateSession("qa-verification-reader")
	admin := a.store.CreateSession("admin")
	call := func(method, path, session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://example.test"+path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		session string
		status  int
	}{{"", 401}, {reader, 403}, {admin, 200}} {
		w := call(http.MethodGet, backupVerificationAPIPath, tc.session)
		if w.Code != tc.status {
			t.Fatalf("status %d want %d", w.Code, tc.status)
		}
		if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatal("private report cacheable")
		}
		if tc.status != 200 {
			continue
		}
		var report backupVerificationResponse
		if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil {
			t.Fatal(e)
		}
		if report.CurrentIntegrity != backup.VerificationUnknown || report.Scrub.LastObservation.Status != backup.VerificationUnknown || report.Restore.LastObservation.Status != backup.VerificationUnknown || report.Scrub.LastObservation.ManifestAuthenticated {
			t.Fatal("unconfigured legacy backup claimed verified")
		}
	}
	if w := call(http.MethodHead, backupVerificationAPIPath, admin); w.Code != 405 || w.Header().Get("Allow") != "GET" {
		t.Fatalf("non-GET accepted %d", w.Code)
	}
	if w := call(http.MethodGet, backupVerificationAPIPath+"?path=secret-file", admin); w.Code != 400 || strings.Contains(w.Body.String(), "secret-file") {
		t.Fatal("query echoed or accepted")
	}
}
func TestBackupVerificationAuthenticatedSnapshotNoRequestWork(t *testing.T) {
	raw, key, open, calls := makeVerificationFixtureManifest(t)
	session, e := backup.NewOperatorScrubSession(bytes.NewReader(raw), "fixture-gen", "fixture-run", "secret-target", key)
	if e != nil {
		t.Fatal(e)
	}
	c, v, e := session.Step(context.Background(), backup.OperatorScrubCursor{}, backup.DefaultScrubBudget(), func(context.Context, string) error { return nil }, open, key)
	if e != nil || v.Status != backup.VerificationVerified {
		t.Fatalf("fixture scrub %v", e)
	}
	view := newBackupVerificationView(session)
	if e := view.publishScrub(c, key); e != nil {
		t.Fatal(e)
	}
	if e := view.publishScrub(backup.OperatorScrubCursor{}, key); e == nil {
		t.Fatal("stale observation replaced verified cycle")
	}
	a, _ := newTestApp(t)
	a.registerBackupVerificationAPI(true, view)
	admin := a.store.CreateSession("admin")
	before := *calls
	read := func() backupVerificationResponse {
		req := httptest.NewRequest(http.MethodGet, "http://example.test"+backupVerificationAPIPath, nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: admin})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("status %d", w.Code)
		}
		for _, s := range []string{"secret-file", "secret-target", "secret-source", "sha256", "hash_state", "cursor"} {
			if strings.Contains(w.Body.String(), s) {
				t.Fatalf("leaked %s", s)
			}
		}
		var r backupVerificationResponse
		if e := json.Unmarshal(w.Body.Bytes(), &r); e != nil {
			t.Fatal(e)
		}
		return r
	}
	for i := 0; i < 5; i++ {
		r := read()
		if r.CurrentIntegrity != backup.VerificationUnknown || r.Scrub.LastObservation.Status != backup.VerificationVerified || r.Scrub.PublishedUnix <= 0 || r.Restore.LastObservation.Status != backup.VerificationUnknown {
			t.Fatal("incorrect historical report")
		}
	}
	if *calls != before {
		t.Fatal("HTTP request invoked backup reader")
	}
	forged := c
	forged.Verified = 0
	forged.Unknown = 1
	if e := view.publishScrub(forged, key); e == nil {
		t.Fatal("forged state published")
	}
	if r := read(); r.Scrub.LastObservation.Status != backup.VerificationUnknown {
		t.Fatal("invalid proof retained success")
	}
	view.invalidate()
	if e := view.publishScrub(c, key); e == nil {
		t.Fatal("invalidated binding resurrected")
	}
	if r := read(); r.Scrub.LastObservation.Status != backup.VerificationUnknown {
		t.Fatal("invalidated proof reported")
	}
}
