//go:build linux

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func TestGuardedMetadataSearch(t *testing.T) {
	f := newZIPPinFixture(t)
	d := filepath.Join(f.dir, "docs")
	fixed := time.Date(2026, 1, 1, 12, 0, 0, 123, time.UTC)
	for name, content := range map[string]string{"Alpha.TXT": "12345", "beta.bin": "123456789"} {
		p := filepath.Join(d, name)
		if e := os.WriteFile(p, []byte(content), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chtimes(p, fixed, fixed); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Mkdir(filepath.Join(d, "nested"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "nested", "inside.txt"), []byte("nested"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(d, ".mounvix-trash"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("Alpha.TXT", filepath.Join(d, "link.txt")); e != nil {
		t.Fatal(e)
	}
	if e := os.Link(filepath.Join(f.dir, volumeguard.MarkerName), filepath.Join(d, "hidden.txt")); e != nil {
		t.Fatal(e)
	}
	body := `{"root":"share","subdir":"docs","kind":"file","extension":"txt","name_contains":"ALPHA","min_bytes":5,"max_bytes":5,"modified_after":"2026-01-01T12:00:00Z","modified_before":"2026-01-02T00:00:00Z"}`
	req := func(b, s string) *http.Request {
		r := zipFixtureRequest(b, s)
		r.URL.Path = "/api/v1/search/metadata"
		return r
	}
	call := func(b, s string, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error), admit usageMapAdmission) *zipFixtureResponse {
		w := newZipFixtureResponse()
		f.a.serveGuardedMetadataSearch(w, req(b, s), open, admit)
		return w
	}
	if w := call(body, f.session, f.open, nil); w.Code != 404 {
		t.Fatal("enabled by default", w.Code)
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedMetadataSearchEnabled = true
	f.a.cfgMu.Unlock()
	if w := call(body, "", f.open, nil); w.Code != 401 {
		t.Fatal("anonymous", w.Code)
	}
	for _, b := range []string{
		`{"root":"share","subdir":".","kind":"file"}`, `{"root":"share","subdir":"../docs","kind":"file"}`,
		`{"root":"share","subdir":"docs"}`,
		`{"root":"share","subdir":"docs","kind":"file","kind":"directory"}`,
		`{"root":"share","subdir":"docs","extension":"../x"}`,
		`{"root":"share","subdir":"docs","min_bytes":-1}`,
		`{"root":"share","subdir":"docs","min_bytes":6,"max_bytes":5}`,
		`{"root":"share","subdir":"docs","min_bytes":1.5}`,
		`{"root":"share","subdir":"docs","modified_after":"2026-01-01"}`,
		`{"root":"share","subdir":"docs","modified_after":"2026-01-02T00:00:00Z","modified_before":"2026-01-01T00:00:00Z"}`,
		`{"root":"share","subdir":"docs","kind":"directory","max_bytes":1}`,
		`{"root":"share","subdir":"docs","kind":null}`,
	} {
		if w := call(b, f.session, f.open, nil); w.Code != 400 {
			t.Fatalf("invalid request accepted %d", w.Code)
		}
	}
	if w := call(`{"root":"share","subdir":"b.bin","kind":"file"}`, f.session, f.open, nil); w.Code != 503 || strings.Contains(w.Body.String(), "b.bin") {
		t.Fatal("non-directory exposed", w.Code)
	}
	acquired, released := 0, 0
	lease := func(ctx context.Context, id volumeguard.Identity, mount uint64) (func(), error) {
		if ctx.Err() != nil || id != f.id || mount == 0 {
			t.Fatal("wrong resource identity")
		}
		acquired++
		return func() { released++ }, nil
	}
	w := call(body, f.session, f.open, lease)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || strings.Contains(w.Body.String(), f.dir) || strings.Contains(w.Body.String(), "hidden.txt") || strings.Contains(w.Body.String(), "link.txt") || strings.Contains(w.Body.String(), "inside.txt") || strings.Contains(w.Body.String(), "mounvix-trash") {
		t.Fatal("unexpected response/private scope", w.Code, w.Body.String())
	}
	var report metadataSearchReport
	if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil {
		t.Fatal(e)
	}
	if report.Complete || len(report.Reasons) == 0 || len(report.Items) != 1 || report.Items[0].Name != "Alpha.TXT" || report.Items[0].Size == nil || *report.Items[0].Size != 5 || !report.Items[0].Modified.Equal(fixed) {
		t.Fatalf("filter/proof mismatch %+v", report)
	}
	if acquired != 1 || released != 1 {
		t.Fatal("lease not retained/released")
	}
	for _, name := range []string{"link.txt", "hidden.txt"} {
		if e := os.Remove(filepath.Join(d, name)); e != nil {
			t.Fatal(e)
		}
	}
	w = call(body, f.session, f.open, nil)
	if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil || w.Code != 200 || !report.Complete || len(report.Items) != 1 {
		t.Fatal("complete valid filter", w.Code, w.Body.String(), e)
	}
	w = call(`{"root":"share","subdir":"docs","kind":"directory"}`, f.session, f.open, nil)
	if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil || w.Code != 200 || !report.Complete || len(report.Items) != 1 || report.Items[0].Name != "nested" || report.Items[0].Size != nil {
		t.Fatal("directory type/size", w.Code, w.Body.String(), e)
	}
	w = call(`{"root":"share","subdir":"docs","kind":"file","name_contains":"nonexistent"}`, f.session, f.open, nil)
	if e := json.Unmarshal(w.Body.Bytes(), &report); e != nil || w.Code != 200 || !report.Complete || len(report.Items) != 0 {
		t.Fatal("observed empty result", w.Code, w.Body.String(), e)
	}
	denied := func(context.Context, volumeguard.Identity, uint64) (func(), error) {
		return nil, errors.New("private reason")
	}
	if w = call(body, f.session, f.open, denied); w.Code != 503 || strings.Contains(w.Body.String(), "private reason") {
		t.Fatal("admission bypass")
	}
	usageMapGate.Lock()
	w = call(body, f.session, f.open, nil)
	usageMapGate.Unlock()
	if w.Code != 429 {
		t.Fatal("shared scan gate bypass")
	}
	calls := 0
	revoke := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			f.a.store.SetACL("zip-reader", map[string]string{})
		}
		return f.open(id)
	}
	if w = call(body, f.session, revoke, nil); w.Code != 403 || strings.Contains(w.Body.String(), "Alpha") {
		t.Fatal("late revoke", w.Code, w.Body.String())
	}
	f.a.store.SetACL("zip-reader", map[string]string{"share": "r"})
	other := t.TempDir()
	if e := os.WriteFile(filepath.Join(other, volumeguard.MarkerName), []byte(f.id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	calls = 0
	replace := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			return pinZIPFixture(other, id)
		}
		return f.open(id)
	}
	if w = call(body, f.session, replace, nil); w.Code != 503 {
		t.Fatal("replacement mount accepted", w.Code)
	}
	calls = 0
	changed := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			p := filepath.Join(d, "Alpha.TXT")
			if e := os.WriteFile(p, []byte("54321"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chtimes(p, fixed, fixed); e != nil {
				t.Fatal(e)
			}
		}
		return f.open(id)
	}
	if w = call(body, f.session, changed, nil); w.Code != 503 || strings.Contains(w.Body.String(), "Alpha") {
		t.Fatal("mtime-restored stale result accepted", w.Code, w.Body.String())
	}
	w = newZipFixtureResponse()
	f.a.ServeHTTP(w, req(body, f.session))
	if w.Code != 503 {
		t.Fatal("real route accepted synthetic mount", w.Code)
	}
}
func TestMetadataSearchBounds(t *testing.T) {
	f := newZIPPinFixture(t)
	d := filepath.Join(f.dir, "docs")
	for _, name := range []string{"b.txt", "c.txt", "d.txt"} {
		if e := os.WriteFile(filepath.Join(d, name), []byte("x"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	p, e := f.open(f.id)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	expected, e := p.Stat("docs")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	fixed := func() time.Time { return now }
	ok := func() error { return nil }
	q := metadataSearchRequest{root: "share", subdir: "docs", kind: "file"}
	run := func(entries, results int, deadline time.Time) (metadataSearchReport, []metadataSearchWitness, error) {
		return scanMetadataSearch(p, q, expected, ok, fixed, deadline, entries, results)
	}
	report, w, e := run(512, 64, now.Add(time.Second))
	if e != nil || !report.Complete || len(w) != 4 || len(report.Items) != 4 {
		t.Fatalf("all %+v %v", report, e)
	}
	if e = verifyMetadataSearch(p, "docs", expected, w, ok); e != nil {
		t.Fatal(e)
	}
	report, w, e = run(2, 64, now.Add(time.Second))
	if e != nil || report.Complete || len(w) > 2 || !hasMetadataSearchReason(report, "entry_limit") {
		t.Fatalf("entry cap %+v %v", report, e)
	}
	report, w, e = run(512, 1, now.Add(time.Second))
	if e != nil || report.Complete || len(w) != 1 || !hasMetadataSearchReason(report, "result_limit") {
		t.Fatalf("result cap %+v %v", report, e)
	}
	report, w, e = run(512, 64, now)
	if e != nil || report.Complete || len(w) != 0 || !hasMetadataSearchReason(report, "time_limit") {
		t.Fatalf("time cap %+v %v", report, e)
	}
	checks := 0
	_, _, e = scanMetadataSearch(p, q, expected, func() error {
		checks++
		if checks > 3 {
			return errMetadataSearchDenied
		}
		return nil
	}, fixed, now.Add(time.Second), 512, 64)
	if !errors.Is(e, errMetadataSearchDenied) {
		t.Fatal("late revocation", e)
	}
}
func hasMetadataSearchReason(r metadataSearchReport, want string) bool {
	for _, v := range r.Reasons {
		if v == want {
			return true
		}
	}
	return false
}
