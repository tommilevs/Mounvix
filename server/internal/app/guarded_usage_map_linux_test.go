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

func TestGuardedUsageMap(t *testing.T) {
	f := newZIPPinFixture(t)
	d := filepath.Join(f.dir, "docs")
	if e := os.Link(filepath.Join(d, "a.txt"), filepath.Join(d, "alias.txt")); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(d, "nest"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "nest", "n"), []byte{1, 2, 3, 4}, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("../b.bin", filepath.Join(d, "symlink")); e != nil {
		t.Fatal(e)
	}
	body := `{"root":"share","subtree":"docs"}`
	req := func(b, s string) *http.Request {
		r := zipFixtureRequest(b, s)
		r.URL.Path = "/api/v1/usage/map"
		return r
	}
	call := func(b, s string, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error), admit usageMapAdmission) *zipFixtureResponse {
		w := newZipFixtureResponse()
		f.a.serveGuardedUsageMap(w, req(b, s), open, admit)
		return w
	}
	if w := call(body, f.session, f.open, nil); w.Code != 404 {
		t.Fatal("enabled by default", w.Code)
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedUsageMapEnabled = true
	f.a.cfgMu.Unlock()
	if w := call(body, "", f.open, nil); w.Code != 401 {
		t.Fatal("anonymous", w.Code)
	}
	for _, b := range []string{`{"root":"share","subtree":"."}`, `{"root":"share","subtree":"../docs"}`, `{"root":"share","subtree":"docs","subtree":"other"}`, `{"root":"share","subtree":"/docs"}`} {
		if w := call(b, f.session, f.open, nil); w.Code != 400 {
			t.Fatalf("invalid scope %d", w.Code)
		}
	}
	for _, b := range []string{`{"root":"share","subtree":"b.bin"}`, `{"root":"share","subtree":"link.bin"}`, `{"root":"share","subtree":"missing"}`} {
		if w := call(b, f.session, f.open, nil); w.Code != 503 || strings.Contains(w.Body.String(), "b.bin") {
			t.Fatal("unknown scope reported", w.Code, w.Body.String())
		}
	}
	acquired, released := 0, 0
	admission := func(ctx context.Context, id volumeguard.Identity, mount uint64) (func(), error) {
		if ctx.Err() != nil || id != f.id || mount == 0 {
			t.Fatal("wrong admission target")
		}
		acquired++
		return func() { released++ }, nil
	}
	w := call(body, f.session, f.open, admission)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || strings.Contains(w.Body.String(), f.dir) || strings.Contains(w.Body.String(), "symlink") {
		t.Fatal("scope leak or bad response", w.Code, w.Body.String())
	}
	if acquired != 1 || released != 1 {
		t.Fatal("admission lease not released")
	}
	var got usageMapReport
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil {
		t.Fatal(e)
	}
	if got.Complete || got.Total.Files != 3 || got.Total.Directories != 1 || got.Total.LogicalBytes != uint64(2*len("fixture text\n")+4) || got.Basis != "logical_namespace_bytes_per_path_not_physical" || len(got.Reasons) == 0 {
		t.Fatalf("omission/namespace accounting wrong %+v", got)
	}
	if e := os.Remove(filepath.Join(d, "symlink")); e != nil {
		t.Fatal(e)
	}
	w = call(body, f.session, f.open, nil)
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || w.Code != 200 || !got.Complete || len(got.Reasons) != 0 {
		t.Fatal("complete traversal not recognized", w.Code, w.Body.String(), e)
	}
	denied := func(context.Context, volumeguard.Identity, uint64) (func(), error) {
		return nil, errors.New("private reason")
	}
	if w := call(body, f.session, f.open, denied); w.Code != 503 || strings.Contains(w.Body.String(), "private reason") {
		t.Fatal("admission bypass/leak", w.Code)
	}
	usageMapGate.Lock()
	w = call(body, f.session, f.open, nil)
	usageMapGate.Unlock()
	if w.Code != 429 {
		t.Fatal("concurrent admission", w.Code)
	}
	calls := 0
	revoke := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			f.a.store.SetACL("zip-reader", map[string]string{})
		}
		return f.open(id)
	}
	if w := call(body, f.session, revoke, nil); w.Code != 403 || strings.Contains(w.Body.String(), "alias.txt") {
		t.Fatal("late revoke leaked", w.Code, w.Body.String())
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
	if w := call(body, f.session, replace, nil); w.Code != 503 {
		t.Fatal("replacement mount accepted", w.Code)
	}
	calls = 0
	change := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			if e := os.WriteFile(filepath.Join(d, "new-file"), nil, 0600); e != nil {
				t.Fatal(e)
			}
		}
		return f.open(id)
	}
	if w := call(body, f.session, change, nil); w.Code != 503 {
		t.Fatal("late subtree change accepted", w.Code)
	}
	w = newZipFixtureResponse()
	f.a.ServeHTTP(w, req(body, f.session))
	if w.Code != 503 {
		t.Fatal("real route accepted synthetic mount", w.Code)
	}
}
func TestUsageMapLimits(t *testing.T) {
	f := newZIPPinFixture(t)
	d := filepath.Join(f.dir, "docs")
	if e := os.Mkdir(filepath.Join(d, "nested"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "nested", "data"), []byte("deep"), 0600); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 30; i++ {
		if e := os.WriteFile(filepath.Join(d, strings.Repeat("x", i+1)), []byte{1}, 0600); e != nil {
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
	ok := func() error { return nil }
	fixed := time.Now()
	now := func() time.Time { return fixed }
	run := func(entries, depth int, deadline time.Time) (usageMapReport, error) {
		return runUsageMap(p, "docs", expected, ok, now, deadline, entries, depth)
	}
	all, e := run(512, 8, fixed.Add(time.Second))
	if e != nil || !all.Complete || len(all.Groups) != usageMapGroups+1 || !all.Groups[len(all.Groups)-1].Other || all.Total.Files != 32 || all.Total.Directories != 1 {
		t.Fatalf("bounded groups: %+v %v", all, e)
	}
	var sum uint64
	for _, g := range all.Groups {
		sum += g.LogicalBytes
	}
	if sum != all.Total.LogicalBytes {
		t.Fatal("groups double counted")
	}
	cut, e := run(3, 8, fixed.Add(time.Second))
	if e != nil || cut.Complete || cut.Total.Files+cut.Total.Directories > 3 || !containsUsageReason(cut, "entry_limit") {
		t.Fatalf("entry budget: %+v %v", cut, e)
	}
	cut, e = run(512, 0, fixed.Add(time.Second))
	if e != nil || cut.Complete || !containsUsageReason(cut, "depth_limit") {
		t.Fatalf("depth budget: %+v %v", cut, e)
	}
	cut, e = run(512, 8, fixed)
	if e != nil || cut.Complete || cut.Total.Files != 0 || !containsUsageReason(cut, "time_limit") {
		t.Fatalf("time budget: %+v %v", cut, e)
	}
	if _, e = runUsageMap(changedUsageTree{p, "docs/nested"}, "docs", expected, ok, now, fixed.Add(time.Second), 512, 8); !errors.Is(e, errUsageUnknown) {
		t.Fatal("late nested directory identity loss certified", e)
	}
	count := 0
	_, e = runUsageMap(p, "docs", expected, func() error {
		count++
		if count > 3 {
			return errUsageDenied
		}
		return nil
	}, now, fixed.Add(time.Second), 512, 8)
	if !errors.Is(e, errUsageDenied) {
		t.Fatal("late revoke not stopped", e)
	}
}
func containsUsageReason(r usageMapReport, want string) bool {
	for _, v := range r.Reasons {
		if v == want {
			return true
		}
	}
	return false
}

type changedUsageTree struct {
	*volumeguard.PinnedRoot
	changed string
}

func (t changedUsageTree) Stat(rel string) (os.FileInfo, error) {
	if rel == t.changed {
		return nil, os.ErrNotExist
	}
	return t.PinnedRoot.Stat(rel)
}
