//go:build linux && (amd64 || arm64)

package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/trash"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

func TestGuardedRealMountTrash(t *testing.T) {
	a, volume, id, unmount := newHostedRouteVolume(t)
	ctx := context.Background()
	coordinator, _ := newRouteWriterFixture(t, id) // test-only external fence
	wrong, e := coordinator.Acquire(ctx, id, volumewriter.ResumableUpload)
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Release()
	if h, e := a.newGuardedTrashRoute(ctx, "share", appTrashLimits(), 4096, 5*time.Second, wrong); h != nil || e == nil {
		t.Fatal("wrong feature accepted", e)
	}
	if _, e = os.Stat(filepath.Join(volume, trash.StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("wrong claim created trash staging", e)
	}
	if e = wrong.Release(); e != nil {
		t.Fatal(e)
	}
	lease, e := coordinator.Acquire(ctx, id, volumewriter.Trash)
	if e != nil {
		t.Fatal(e)
	}
	defer lease.Release()
	route, e := a.newGuardedTrashRoute(ctx, "share", appTrashLimits(), 4096, 5*time.Second, lease)
	if e != nil {
		t.Fatal(e)
	}
	defer route.Close()
	if duplicate, e := a.newGuardedTrashRoute(ctx, "share", appTrashLimits(), 4096, 5*time.Second, lease); duplicate != nil || e == nil {
		t.Fatal("duplicate trash feature claim", e)
	}
	if e = lease.Release(); !errors.Is(e, volumewriter.ErrBusy) {
		t.Fatal("released before drain", e)
	}

	original := filepath.Join(volume, "ordinary.bin")
	if e = os.WriteFile(original, []byte("original"), 0640); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(original, 0640); e != nil {
		t.Fatal(e)
	}
	before, e := os.Stat(original)
	if e != nil {
		t.Fatal(e)
	}
	owner := a.store.CreateBrowserSession("owner")
	other := a.store.CreateBrowserSession("other")
	var revoke, hold atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && revoke.CompareAndSwap(true, false) {
			// Real initial route ACL has passed before the body is first read.
			r.Body = &hostedLateACLBody{ReadCloser: r.Body, beforeRead: func() { a.store.SetACL("owner", map[string]string{"share": "r"}) }}
		} else if r.Method == http.MethodPost && hold.CompareAndSwap(true, false) {
			r.Body = &hostedLateACLBody{ReadCloser: r.Body, beforeRead: func() { close(entered); <-release }}
		}
		route.ServeHTTP(w, r)
	}))
	defer srv.Close()
	defer unblock()
	srv.Client().Timeout = 10 * time.Second
	request := func(method, target, session, body string) (int, []byte, error) {
		req, e := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
		if e != nil {
			return 0, nil, e
		}
		req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		req.Header.Set("X-CSRF-Token", sessionCSRFToken(session))
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, e := srv.Client().Do(req)
		if e != nil {
			return 0, nil, e
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(io.LimitReader(resp.Body, 65536))
		return resp.StatusCode, b, e
	}
	call := func(method, target, session, body string, want int) []byte {
		t.Helper()
		code, b, e := request(method, target, session, body)
		if e != nil || code != want {
			t.Fatalf("%s wanted %d got %d: %s (%v)", method, want, code, b, e)
		}
		if strings.Contains(string(b), owner) || strings.Contains(string(b), other) {
			t.Fatal("session secret in response")
		}
		return b
	}
	base := "/api/v1/trash/share"
	moveBody := "{\"name\":\"ordinary.bin\"}"
	revoke.Store(true)
	call(http.MethodPost, base+"/move", owner, moveBody, 403)
	if revoke.Load() {
		t.Fatal("late move ACL fixture not invoked")
	}
	if b, e := os.ReadFile(original); e != nil || string(b) != "original" {
		t.Fatal("late ACL changed original", e)
	}
	if b := call(http.MethodGet, base+"/history", owner, "", 200); strings.Contains(string(b), "ordinary.bin") {
		t.Fatal("denied move left receipt")
	}
	a.store.SetACL("owner", map[string]string{"share": "rw"})
	var record trashReceiptView
	b := call(http.MethodPost, base+"/move", owner, moveBody, 201)
	if e = json.Unmarshal(b, &record); e != nil || record.Phase != trash.Trashed || !validTrashRecordID(record.ID) {
		t.Fatal("invalid move receipt", e)
	}
	if _, e = os.Stat(original); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("move did not hide original", e)
	}
	payload := filepath.Join(volume, trash.StageName, record.ID, "payload")
	if b, e = os.ReadFile(payload); e != nil || string(b) != "original" {
		t.Fatal("retained payload missing", e)
	}
	if st, e := os.Stat(payload); e != nil || !os.SameFile(before, st) || st.Mode().Perm() != 0640 {
		t.Fatal("retained inode/mode changed", e)
	}
	if b = call(http.MethodGet, base+"/history", other, "", 200); strings.Contains(string(b), record.ID) {
		t.Fatal("other owner history leaked")
	}
	target := base + "/records/" + record.ID
	call(http.MethodPost, target+"/purge", owner, "{}", 404)
	call(http.MethodDelete, base+"/history", owner, "", 405)
	call(http.MethodPost, target+"/restore", other, "{}", 404)
	// Test-owned competing leaf deliberately challenges no-overwrite rename.
	if e = os.WriteFile(original, []byte("collision"), 0600); e != nil {
		t.Fatal(e)
	}
	call(http.MethodPost, target+"/restore", owner, "{}", 409)
	revoke.Store(true)
	call(http.MethodPost, target+"/restore", owner, "{\"target\":\"restored.bin\"}", 403)
	if revoke.Load() {
		t.Fatal("late restore ACL fixture not invoked")
	}
	restored := filepath.Join(volume, "restored.bin")
	if _, e = os.Stat(restored); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("late ACL restored file", e)
	}
	if b, e = os.ReadFile(payload); e != nil || string(b) != "original" {
		t.Fatal("denied restore lost original", e)
	}
	a.store.SetACL("owner", map[string]string{"share": "rw"})
	b = call(http.MethodPost, target+"/restore", owner, "{\"target\":\"restored.bin\"}", 200)
	if e = json.Unmarshal(b, &record); e != nil || record.Phase != trash.Restored {
		t.Fatal("restore receipt", e)
	}
	if st, e := os.Stat(restored); e != nil || !os.SameFile(before, st) || st.Mode().Perm() != 0640 {
		t.Fatal("restored inode/mode changed", e)
	}
	if b, e = os.ReadFile(restored); e != nil || string(b) != "original" {
		t.Fatal("restored bytes changed", e)
	}
	if b, e = os.ReadFile(original); e != nil || string(b) != "collision" {
		t.Fatal("collision overwritten", e)
	}
	call(http.MethodPost, target+"/resume", owner, "{}", 200)

	// Real in-flight request holds route lifetime and external claim until
	// drained. The test pauses only the fixture request body and releases it
	// promptly, never an ambient process or user workload.
	if e = os.WriteFile(filepath.Join(volume, "drain.bin"), []byte("drain"), 0600); e != nil {
		t.Fatal(e)
	}
	hold.Store(true)
	type response struct {
		code int
		body []byte
		err  error
	}
	requestDone := make(chan response, 1)
	go func() {
		c, b, e := request(http.MethodPost, base+"/move", owner, "{\"name\":\"drain.bin\"}")
		requestDone <- response{c, b, e}
	}()
	select {
	case <-entered:
	case <-time.After(4 * time.Second):
		unblock()
		t.Fatal("body did not enter")
	}
	closeDone := make(chan error, 1)
	closeStarted := make(chan struct{})
	go func() { close(closeStarted); closeDone <- route.Close() }()
	select {
	case <-closeStarted:
	case <-time.After(time.Second):
		unblock()
		t.Fatal("close did not start")
	}
	if e = lease.Release(); !errors.Is(e, volumewriter.ErrBusy) {
		unblock()
		t.Fatal("in-flight release allowed", e)
	}
	select {
	case e := <-closeDone:
		unblock()
		t.Fatal("route closed before drain", e)
	case <-time.After(50 * time.Millisecond):
	}
	unblock()
	select {
	case result := <-requestDone:
		if result.err != nil || result.code != 201 {
			t.Fatal("drained move failed", result.code, result.err)
		}
		var drain trashReceiptView
		if e = json.Unmarshal(result.body, &drain); e != nil || drain.Phase != trash.Trashed {
			t.Fatal("drained receipt", e)
		}
		if b, e = os.ReadFile(filepath.Join(volume, trash.StageName, drain.ID, "payload")); e != nil || string(b) != "drain" {
			t.Fatal("drained payload lost", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("request did not drain")
	}
	select {
	case e = <-closeDone:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("route did not close")
	}
	call(http.MethodGet, base+"/history", owner, "", 503)
	if e = route.Close(); e != nil {
		t.Fatal("sticky successful close changed", e)
	}
	if e = lease.Release(); e != nil {
		t.Fatal(e)
	}
	srv.Close()
	unmount(false)
	t.Log("R8_HOSTED_REAL_EXT4_OK actual move/restore inode+mode, collision, late ACL, no purge, in-flight drain (synthetic external authority)")
}
