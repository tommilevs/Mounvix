package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type zipFixtureResponse struct {
	*httptest.ResponseRecorder
	readDeadline, writeDeadline time.Time
	writes                      int
	onWrite                     func()
	writeErr                    error
}

func newZipFixtureResponse() *zipFixtureResponse {
	return &zipFixtureResponse{ResponseRecorder: httptest.NewRecorder()}
}
func (w *zipFixtureResponse) SetReadDeadline(t time.Time) error  { w.readDeadline = t; return nil }
func (w *zipFixtureResponse) SetWriteDeadline(t time.Time) error { w.writeDeadline = t; return nil }
func (w *zipFixtureResponse) Write(b []byte) (int, error) {
	w.writes++
	if w.onWrite != nil {
		f := w.onWrite
		w.onWrite = nil
		f()
	}
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	return w.ResponseRecorder.Write(b)
}
func zipFixtureRequest(body, session string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/archive/zip", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if session != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
	}
	return r
}
func TestGuardedZIPOptInAndInvalidSelection(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	admin := a.store.CreateSession("admin")
	if e := a.store.AddUser("zip-no-grant", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	user := a.store.CreateSession("zip-no-grant")
	call := func(body, session string) *zipFixtureResponse {
		w := newZipFixtureResponse()
		a.ServeHTTP(w, zipFixtureRequest(body, session))
		return w
	}
	valid := `{"root":"share","paths":["a.txt"]}`
	if w := call(valid, admin); w.Code != 404 {
		t.Fatal("enabled by default")
	}
	a.cfgMu.Lock()
	a.cfg.GuardedZIPEnabled = true
	a.cfgMu.Unlock()
	if w := call(valid, ""); w.Code != 401 {
		t.Fatal("anonymous allowed")
	}
	if w := call(valid, user); w.Code != 403 {
		t.Fatal("user without ACL allowed")
	}
	if w := call(valid, admin); w.Code != 503 {
		t.Fatal("ambient root allowed")
	}
	for _, q := range []string{`{"root":"share","paths":["."]}`, `{"root":"share","paths":["../a"]}`, `{"root":"share","paths":["/a"]}`, `{"root":"share","paths":["a","A"]}`, `{"root":"share","paths":["dir","dir/a"]}`, `{"root":"share","root":"other","paths":["a"]}`, `{"root":"share","paths":["a"],"extra":1}`, `{"root":"share","paths":["a"]} true`} {
		if w := call(q, admin); w.Code != 400 {
			t.Fatalf("invalid request accepted code=%d", w.Code)
		}
	}
	if w := call(strings.Repeat("x", guardedZIPBodyCap+1), admin); w.Code != 413 {
		t.Fatal("body cap ignored")
	}
	w := newZipFixtureResponse()
	req := zipFixtureRequest(valid, admin)
	req.Method = http.MethodGet
	a.ServeHTTP(w, req)
	if w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Fatal("method gate")
	}
	// A writer without enforceable deadlines fails closed even when enabled.
	r := zipFixtureRequest(valid, admin)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, r)
	if rec.Code != 503 {
		t.Fatal("unsupported deadline allowed")
	}
}
