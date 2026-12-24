package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/app"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/websocket"
)

func startLegacyFixture(t *testing.T, srv *http.Server) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.Config = srv
	ts.Start()
	t.Cleanup(ts.Close)
	return ts
}

func TestLegacyHTTPServerPolicy(t *testing.T) {
	handler := http.NewServeMux()
	s := newLegacyHTTPServer(":48100", handler)
	if s.Addr != ":48100" || s.Handler != handler ||
		s.ReadHeaderTimeout != 15*time.Second || s.IdleTimeout != 2*time.Minute ||
		s.ReadTimeout != 0 || s.WriteTimeout != 0 || s.MaxHeaderBytes != 0 {
		t.Fatalf("unexpected legacy HTTP transport policy: headers=%s idle=%s read=%s write=%s maxHeaders=%d",
			s.ReadHeaderTimeout, s.IdleTimeout, s.ReadTimeout, s.WriteTimeout, s.MaxHeaderBytes)
	}
}

func rawLegacyConn(t *testing.T, ts *httptest.Server) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestLegacyHTTPHeaderAndIdleDeadlines(t *testing.T) {
	const scaled = 500 * time.Millisecond // actual socket timeout, shortened only in fixture
	t.Run("incomplete-header-never-dispatched", func(t *testing.T) {
		var calls atomic.Int32
		s := newLegacyHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		s.ReadHeaderTimeout = scaled
		s.IdleTimeout = scaled
		ts := startLegacyFixture(t, s)
		conn := rawLegacyConn(t, ts)
		if _, err := io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: fixture\r\nX-Incomplete: "); err != nil {
			t.Fatal(err)
		}
		// Header parse failure may close silently; no response body is required.
		b, err := io.ReadAll(io.LimitReader(conn, 1024))
		if err != nil || len(b) == 1024 || calls.Load() != 0 {
			t.Fatalf("incomplete header was not closed before dispatch: bytes=%d called=%d err=%v", len(b), calls.Load(), err)
		}
	})
	t.Run("body-and-response-unbounded-then-idle-closed", func(t *testing.T) {
		entered := make(chan struct{}, 2)
		bodyDone := make(chan error, 2)
		release := make(chan struct{})
		released := false
		defer func() {
			if !released {
				close(release)
			}
		}()
		s := newLegacyHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			b, err := io.ReadAll(r.Body)
			if err == nil && string(b) != "slow-upload" {
				err = errors.New("body mismatch")
			}
			bodyDone <- err
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "exact-response")
		}))
		s.ReadHeaderTimeout = scaled
		s.IdleTimeout = scaled
		ts := startLegacyFixture(t, s)
		conn := rawLegacyConn(t, ts)
		if _, err := io.WriteString(conn, "PUT /fixture HTTP/1.1\r\nHost: fixture\r\nContent-Length: 11\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("headers never reached handler")
		}
		// Deliberately cross both configured socket windows while the handler
		// is active. This timer tests duration, not synchronization by sleep.
		<-time.After(2 * scaled)
		if _, err := io.WriteString(conn, "slow-upload"); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-bodyDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("body was not read")
		}
		<-time.After(2 * scaled)
		close(release)
		released = true
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodPut})
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || string(b) != "exact-response" {
			t.Fatalf("response status=%d bytes=%d err=%v", resp.StatusCode, len(b), err)
		}
		// The same connection must now close when waiting, not while active.
		_, err = reader.ReadByte()
		if !errors.Is(err, io.EOF) {
			t.Fatalf("idle keepalive not closed: %v", err)
		}
	})
}

func TestLegacyHTTPAppRoutes(t *testing.T) {
	const password = "local-http-fixture-password"
	cfg := app.DefaultConfig()
	cfg.DataDir = t.TempDir()
	share := t.TempDir()
	cfg.Roots = []app.Root{{Name: "fixture", Path: share}}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	users, err := json.Marshal([]app.User{{Name: "admin", PassHash: string(hash), Role: "admin"}, {Name: "reader", PassHash: string(hash), Role: "user", ACL: map[string]string{"fixture": "r"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(cfg.DataDir, "users.json"), users, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(share, "seed.txt"), []byte("seed"), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := app.New(cfg, filepath.Join(cfg.DataDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})
	ts := startLegacyFixture(t, newLegacyHTTPServer("", a))
	c := ts.Client()
	c.Timeout = 5 * time.Second
	call := func(method, path, user, pass, content, rangeHeader string) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		if method == "PROPFIND" {
			req.Header.Set("Depth", "1")
		}
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
		if err != nil || len(b) == 128<<10 {
			t.Fatal("fixture response incomplete")
		}
		return resp.StatusCode, resp.Header, b
	}
	for _, user := range []string{"", "admin"} {
		status, headers, _ := call("PROPFIND", "/dav/fixture/", user, "wrong", "", "")
		if status != http.StatusUnauthorized || headers.Get("WWW-Authenticate") == "" {
			t.Fatal("missing Basic challenge")
		}
	}
	status, _, b := call("PROPFIND", "/dav/fixture/", "admin", password, "", "")
	if status != http.StatusMultiStatus || !bytes.Contains(b, []byte("seed.txt")) {
		t.Fatal("authenticated listing failed", status)
	}
	const payload = "test body exact"
	status, _, _ = call(http.MethodPut, "/dav/fixture/new.txt", "admin", password, payload, "")
	if status != http.StatusCreated && status != http.StatusNoContent {
		t.Fatal("PUT failed", status)
	}
	if b, err := os.ReadFile(filepath.Join(share, "new.txt")); err != nil || string(b) != payload {
		t.Fatal("PUT bytes differ", err)
	}
	status, _, b = call(http.MethodGet, "/dav/fixture/new.txt", "reader", password, "", "")
	if status != http.StatusOK || string(b) != payload {
		t.Fatal("authenticated GET failed", status)
	}
	status, h, b := call(http.MethodGet, "/dav/fixture/new.txt", "reader", password, "", "bytes=2-5")
	if status != http.StatusPartialContent || string(b) != payload[2:6] || h.Get("Content-Range") != "bytes 2-5/15" {
		t.Fatal("range GET changed", status, h.Get("Content-Range"))
	}
	status, _, _ = call(http.MethodPut, "/dav/fixture/denied.txt", "reader", password, "deny", "")
	if status != http.StatusForbidden {
		t.Fatal("read-only ACL changed", status)
	}
	if _, err = os.Stat(filepath.Join(share, "denied.txt")); !os.IsNotExist(err) {
		t.Fatal("denied PUT created file")
	}
	// Native session authorization and actual same-origin WebSocket upgrade
	// still pass through the same HTTP server construction (no new deadlines
	// on hijacked connections).
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/session", strings.NewReader(`{"username":"admin","password":"`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cookies := resp.Cookies()
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(cookies) != 1 {
		t.Fatal("native session failed")
	}
	ws, err := websocket.NewConfig("ws"+strings.TrimPrefix(ts.URL, "http")+"/api/v1/notifications/ws", ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	if ws.Header == nil {
		ws.Header = make(http.Header)
	}
	ws.Header.Set("Cookie", (&http.Cookie{Name: cookies[0].Name, Value: cookies[0].Value}).String())
	ws.Dialer = &net.Dialer{Timeout: 3 * time.Second}
	conn, err := websocket.DialConfig(ws)
	if err != nil {
		t.Fatal("WebSocket auth/upgrade failed", err)
	}
	_ = conn.Close()
}
