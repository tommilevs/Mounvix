//go:build linux

package guestdrop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// This is an isolated fixture identity and CSRF grant, not an app session
// implementation. Actual integration must use the existing protected policy.
func testAuth(r *http.Request) (string, error) {
	if r.Header.Get("X-Fixture-CSRF") != "approved" {
		return "", errors.New("fixture private rejection detail")
	}
	user := r.Header.Get("X-Fixture-Creator")
	if user != "owner" && user != "other" {
		return "", ErrUnavailable
	}
	return user, nil
}
func httpFixture(t *testing.T, m *Manager, opt HTTPOptions) (*HTTPAdapter, *httptest.Server) {
	t.Helper()
	a, e := NewHTTP(m, testAuth, opt)
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewServer(a)
	t.Cleanup(s.Close)
	return a, s
}
func post(t *testing.T, s *httptest.Server, path, body, mime, creator, csrf string) (int, http.Header, string) {
	t.Helper()
	r, e := http.NewRequest("POST", s.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	r.Header.Set("Content-Type", mime)
	r.Header.Set("X-Fixture-Creator", creator)
	r.Header.Set("X-Fixture-CSRF", csrf)
	return request(t, s, r)
}
func request(t *testing.T, s *httptest.Server, r *http.Request) (int, http.Header, string) {
	t.Helper()
	client := s.Client()
	// Avoid unbounded fixture wait on regression.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	resp, e := client.Do(r.WithContext(ctx))
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if e != nil {
		t.Fatal(e)
	}
	return resp.StatusCode, resp.Header, string(b)
}
func binaryRequest(t *testing.T, s *httptest.Server, c Created, password, name, body string) *http.Request {
	t.Helper()
	req, e := http.NewRequest("POST", s.URL+UploadPath, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	req.SetBasicAuth(c.Token, password)
	req.Header.Set(filenameHeader, base64.RawURLEncoding.EncodeToString([]byte(name)))
	req.Header.Set("Content-Type", "application/octet-stream")
	return req
}
func headersSafe(t *testing.T, h http.Header) {
	t.Helper()
	if !strings.Contains(h.Get("Cache-Control"), "no-store") || h.Get("Referrer-Policy") != "no-referrer" ||
		h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Access-Control-Allow-Origin") != "" ||
		h.Get("WWW-Authenticate") != "" || h.Get("Location") != "" {
		t.Fatalf("unsafe response headers (cache/referrer/authorization/CORS)")
	}
}
func TestHTTPCreateUploadRevokeAndNoReadRoutes(t *testing.T) {
	m, _, _, dir := newFixture(t)
	_, s := httpFixture(t, m, HTTPOptions{IPLimit: 100, LinkLimit: 100, MaxBodyBytes: 32})
	create := `{"root":"share","directory":".","ttl_seconds":3600,"max_bytes":5,"max_files":2,"password":"test-http-password"}`
	status, h, b := post(t, s, CreatePath, create, "application/json", "owner", "missing")
	if status != 403 || strings.Contains(b, "private") || strings.Contains(b, "password") {
		t.Fatalf("creator CSRF refusal %d %q", status, b)
	}
	headersSafe(t, h)
	status, h, b = post(t, s, CreatePath, create, "application/json", "owner", "approved")
	if status != 201 {
		t.Fatalf("create %d %q", status, b)
	}
	headersSafe(t, h)
	var c Created
	if e := json.Unmarshal([]byte(b), &c); e != nil || !validID(c.ID) || len(c.Token) != 43 {
		t.Fatal("invalid created response")
	}
	if strings.Contains(b, "test-http-password") || strings.Contains(b, "directory") {
		t.Fatal("sensitive create response")
	}
	req := binaryRequest(t, s, c, "test-http-password", "photo.txt", "hello")
	status, h, b = request(t, s, req)
	if status != 201 || !strings.Contains(b, `"uploaded":true`) || strings.Contains(b, "photo.txt") || strings.Contains(b, c.Token) {
		t.Fatalf("upload %d %q", status, b)
	}
	headersSafe(t, h)
	assertFile(t, dir, "photo.txt", "hello")
	// Collision and exhausted bytes are generic refusal, not filename metadata.
	status, _, b = request(t, s, binaryRequest(t, s, c, "test-http-password", "photo.txt", "x"))
	if status != 403 || b != "{\"error\":\"request refused\"}\n" {
		t.Fatalf("quota refused %d %q", status, b)
	}
	assertFile(t, dir, "photo.txt", "hello")
	for _, method := range []string{"GET", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		for _, route := range []string{UploadPath, CreatePath, RevokePath} {
			r, e := http.NewRequest(method, s.URL+route, nil)
			if e != nil {
				t.Fatal(e)
			}
			r.SetBasicAuth(c.Token, "test-http-password")
			status, h, b = request(t, s, r)
			if status != 405 || strings.Contains(b, "photo.txt") || h.Get("Allow") != "POST" {
				t.Fatalf("method %s %s status=%d", method, route, status)
			}
			headersSafe(t, h)
		}
	}
	for _, route := range []string{UploadPath + "/photo.txt", UploadPath + "?x=y", UploadPath + "/" + c.Token} {
		r, e := http.NewRequest("GET", s.URL+route, nil)
		if e != nil {
			t.Fatal(e)
		}
		status, _, b = request(t, s, r)
		if status != 404 || strings.Contains(b, c.Token) || strings.Contains(b, "photo.txt") {
			t.Fatal("nonexact route")
		}
	}
	revoke := fmt.Sprintf(`{"id":%q}`, c.ID)
	status, _, _ = post(t, s, RevokePath, revoke, "application/json", "other", "approved")
	if status != 403 {
		t.Fatalf("non-owner revoke status=%d", status)
	}
	status, _, _ = post(t, s, RevokePath, revoke, "application/json", "owner", "approved")
	if status != 204 {
		t.Fatalf("revoke status=%d", status)
	}
	status, _, b = request(t, s, binaryRequest(t, s, c, "test-http-password", "again.txt", "x"))
	if status != 403 || b != "{\"error\":\"request refused\"}\n" {
		t.Fatal("revoked link accepted")
	}
	noExtra(t, dir, 1)
}
func TestHTTPGenericAuthorizationAndCollisionRefusals(t *testing.T) {
	m, p, _, dir := newFixture(t)
	_, s := httpFixture(t, m, HTTPOptions{IPLimit: 100, LinkLimit: 100})
	c := makeDrop(t, m, Limits{20, 5}, "password")
	errBody := "{\"error\":\"request refused\"}\n"
	type testCase struct {
		c                    Created
		password, name, body string
	}
	for _, tc := range []testCase{{Created{Token: "invalid"}, "password", "a.txt", "a"}, {c, "wrong", "a.txt", "a"}} {
		status, h, b := request(t, s, binaryRequest(t, s, tc.c, tc.password, tc.name, tc.body))
		if status != 403 || b != errBody {
			t.Fatalf("generic auth refused %d %q", status, b)
		}
		headersSafe(t, h)
	}
	if e := os.WriteFile(dir+"/sentinel.txt", []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	status, _, b := request(t, s, binaryRequest(t, s, c, "password", "sentinel.txt", "replacement"))
	if status != 403 || b != errBody {
		t.Fatalf("collision refused %d %q", status, b)
	}
	assertFile(t, dir, "sentinel.txt", "original")
	p.setAllowed(false)
	status, _, b = request(t, s, binaryRequest(t, s, c, "password", "new.txt", "x"))
	if status != 403 || b != errBody {
		t.Fatalf("ACL refused %d %q", status, b)
	}
	p.setAllowed(true)
	// A valid token with structurally duplicated Authorization is refused.
	r := binaryRequest(t, s, c, "password", "new.txt", "x")
	r.Header.Add("Authorization", r.Header.Get("Authorization"))
	status, _, b = request(t, s, r)
	if status != 403 || b != errBody {
		t.Fatal("duplicate credential accepted")
	}
	// Header is canonical base64url UTF-8 of a single safe leaf.
	status, _, _ = request(t, s, binaryRequest(t, s, c, "password", "../bad.txt", "x"))
	if status != 400 {
		t.Fatalf("traversal status=%d", status)
	}
	noExtra(t, dir, 1)
}
func TestHTTPBoundedBodiesControlAndUnknownLength(t *testing.T) {
	m, _, _, dir := newFixture(t)
	_, s := httpFixture(t, m, HTTPOptions{MaxBodyBytes: 4, IPLimit: 100, LinkLimit: 100})
	c := makeDrop(t, m, Limits{20, 5}, "")
	status, _, _ := request(t, s, binaryRequest(t, s, c, "", "too-large.txt", "12345"))
	if status != 413 {
		t.Fatalf("oversize status=%d", status)
	}
	r := binaryRequest(t, s, c, "", "chunked.txt", "123")
	r.ContentLength = -1
	status, _, _ = request(t, s, r)
	if status != 411 {
		t.Fatalf("unknown length status=%d", status)
	}
	r = binaryRequest(t, s, c, "", "form.txt", "123")
	r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	status, _, _ = request(t, s, r)
	if status != 400 {
		t.Fatalf("multipart status=%d", status)
	}
	// Unknown JSON fields cannot supply creator identity or alternate paths.
	status, _, _ = post(t, s, CreatePath, `{"root":"share","directory":".","ttl_seconds":3600,"max_bytes":5,"max_files":2,"creator":"other"}`, "application/json", "owner", "approved")
	if status != 400 {
		t.Fatalf("creator override status=%d", status)
	}
	status, _, _ = post(t, s, CreatePath, strings.Repeat("x", 8193), "application/json", "owner", "approved")
	if status != 413 {
		t.Fatalf("control body size status=%d", status)
	}
	status, _, _ = post(t, s, RevokePath, "{} {}", "application/json", "owner", "approved")
	if status != 400 {
		t.Fatalf("trailing JSON status=%d", status)
	}
	noExtra(t, dir, 0)
	status, _, b := request(t, s, binaryRequest(t, s, c, "", "РїСѓСЃС‚РѕР№.txt", ""))
	if status != 201 || !strings.Contains(b, `"bytes":0`) {
		t.Fatalf("empty status=%d %q", status, b)
	}
	assertFile(t, dir, "РїСѓСЃС‚РѕР№.txt", "")
}
func TestHTTPActualReadDeadlineRefusesSlowIncompleteBody(t *testing.T) {
	m, _, _, dir := newFixture(t)
	_, s := httpFixture(t, m, HTTPOptions{UploadTimeout: time.Second, IPLimit: 100, LinkLimit: 100})
	c := makeDrop(t, m, Limits{20, 5}, "")
	addr := strings.TrimPrefix(s.URL, "http://")
	conn, e := net.DialTimeout("tcp", addr, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	basic := base64.StdEncoding.EncodeToString([]byte(c.Token + ":"))
	// Raw request sends 1 of 5 promised bytes and then stays connected.
	wire := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Basic %s\r\nContent-Type: application/octet-stream\r\n%s: %s\r\nContent-Length: 5\r\n\r\nx",
		UploadPath, addr, basic, filenameHeader, base64.RawURLEncoding.EncodeToString([]byte("slow.txt")))
	started := time.Now()
	if _, e = io.WriteString(conn, wire); e != nil {
		t.Fatal(e)
	}
	resp, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
	elapsed := time.Since(started)
	if e != nil {
		t.Fatalf("no response before read deadline (%v): %v", elapsed, e)
	}
	resp.Body.Close()
	if resp.StatusCode != 408 && resp.StatusCode != 403 {
		t.Fatalf("slow upload status=%d", resp.StatusCode)
	}
	if elapsed > 4*time.Second {
		t.Fatal("body deadline not enforced")
	}
	noExtra(t, dir, 0)
	// A fresh successful transfer proves the failed body did not consume quota.
	status, _, _ := request(t, s, binaryRequest(t, s, c, "", "ok.txt", "abc"))
	if status != 201 {
		t.Fatalf("retry status=%d", status)
	}
}
func TestHTTPBoundedRateLimitsAndNoForwardedHeaderTrust(t *testing.T) {
	m, _, _, dir := newFixture(t)
	a, s := httpFixture(t, m, HTTPOptions{IPLimit: 2, LinkLimit: 100, MaxRateKeys: 4})
	c := makeDrop(t, m, Limits{20, 5}, "")
	for i := 0; i < 3; i++ {
		r := binaryRequest(t, s, c, "", "upload"+fmt.Sprint(i)+".txt", "x")
		// Different forged forwarding addresses do not change the same actual
		// socket-peer admission key.
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
		r.Header.Set("Forwarded", fmt.Sprintf("for=198.51.100.%d", i+1))
		status, h, _ := request(t, s, r)
		if i < 2 && status != 201 {
			t.Fatalf("admitted %d status=%d", i, status)
		}
		if i == 2 && (status != 429 || h.Get("Retry-After") != "60") {
			t.Fatalf("rate limit status=%d", status)
		}
	}
	noExtra(t, dir, 2)
	a.rates.mu.Lock()
	peerCount := len(a.rates.ips)
	a.rates.mu.Unlock()
	if peerCount != 1 {
		t.Fatal("trusted spoofed forwarded peer")
	}
	now := time.Now()
	l := &admissionLimiter{ips: map[string]rateEntry{}, links: map[string]rateEntry{}, window: time.Minute, ipLimit: 5, linkLimit: 1, maxKeys: 2, now: func() time.Time { return now }}
	id, _ := tokenID(c.Token)
	if !l.allow("192.0.2.1", id) || l.allow("192.0.2.2", id) {
		t.Fatal("global per-link limit not applied")
	}
	if l.allow("192.0.2.3", "") {
		t.Fatal("peer table cap not applied")
	}
	now = now.Add(time.Minute)
	if !l.allow("192.0.2.3", id) || len(l.ips) > 2 || len(l.links) > 2 {
		t.Fatal("bounded expired entry recovery")
	}
}
func TestHTTPFailClosedWithoutDeadlineSupport(t *testing.T) {
	m, _, _, dir := newFixture(t)
	a, e := NewHTTP(m, testAuth, HTTPOptions{})
	if e != nil {
		t.Fatal(e)
	}
	c := makeDrop(t, m, Limits{20, 5}, "")
	req := httptest.NewRequest("POST", UploadPath, bytes.NewReader([]byte("x")))
	req.SetBasicAuth(c.Token, "")
	req.Header.Set(filenameHeader, base64.RawURLEncoding.EncodeToString([]byte("never.txt")))
	req.Header.Set("Content-Type", "application/octet-stream")
	recorder := httptest.NewRecorder()
	a.ServeHTTP(recorder, req)
	if recorder.Code != 503 {
		t.Fatalf("unsupported deadline admitted %d", recorder.Code)
	}
	noExtra(t, dir, 0)
}

func TestHTTPUncertainPublicationNotRetryable(t *testing.T) {
	m, p, _, dir := newFixture(t)
	p.reportErrAfterCommit = true
	_, s := httpFixture(t, m, HTTPOptions{})
	c := makeDrop(t, m, Limits{3, 1}, "")
	status, h, b := request(t, s, binaryRequest(t, s, c, "", "published.txt", "abc"))
	if status != 202 || !strings.Contains(b, "\"uploaded\":true") || !strings.Contains(b, "\"durability_confirmed\":false") {
		t.Fatalf("uncertain response %d %q", status, b)
	}
	headersSafe(t, h)
	assertFile(t, dir, "published.txt", "abc")
	status, _, _ = request(t, s, binaryRequest(t, s, c, "", "retry.txt", "abc"))
	if status != 403 {
		t.Fatalf("uncertain reservation refunded: %d", status)
	}
	noExtra(t, dir, 1)
}
