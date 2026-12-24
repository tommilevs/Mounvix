package resumable

import (
	"bufio"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func httpFixture(t *testing.T, gate func(*http.Request, Access) error, timeout time.Duration) (*httptest.Server, *Store, *os.Root) {
	t.Helper()
	s, root, _, _, _ := fixture(t)
	if gate == nil {
		gate = func(*http.Request, Access) error { return nil }
	}
	handler, e := NewHTTPHandler(s, HTTPOptions{BasePath: "/files", BodyTimeout: timeout, PublishTimeout: 5 * time.Second,
		Owner: func(r *http.Request) (string, error) {
			v := r.Header.Get("X-Test-Owner")
			if v == "" {
				return "", ErrUnauthenticated
			}
			return v, nil
		},
		Authorize: gate})
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, s, root
}

type reply struct {
	code int
	h    http.Header
	body string
}

func req(t *testing.T, srv *httptest.Server, method, target, owner, body string, headers map[string]string) reply {
	t.Helper()
	r, e := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if owner != "" {
		r.Header.Set("X-Test-Owner", owner)
	}
	if method != http.MethodOptions {
		r.Header.Set("Tus-Resumable", TusVersion)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	resp, e := srv.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil {
		t.Fatal(e)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Tus-Resumable") != TusVersion {
		t.Fatal("missing response policy")
	}
	return reply{resp.StatusCode, resp.Header, string(b)}
}
func expect(t *testing.T, r reply, code int) {
	t.Helper()
	if r.code != code {
		t.Fatalf("status=%d want=%d body=%q", r.code, code, r.body)
	}
}
func metaName(name string) string {
	return "filename " + base64.StdEncoding.EncodeToString([]byte(name))
}
func createHTTP(t *testing.T, srv *httptest.Server, owner, name, length string) reply {
	t.Helper()
	r := req(t, srv, "POST", "/files", owner, "", map[string]string{"Upload-Length": length, "Upload-Metadata": metaName(name)})
	expect(t, r, 201)
	if !strings.HasPrefix(r.h.Get("Location"), "/files/") || r.h.Get("Upload-Expires") == "" {
		t.Fatal("missing creation headers")
	}
	return r
}
func patchHTTP(t *testing.T, srv *httptest.Server, target, owner, off, body string, more map[string]string) reply {
	t.Helper()
	h := map[string]string{"Upload-Offset": off, "Content-Type": mediaType}
	for k, v := range more {
		h[k] = v
	}
	return req(t, srv, "PATCH", target, owner, body, h)
}

func TestHTTPProtocolResumeChecksumACLAndReadback(t *testing.T) {
	accessLog := make(chan Access, 32)
	srv, _, root := httpFixture(t, func(_ *http.Request, a Access) error {
		accessLog <- a
		if a.Name == "blocked" {
			return fmt.Errorf("%w: /private/secret/path", ErrForbidden)
		}
		return nil
	}, time.Second)
	o := req(t, srv, "OPTIONS", "/files", "", "", map[string]string{"Tus-Resumable": "unsupported"})
	expect(t, o, 204)
	if o.h.Get("Tus-Version") != TusVersion || o.h.Get("Tus-Extension") != "creation,expiration,checksum" ||
		o.h.Get("Tus-Checksum-Algorithm") != "sha1,sha256" || o.h.Get("Tus-Max-Size") != "64" {
		t.Fatal("wrong capability contract")
	}
	expect(t, req(t, srv, "POST", "/files", "one", "", map[string]string{"Tus-Resumable": "0.2.2", "Upload-Length": "8"}), 412)
	expect(t, req(t, srv, "POST", "/files", "", "", map[string]string{"Upload-Length": "8"}), 401)
	denied := req(t, srv, "POST", "/files", "one", "", map[string]string{"Upload-Length": "4", "Upload-Metadata": metaName("blocked")})
	expect(t, denied, 403)
	if strings.Contains(denied.body, "private") || strings.Contains(denied.body, "secret") {
		t.Fatal("gate error leaked")
	}
	sum := sha256.Sum256([]byte("abcdefgh"))
	metadata := metaName("movie.bin") + ",filetype " + base64.StdEncoding.EncodeToString([]byte("application/octet-stream")) + ",sha256 " + base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(sum[:])))
	created := req(t, srv, "POST", "/files", "one", "", map[string]string{"Upload-Length": "8", "Upload-Metadata": metadata})
	expect(t, created, 201)
	target := created.h.Get("Location")
	head := req(t, srv, "HEAD", target, "one", "", nil)
	expect(t, head, 200)
	if head.h.Get("Upload-Offset") != "0" || head.h.Get("Upload-Length") != "8" || head.h.Get("Upload-Metadata") != metadata || head.h.Get("Upload-Expires") == "" {
		t.Fatal("wrong HEAD headers")
	}
	outsider := req(t, srv, "HEAD", target, "two", "", nil)
	expect(t, outsider, 404)
	if outsider.h.Get("Upload-Offset") != "" || outsider.h.Get("Upload-Metadata") != "" {
		t.Fatal("unauthorized headers leaked")
	}
	expect(t, patchHTTP(t, srv, target, "one", "1", "abcd", nil), 409)
	expect(t, patchHTTP(t, srv, target, "one", "0", "abcd", map[string]string{"Content-Type": "text/plain"}), 415)
	expect(t, patchHTTP(t, srv, target, "one", "0", "abcde", nil), 413)
	expect(t, patchHTTP(t, srv, target, "one", "0", "abcd", map[string]string{"Upload-Checksum": "md5 AAAA"}), 400)
	wrong := sha256.Sum256([]byte("xxxx"))
	expect(t, patchHTTP(t, srv, target, "one", "0", "abcd", map[string]string{"Upload-Checksum": "sha256 " + base64.StdEncoding.EncodeToString(wrong[:])}), 460)
	head = req(t, srv, "HEAD", target, "one", "", nil)
	if head.h.Get("Upload-Offset") != "0" {
		t.Fatal("failed chunk advanced offset")
	}
	first := sha1.Sum([]byte("abcd"))
	p := patchHTTP(t, srv, target, "one", "0", "abcd", map[string]string{"Upload-Checksum": "sha1 " + base64.StdEncoding.EncodeToString(first[:])})
	expect(t, p, 204)
	if p.h.Get("Upload-Offset") != "4" || p.h.Get("Upload-Expires") == "" {
		t.Fatal("wrong PATCH offset/expiry")
	}
	// Exercise core X-HTTP-Method-Override, with no cross-method auth bypass.
	p = req(t, srv, "POST", target, "one", "efgh", map[string]string{"X-HTTP-Method-Override": "PATCH", "Upload-Offset": "4", "Content-Type": mediaType})
	expect(t, p, 204)
	if p.h.Get("Upload-Offset") != "8" {
		t.Fatal("wrong final offset")
	}
	b, e := root.ReadFile("movie.bin")
	if e != nil || string(b) != "abcdefgh" {
		t.Fatalf("final readback %q %v", b, e)
	}
	head = req(t, srv, "HEAD", target, "one", "", nil)
	expect(t, head, 200)
	if head.h.Get("Upload-Offset") != "8" {
		t.Fatal("receipt offset")
	}
	expect(t, patchHTTP(t, srv, target, "one", "8", "", nil), 204)
	expect(t, req(t, srv, "DELETE", target, "one", "", nil), 409)
	if b, e = root.ReadFile("movie.bin"); e != nil || string(b) != "abcdefgh" {
		t.Fatal("published file removed")
	}
	close(accessLog)
	var sawPatch, sawPublish bool
	for a := range accessLog {
		if a.Name == "movie.bin" && a.Operation == OpPatch && a.Offset == 4 {
			sawPatch = true
		}
		if a.Name == "movie.bin" && a.Operation == OpPublish && a.Offset == 8 {
			sawPublish = true
		}
	}
	if !sawPatch || !sawPublish {
		t.Fatal("missing exact effective operation ACL gate")
	}
}

func TestHTTPHeadNeverPublishesAndExplicitFinalRetry(t *testing.T) {
	var permit atomic.Bool
	srv, _, root := httpFixture(t, func(_ *http.Request, a Access) error {
		if a.Operation == OpPublish && !permit.Load() {
			return ErrForbidden
		}
		return nil
	}, time.Second)
	c := createHTTP(t, srv, "one", "pending.bin", "4")
	loc := c.h.Get("Location")
	expect(t, patchHTTP(t, srv, loc, "one", "0", "data", nil), 403)
	if _, e := root.Lstat("pending.bin"); !os.IsNotExist(e) {
		t.Fatal("publication bypassed ACL")
	}
	permit.Store(true)
	for i := 0; i < 2; i++ {
		h := req(t, srv, "HEAD", loc, "one", "", nil)
		expect(t, h, 503)
		if h.h.Get("Upload-Offset") != "4" || h.h.Get("Mounvix-Upload-Recovery") != "zero-byte-patch" {
			t.Fatal("missing reconciliation state")
		}
		if _, e := root.Lstat("pending.bin"); !os.IsNotExist(e) {
			t.Fatal("HEAD unexpectedly published")
		}
	}
	expect(t, patchHTTP(t, srv, loc, "one", "4", "", nil), 204)
	h := req(t, srv, "HEAD", loc, "one", "", nil)
	expect(t, h, 200)
	if b, e := root.ReadFile("pending.bin"); e != nil || string(b) != "data" {
		t.Fatal("explicit retry did not publish")
	}
}

func TestHTTPMalformedHeadersCancelAndReadOnlyTail(t *testing.T) {
	srv, _, root := httpFixture(t, nil, time.Second)
	for _, tc := range []map[string]string{
		{"Upload-Length": "-1"}, {"Upload-Length": "+1"}, {"Upload-Length": "1.0"}, {"Upload-Length": "65"},
		{"Upload-Defer-Length": "1"}, {"Upload-Length": "4", "Upload-Concat": "partial"},
		{"Upload-Length": "4", "Upload-Metadata": metaName("../escape")},
		{"Upload-Length": "4", "Upload-Metadata": "filename bmFtZQ==,filename bmFtZQ=="},
		{"Upload-Length": "4", "Upload-Metadata": "password c2VjcmV0"},
	} {
		r := req(t, srv, "POST", "/files", "one", "", tc)
		if r.code != 400 && r.code != 413 {
			t.Fatalf("invalid create accepted %d", r.code)
		}
	}
	expect(t, req(t, srv, "POST", "/files", "one", "data", map[string]string{"Upload-Length": "4"}), 400)
	request, e := http.NewRequest("POST", srv.URL+"/files", nil)
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("X-Test-Owner", "one")
	request.Header.Set("Tus-Resumable", TusVersion)
	request.Header.Add("Upload-Length", "4")
	request.Header.Add("Upload-Length", "4")
	response, e := srv.Client().Do(request)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal("duplicate length accepted")
	}
	c := createHTTP(t, srv, "one", "keep", "4")
	loc := c.h.Get("Location")
	id := strings.TrimPrefix(loc, "/files/")
	// An interrupted uncommitted tail is observed without mutating storage.
	f, e := root.OpenFile(data(id), os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write([]byte("xx")); e != nil {
		t.Fatal(e)
	}
	f.Sync()
	f.Close()
	h := req(t, srv, "HEAD", loc, "one", "", nil)
	expect(t, h, 200)
	if h.h.Get("Upload-Offset") != "0" {
		t.Fatal("uncommitted data credited")
	}
	if info, e := root.Stat(data(id)); e != nil || info.Size() != 2 {
		t.Fatal("HEAD modified private data")
	}
	expect(t, req(t, srv, "DELETE", loc, "another", "", nil), 404)
	expect(t, req(t, srv, "DELETE", loc, "one", "", nil), 204)
	expect(t, req(t, srv, "HEAD", loc, "one", "", nil), 404)
	z := createHTTP(t, srv, "one", "empty", "0")
	if _, e = root.Stat("empty"); e != nil {
		t.Fatal("zero file not published")
	}
	expect(t, req(t, srv, "HEAD", z.h.Get("Location"), "one", "", nil), 200)
}

func TestHTTPBodyDeadlineLeavesOffsetUnchanged(t *testing.T) {
	srv, _, _ := httpFixture(t, nil, 60*time.Millisecond)
	c := createHTTP(t, srv, "one", "slow", "4")
	loc := c.h.Get("Location")
	conn, e := net.Dial("tcp", srv.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, e = fmt.Fprintf(conn, "PATCH %s HTTP/1.1\r\nHost: test\r\nX-Test-Owner: one\r\nTus-Resumable: 1.0.0\r\nUpload-Offset: 0\r\nContent-Type: %s\r\nContent-Length: 4\r\n\r\nab", loc, mediaType)
	if e != nil {
		t.Fatal(e)
	}
	resp, e := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "PATCH"})
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 408 {
		t.Fatalf("slow body status=%d", resp.StatusCode)
	}
	h := req(t, srv, "HEAD", loc, "one", "", nil)
	expect(t, h, 200)
	if h.h.Get("Upload-Offset") != "0" {
		t.Fatal("timed out chunk advanced")
	}
	expect(t, patchHTTP(t, srv, loc, "one", "0", "data", nil), 204)
}
