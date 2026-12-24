//go:build linux

package app

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Exercise actual legacy WebDAV PUT/GET and ordinary authenticated file readback,
// using opaque synthetic data only. Guarded ZIP streaming is covered separately.
func TestLegacyArbitraryFileRoundTrip(t *testing.T) {
	a, share := newTestApp(t)
	defer a.Close()
	const writer, password = "ordinary-writer", "fixture-only-pass"
	hash, e := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	if e := a.store.AddUserHash(writer, string(hash), "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL(writer, map[string]string{"share": "rw"})
	session := a.store.CreateSession(writer)
	server := httptest.NewServer(a)
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path string, body []byte, dav bool, rangeValue string) (*http.Response, []byte) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		r, e := http.NewRequest(method, server.URL+path, reader)
		if e != nil {
			t.Fatal(e)
		}
		if dav {
			r.SetBasicAuth(writer, password)
		} else {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		if rangeValue != "" {
			r.Header.Set("Range", rangeValue)
		}
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		got, e := io.ReadAll(io.LimitReader(res.Body, 64<<10+1))
		if e != nil || len(got) > 64<<10 {
			t.Fatal("fixture readback unavailable or oversized")
		}
		return res, got
	}
	apiPath := func(name string) string {
		return "/api/v1/file?" + (url.Values{"root": {"share"}, "path": {name}}).Encode()
	}
	davPath := func(name string) string { return "/dav/share/" + url.PathEscape(name) }

	binary := make([]byte, 768)
	for i := range binary {
		binary[i] = byte(i % 256)
	}
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	entry, e := zw.CreateHeader(&zip.FileHeader{Name: "inside.txt", Method: zip.Store})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = entry.Write([]byte("synthetic archive only\n")); e != nil {
		t.Fatal(e)
	}
	if e = zw.Close(); e != nil {
		t.Fatal(e)
	}
	pdf := []byte("%PDF-1.4\n% synthetic document bytes; not rendered by test\n%%EOF\n")
	html := []byte("<html><script>window.fixtureOnly=true</script></html>")
	svg := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>fixtureOnly</script></svg>")
	cases := []struct {
		name, davType, apiType string
		payload                []byte
		attachment             bool
	}{
		{"данные + 100% #.bin", "application/octet-stream", "application/octet-stream", binary, true},
		{"архив + # 100%.zip", "application/zip", "application/octet-stream", z.Bytes(), true},
		{"документ + # 100%.pdf", "application/pdf", "application/pdf", pdf, false},
		{"unsafe.html", "", "application/octet-stream", html, true},
		{"unsafe.svg", "", "application/octet-stream", svg, true},
		{"opaque.unknownfixture", "", "application/octet-stream", html, true},
		{"ordinary.txt", "text/plain", "text/plain", []byte("plain text\n"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := sha256.Sum256(tc.payload)
			res, _ := request(http.MethodPut, davPath(tc.name), tc.payload, true, "")
			if res.StatusCode != http.StatusCreated {
				t.Fatalf("DAV upload=%d", res.StatusCode)
			}
			onDisk, e := os.ReadFile(filepath.Join(share, tc.name))
			if e != nil || sha256.Sum256(onDisk) != want {
				t.Fatal("filename/bytes changed on disk")
			}
			res, got := request(http.MethodGet, davPath(tc.name), nil, true, "")
			if res.StatusCode != 200 || sha256.Sum256(got) != want {
				t.Fatalf("DAV readback=%d or checksum mismatch", res.StatusCode)
			}
			davType, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
			if tc.davType != "" && (e != nil || davType != tc.davType) {
				t.Fatalf("DAV MIME=%q want %q", davType, tc.davType)
			}
			res, got = request(http.MethodGet, apiPath(tc.name), nil, false, "")
			if res.StatusCode != 200 || sha256.Sum256(got) != want {
				t.Fatalf("ordinary API readback=%d or checksum mismatch", res.StatusCode)
			}
			apiType, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
			if e != nil || apiType != tc.apiType {
				t.Errorf("ordinary API MIME=%q want %q", apiType, tc.apiType)
			}
			if res.Header.Get("X-Content-Type-Options") != "nosniff" {
				t.Error("ordinary file stream permits MIME sniff")
			}
			if tc.attachment {
				disp, params, e := mime.ParseMediaType(res.Header.Get("Content-Disposition"))
				if e != nil || disp != "attachment" || params["filename"] != tc.name {
					t.Errorf("safe exact attachment filename missing: %q", res.Header.Get("Content-Disposition"))
				}
			} else if res.Header.Get("Content-Disposition") != "" {
				t.Error("established explicit document/text preview no longer inline")
			}
			if tc.attachment {
				head, b := request(http.MethodHead, apiPath(tc.name), nil, false, "")
				if head.StatusCode != 200 || len(b) != 0 || head.ContentLength != int64(len(tc.payload)) ||
					head.Header.Get("Content-Disposition") != res.Header.Get("Content-Disposition") ||
					head.Header.Get("X-Content-Type-Options") != "nosniff" {
					t.Error("attachment HEAD contract changed")
				}
				part, b := request(http.MethodGet, apiPath(tc.name), nil, false, "bytes=0-2")
				if part.StatusCode != http.StatusPartialContent || !bytes.Equal(b, tc.payload[:3]) ||
					part.Header.Get("Content-Disposition") != res.Header.Get("Content-Disposition") ||
					part.Header.Get("X-Content-Type-Options") != "nosniff" {
					t.Error("attachment Range contract changed")
				}
			}
		})
	}
	// The legacy API formerly trimmed the query, silently aliasing distinct
	// whitespace-bearing file names. Reject ambiguity rather than returning
	// a different object's bytes. DAV must still retain exact file names.
	for name, payload := range map[string][]byte{"ambiguous.txt": []byte("trimmed object"), " ambiguous.txt ": []byte("exact object")} {
		res, _ := request(http.MethodPut, davPath(name), payload, true, "")
		if res.StatusCode != 201 {
			t.Fatalf("DAV exact whitespace upload=%d", res.StatusCode)
		}
		res, got := request(http.MethodGet, davPath(name), nil, true, "")
		if res.StatusCode != 200 || !bytes.Equal(got, payload) {
			t.Fatal("DAV whitespace filename aliased")
		}
	}
	res, _ := request(http.MethodGet, apiPath(" ambiguous.txt "), nil, false, "")
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("ambiguous legacy query status=%d; must not serve a different file", res.StatusCode)
	}
	a.store.SetACL(writer, map[string]string{})
	res, _ = request(http.MethodGet, apiPath(cases[0].name), nil, false, "")
	if res.StatusCode != 403 {
		t.Fatal("ordinary file read authorized after ACL removal")
	}
}
