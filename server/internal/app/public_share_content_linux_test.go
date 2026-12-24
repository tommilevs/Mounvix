//go:build linux

package app

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A public link must not turn uploaded content into executable same-origin HTML.
func TestLegacyPublicShareContentSafety(t *testing.T) {
	a, root := newTestApp(t)
	defer a.Close()
	dir := filepath.Join(root, "fixture")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := a.shares.Create("share", "fixture", "admin", time.Hour, "", false)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	c := srv.Client()
	c.Timeout = 5 * time.Second
	base := srv.URL + "/s/" + s.Token
	cases := []struct{ name, contentType, disposition, data string }{
		{"active.html", "application/octet-stream", "attachment", "<html><script>fixtureOnly</script></html>"},
		{"active.svg", "application/octet-stream", "attachment", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>fixtureOnly</script></svg>"},
		{"opaque.xyzfixture", "application/octet-stream", "attachment", "<html>unknown extension</html>"},
		{"quote\"; +%#-файл.html", "application/octet-stream", "attachment", "<html>literal bytes</html>"},
		{"line\r\nX-Fixture: yes.html", "application/octet-stream", "attachment", "<html>header safety</html>"},
		{"text\"file.txt", "text/plain; charset=utf-8", "inline", "<html>plain text</html>"},
		{"safe.pdf", "application/pdf", "inline", "%PDF-1.4\n%%EOF\n"},
		{"image.png", "image/png", "inline", "\x89PNG\r\n\x1a\nfixture"},
		{"video.mp4", "video/mp4", "inline", "synthetic media bytes"},
	}
	request := func(method, target, rng string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		got, err := io.ReadAll(io.LimitReader(res.Body, 4097))
		if err != nil || len(got) > 4096 {
			t.Fatal("bounded response failed")
		}
		return res, got
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, tc.name), []byte(tc.data), 0600); err != nil {
				t.Fatal(err)
			}
			target := base + "?" + url.Values{"path": {tc.name}}.Encode()
			for _, method := range []string{"GET", "HEAD", "Range"} {
				verb, rng, wantStatus, wantBody := method, "", 200, []byte(tc.data)
				if method == "HEAD" {
					wantBody = nil
				}
				if method == "Range" {
					verb, rng, wantStatus, wantBody = "GET", "bytes=1-3", 206, []byte(tc.data)[1:4]
				}
				res, got := request(verb, target, rng)
				if res.StatusCode != wantStatus || !bytes.Equal(got, wantBody) {
					t.Errorf("%s status=%d body exact=%t", method, res.StatusCode, bytes.Equal(got, wantBody))
				}
				if res.Header.Get("Content-Type") != tc.contentType || res.Header.Get("X-Content-Type-Options") != "nosniff" {
					t.Errorf("%s content type=%q nosniff=%q", method, res.Header.Get("Content-Type"), res.Header.Get("X-Content-Type-Options"))
				}
				d := res.Header.Get("Content-Disposition")
				typ, params, e := mime.ParseMediaType(d)
				if e != nil || typ != tc.disposition || params["filename"] != tc.name || strings.ContainsAny(d, "\r\n") || res.Header.Get("X-Fixture") != "" {
					t.Errorf("%s unsafe disposition %q", method, d)
				}
			}
		})
	}
	if !a.shares.Revoke(s.Token) {
		t.Fatal("fixture revoke failed")
	}
	if res, _ := request("GET", base+"?path=active.html", ""); res.StatusCode != 404 {
		t.Errorf("revoked public link status=%d", res.StatusCode)
	}
}
