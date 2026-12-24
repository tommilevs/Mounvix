package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTextPreviewValidation(t *testing.T) {
	for _, s := range []string{"root=share&path=file.txt", "root=share&path=dir/a%2Bb.MD", "root=share&path=%D1%84%D0%B0%D0%B9%D0%BB.py"} {
		if _, _, ok := textPreviewPath(s); !ok {
			t.Fatalf("valid path %q", s)
		}
	}
	for _, s := range []string{"root=share&path=../a.txt", "root=share&path=/a.txt", "root=share&path=dir//a.txt", "root=share&path=dir%5Ca.txt", "root=share&path=a%00.txt", "root=share&path=a%0A.txt", "root=share&path=a.txt&path=b.txt", "root=share&path=a.txt&extra=1", "root=share&path=%ZZ", "root=share&path=" + strings.Repeat("x", textPreviewMaxQuery)} {
		if _, _, ok := textPreviewPath(s); ok {
			t.Fatal("unsafe or ambiguous path accepted")
		}
	}
	for _, s := range []string{"x.html", "x.htm", "x.svg", "x.pdf", "x.exe", "x.png", ".env", "x.key"} {
		if supportedTextPreview(s) {
			t.Fatalf("unsafe type %q", s)
		}
	}
	if !supportedTextPreview("x.MD") || !supportedTextPreview("x.go") || !validTextPreview([]byte("<script>alert(1)</script>\r\n\tтекст")) {
		t.Fatal("valid inert source rejected")
	}
	for _, b := range [][]byte{{0}, {0xff}, {0x1b}, {0xc2, 0x80}} {
		if validTextPreview(b) {
			t.Fatal("unsafe/control/non UTF-8 accepted")
		}
	}
}
func TestTextPreviewDefaultRouteAuthNoAmbientFallback(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	path := "/api/v1/preview/text?root=share&path=hello.txt"
	call := func(session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := call(""); w.Code != 401 {
		t.Fatal("anonymous preview")
	}
	if e := a.store.AddUser("preview-denied", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	if w := call(a.store.CreateSession("preview-denied")); w.Code != 403 {
		t.Fatal("no ACL preview")
	}
	if w := call(a.store.CreateSession("admin")); w.Code != 503 || w.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("ambient fallback enabled")
	}
}
