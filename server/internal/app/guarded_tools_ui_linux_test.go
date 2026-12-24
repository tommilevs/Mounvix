//go:build linux

package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGuardedToolsUI(t *testing.T) {
	f := newZIPPinFixture(t)
	browser := f.a.store.CreateBrowserSession("zip-reader")
	get := func(path, session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		w := httptest.NewRecorder()
		f.a.ServeHTTP(w, r)
		return w
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedZIPEnabled = false
	f.a.cfgMu.Unlock()
	if w := get("/file-tools", browser); w.Code != 404 {
		t.Fatal("disabled page visible", w.Code)
	}
	if w := get("/folders", browser); strings.Contains(w.Body.String(), "/file-tools") {
		t.Fatal("disabled navigation visible")
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedRenamePreviewEnabled = true
	template := f.a.cfg.Roots[0]
	escaped := template
	escaped.Name = "q\"><img src=x onerror=alert(1)>"
	private := template
	private.Name = "private-root-do-not-show"
	ambient := template
	ambient.Name = "ambient-root"
	ambient.VolumeGuard = nil
	f.a.cfg.Roots = append(f.a.cfg.Roots, escaped, private, ambient)
	f.a.cfgMu.Unlock()
	f.a.store.SetACL("zip-reader", map[string]string{"share": "r", escaped.Name: "r", ambient.Name: "r"})
	if w := get("/file-tools", f.session); w.Code != 404 {
		t.Fatal("native session enabled browser page", w.Code)
	}
	if w := get("/file-tools", ""); w.Code == 200 {
		t.Fatal("anonymous page allowed")
	}
	w := get("/file-tools", browser)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "data-tool=\"rename\"") || !strings.Contains(body, "data-tool=\"preview\"") ||
		strings.Contains(body, "data-tool=\"zip-manifest\"") || strings.Contains(body, "data-tool=\"usage\"") || strings.Contains(body, "data-tool=\"search\"") ||
		strings.Contains(body, "private-root-do-not-show") || strings.Contains(body, "ambient-root") || strings.Contains(body, f.dir) ||
		strings.Contains(body, "<img src=x onerror") || !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") ||
		strings.Contains(body, browser) || !strings.Contains(body, sessionCSRFToken(browser)) {
		t.Fatal("control visibility, data leak or escaping failure", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") || w.Header().Get("Referrer-Policy") != "no-referrer" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("missing inert page headers")
	}
	if w = get("/folders", browser); !strings.Contains(w.Body.String(), "/file-tools") {
		t.Fatal("enabled navigation absent")
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedZIPEnabled = true
	f.a.cfg.GuardedUsageMapEnabled = true
	f.a.cfg.GuardedMetadataSearchEnabled = true
	f.a.cfg.PublicBasePath = "/mounvix"
	f.a.cfgMu.Unlock()
	w = get("/mounvix/file-tools", browser)
	body = w.Body.String()
	for _, s := range []string{"data-tool=\"zip-manifest\"", "data-tool=\"usage\"", "data-tool=\"search\"", "/mounvix/api/v1/archive/zip", "/mounvix/api/v1/rename/preview", "/mounvix/api/v1/usage/map", "/mounvix/api/v1/search/metadata", "/mounvix/api/v1/preview/text", "/mounvix/guarded-tools.js", "X-Mounvix-Archive-Status: complete", "referrerpolicy=\"no-referrer\""} {
		if w.Code != 200 || !strings.Contains(body, s) {
			t.Fatalf("missing control %q", s)
		}
	}
	if strings.Contains(body, "data-tool=\"zip-manifest\" data-endpoint=") || strings.Contains(body, "/api/v1/rename/execute") {
		t.Fatal("unsafe action exposed")
	}
	asset := get("/mounvix/guarded-tools.js", browser)
	if asset.Code != 200 || !strings.Contains(asset.Header().Get("Content-Type"), "javascript") || strings.Contains(asset.Body.String(), ".innerHTML") || strings.Contains(asset.Body.String(), "res.blob(") || !strings.Contains(asset.Body.String(), "X-CSRF-Token") || !strings.Contains(asset.Body.String(), "output.textContent = raw") {
		t.Fatal("unsafe or missing local script")
	}
	post := func(path, token, origin string) *zipFixtureResponse {
		req := httptest.NewRequest(http.MethodPost, "http://example.test/mounvix"+path, strings.NewReader(`{"root":"share","paths":["a.txt"],"operation":"prefix","text":"x"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		if token != "" {
			req.Header.Set("X-CSRF-Token", token)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.AddCookie(&http.Cookie{Name: cookieName, Value: browser})
		w := newZipFixtureResponse()
		f.a.ServeHTTP(w, req)
		return w
	}
	if w := post("/api/v1/rename/preview", "", ""); w.Code != 403 {
		t.Fatal("missing CSRF accepted", w.Code)
	}
	if w := post("/api/v1/rename/preview", sessionCSRFToken(browser), "http://evil.test"); w.Code != 403 {
		t.Fatal("cross-origin accepted", w.Code)
	}
	if w := post("/api/v1/rename/preview", sessionCSRFToken(browser), "http://example.test"); w.Code != 503 {
		t.Fatal("valid token didn't reach guarded rejection", w.Code)
	}
	f.a.store.SetACL("zip-reader", map[string]string{"ambient-root": "r"})
	if w := get("/mounvix/file-tools", browser); w.Code != 404 || strings.Contains(w.Body.String(), "share") {
		t.Fatal("revoked tools visible", w.Code)
	}
	if w := get("/mounvix/folders", browser); strings.Contains(w.Body.String(), "/file-tools") {
		t.Fatal("revoked navigation visible")
	}
	admin := f.a.store.CreateBrowserSession("admin")
	f.a.cfgMu.Lock()
	for i := 0; i < 70; i++ {
		rt := template
		rt.Name = fmt.Sprintf("cap-%03d", i)
		f.a.cfg.Roots = append(f.a.cfg.Roots, rt)
	}
	f.a.cfgMu.Unlock()
	w = get("/mounvix/file-tools", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "cap-000") || strings.Contains(w.Body.String(), "cap-069") {
		t.Fatal("bounded root DOM/admin ACL", w.Code)
	}
}
