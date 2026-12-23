package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// Domain-separated token bound to the individual random session, not the user.
// The login cookie remains HttpOnly; only the derived token is rendered.
func sessionCSRFToken(session string) string {
	mac := hmac.New(sha256.New, []byte(session))
	_, _ = mac.Write([]byte("mounvix-browser-csrf-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

func (a *App) browserCSRFToken(r *http.Request) string {
	c, err := r.Cookie(cookieName)
	if err != nil || !a.store.IsBrowserSession(c.Value) {
		return ""
	}
	return sessionCSRFToken(c.Value)
}

func (a *App) browserCSRFAllowed(w http.ResponseWriter, r *http.Request, path string) bool {
	want := a.browserCSRFToken(r)
	if want == "" {
		// Native v0.2.8 clients authenticate through the JSON session endpoint.
		// Preserve legacy native compatibility; origin guards still apply.
		return true
	}
	// A browser session's HTML carries a session-bound secret.
	w.Header().Set("Cache-Control", "no-store")
	if isSafeMethod(r.Method) || !browserMutationRoute(path) || path == "/login" || path == "/register" || path == "/api/v1/session" {
		return true
	}
	values := r.Header.Values("X-CSRF-Token")
	if len(values) != 0 {
		return len(values) == 1 && hmac.Equal([]byte(values[0]), []byte(want))
	}
	if strings.HasPrefix(path, "/api/v1/") || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return false
	}
	if err := r.ParseForm(); err != nil {
		return false
	}
	values = r.PostForm["_csrf"]
	return len(values) == 1 && hmac.Equal([]byte(values[0]), []byte(want))
}
