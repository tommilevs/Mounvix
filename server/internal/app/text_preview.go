package app

import (
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const textPreviewMaxBytes = 64 * 1024
const textPreviewMaxQuery = 16 * 1024

// Process-wide admission: at most one bounded preview read. A stuck local
// syscall cannot start more preview workers or block unrelated requests.
var textPreviewGate sync.Mutex

func supportedTextPreview(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".txt", ".log", ".md", ".markdown", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".csv", ".tsv", ".go", ".py", ".js", ".ts", ".jsx", ".tsx", ".css", ".sh", ".bash", ".ps1", ".c", ".h", ".cpp", ".hpp", ".rs", ".java", ".kt", ".sql":
		return true
	default:
		return false
	}
}
func validTextPreview(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}
func textPreviewPath(q string) (string, string, bool) {
	if q == "" || len(q) > textPreviewMaxQuery {
		return "", "", false
	}
	v, e := url.ParseQuery(q)
	if e != nil || len(v) != 2 || len(v["root"]) != 1 || len(v["path"]) != 1 {
		return "", "", false
	}
	root, rel := v.Get("root"), v.Get("path")
	if root == "" || len(root) > 128 || rel == "" || len(rel) > 4096 || !utf8.ValidString(root) || !utf8.ValidString(rel) || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") || path.Clean(rel) != rel || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", "", false
	}
	for _, r := range root + rel {
		if unicode.IsControl(r) {
			return "", "", false
		}
	}
	return root, rel, true
}

// Session and permission are read together under the same Store mutex used
// by ACL edits. Do not retain Store.Find's mutable user pointer.
func (a *App) textPreviewPermission(r *http.Request, root string) int {
	c, e := r.Cookie(cookieName)
	if e != nil || a.store == nil {
		return http.StatusUnauthorized
	}
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[c.Value]
	if !ok || !time.Now().Before(session.Exp) {
		return http.StatusUnauthorized
	}
	for _, u := range s.users {
		if u.Name == session.User && !u.Disabled {
			if a.userPerm(u, root) != "" {
				return http.StatusOK
			}
			return http.StatusForbidden
		}
	}
	return http.StatusUnauthorized
}
func (a *App) textPreviewRoot(name string) (Root, bool) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	for _, root := range a.cfg.Roots {
		if root.Name == name {
			if root.VolumeGuard != nil {
				id := *root.VolumeGuard
				root.VolumeGuard = &id
			}
			return root, true
		}
	}
	return Root{}, false
}
func textPreviewHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
func textPreviewDenied(w http.ResponseWriter, status int) {
	if status == http.StatusUnauthorized {
		http.Error(w, "unauthorized", status)
	} else {
		http.Error(w, "forbidden", http.StatusForbidden)
	}
}
func textPreviewUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "30")
	http.Error(w, "storage volume unavailable", http.StatusServiceUnavailable)
}
func (a *App) handleTextPreview(w http.ResponseWriter, r *http.Request) {
	a.serveTextPreview(w, r, volumeguard.Open)
}

// opener is the production verified-volume operation. Only package tests
// supply a disposable pinned-directory fixture without requiring mount
// privileges; no runtime configuration can replace this function.
func (a *App) serveTextPreview(w http.ResponseWriter, r *http.Request, opener func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)) {
	textPreviewHeaders(w)
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rootName, rel, ok := textPreviewPath(r.URL.RawQuery)
	if !ok {
		http.Error(w, "invalid preview path", http.StatusBadRequest)
		return
	}
	if status := a.textPreviewPermission(r, rootName); status != http.StatusOK {
		textPreviewDenied(w, status)
		return
	}
	root, found := a.textPreviewRoot(rootName)
	if !found {
		http.NotFound(w, r)
		return
	}
	// No ambient path fallback. This feature is only available for explicitly
	// configured guarded roots on verified local volumes.
	if root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		textPreviewUnavailable(w)
		return
	}
	if !supportedTextPreview(rel) {
		http.Error(w, "unsupported preview type", http.StatusUnsupportedMediaType)
		return
	}
	if !textPreviewGate.TryLock() {
		w.Header().Set("Retry-After", "2")
		http.Error(w, "preview busy", http.StatusTooManyRequests)
		return
	}
	defer textPreviewGate.Unlock()
	p, e := opener(*root.VolumeGuard)
	if e != nil || p == nil {
		textPreviewUnavailable(w)
		return
	}
	defer p.Close()
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, p) {
		textPreviewUnavailable(w)
		return
	}
	mountInstance, e := p.VerifiedMountInstance()
	if e != nil {
		textPreviewUnavailable(w)
		return
	}
	f, e := p.OpenFile(rel, os.O_RDONLY, 0)
	if e != nil {
		switch {
		case errors.Is(e, os.ErrPermission):
			http.Error(w, "forbidden", http.StatusForbidden)
		case errors.Is(e, os.ErrNotExist):
			http.NotFound(w, r)
		default:
			textPreviewUnavailable(w)
		}
		return
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil {
		textPreviewUnavailable(w)
		return
	}
	if !before.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	if before.Size() < 0 || before.Size() > textPreviewMaxBytes {
		http.Error(w, "preview too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.Context().Err() != nil {
		return
	}
	data, e := io.ReadAll(io.LimitReader(f, textPreviewMaxBytes+1))
	if e != nil {
		textPreviewUnavailable(w)
		return
	}
	if len(data) > textPreviewMaxBytes {
		http.Error(w, "preview too large", http.StatusRequestEntityTooLarge)
		return
	}
	after, e := f.Stat()
	if e != nil {
		textPreviewUnavailable(w)
		return
	}
	if int64(len(data)) != before.Size() || !volumeguard.SameProofMetadata(before, after) {
		http.Error(w, "preview source changed", http.StatusConflict)
		return
	}
	if !validTextPreview(data) {
		http.Error(w, "unsupported text encoding", http.StatusUnsupportedMediaType)
		return
	}
	current, found := a.textPreviewRoot(root.Name)
	if !found || current.VolumeGuard == nil || current.Path != root.Path || *current.VolumeGuard != *root.VolumeGuard || !guardedStateIsolated(a.configSnapshot(), a.cfgPath, p) || p.VerifyMarker() != nil {
		textPreviewUnavailable(w)
		return
	}
	// The original descriptor remains pinned if the mount is detached.
	// Reopen the currently configured guard only to verify mount instance and
	// current path metadata; never read content through a replacement.
	fresh, e := opener(*current.VolumeGuard)
	if e != nil || fresh == nil {
		textPreviewUnavailable(w)
		return
	}
	defer fresh.Close()
	freshMount, e := fresh.VerifiedMountInstance()
	if e != nil || freshMount != mountInstance {
		textPreviewUnavailable(w)
		return
	}
	latest, e := fresh.Stat(rel)
	if e != nil {
		if errors.Is(e, volumeguard.ErrUnavailable) {
			textPreviewUnavailable(w)
		} else {
			http.Error(w, "preview source changed", http.StatusConflict)
		}
		return
	}
	if !volumeguard.SameProofMetadata(before, latest) {
		http.Error(w, "preview source changed", http.StatusConflict)
		return
	}
	final, found := a.textPreviewRoot(root.Name)
	if !found || final.VolumeGuard == nil || final.Path != root.Path || *final.VolumeGuard != *root.VolumeGuard || !guardedStateIsolated(a.configSnapshot(), a.cfgPath, fresh) || fresh.VerifyMarker() != nil {
		textPreviewUnavailable(w)
		return
	}
	// ACL, session and root guard were checked at acquisition and rechecked
	// before publication. No lock is held across file or network IO.
	if status := a.textPreviewPermission(r, rootName); status != http.StatusOK {
		textPreviewDenied(w, status)
		return
	}
	if r.Context().Err() != nil {
		return
	}
	// Never render Markdown, source, markup, PDF or an executable document.
	// Browser display is inert raw UTF-8 text with a strict MIME and CSP.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}
