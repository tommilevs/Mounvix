package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/version"
)

type sharesView struct {
	CSRF    string
	Title   string
	Lang    string
	User    *User
	Cfg     Config
	Version string
	Roots   []Root
	Shares  []*share.Share
}

var errShareForbidden = errors.New("share forbidden")

func (a *App) sharePermitted(u *User, root Root, allowUpload bool) bool {
	if u == nil || u.Disabled {
		return false
	}
	perm := a.userPerm(u, root.Name)
	return perm != "" && (!allowUpload || (perm == "rw" && !root.ReadOnly))
}

func (a *App) userShares(u *User) []*share.Share {
	out := make([]*share.Share, 0)
	for _, s := range a.shares.List() {
		if u.IsAdmin() || s.CreatedBy == u.Name {
			out = append(out, s)
		}
	}
	return out
}

func (a *App) revokeUserShare(u *User, token string) bool {
	s := a.shares.Get(token)
	if s == nil || (!u.IsAdmin() && s.CreatedBy != u.Name) {
		return false
	}
	return a.shares.Revoke(token)
}

type shareSummary struct {
	share.Share
	PasswordProtected bool `json:"password_protected"`
}

func (a *App) shareSummaries(u *User) []shareSummary {
	out := make([]shareSummary, 0)
	for _, s := range a.userShares(u) {
		item := *s
		item.PasswordHash = ""
		out = append(out, shareSummary{Share: item, PasswordProtected: s.PasswordHash != ""})
	}
	return out
}

func (a *App) createUserShare(rootName, relPath, by string, ttl time.Duration, password string, allowUpload bool) (*share.Share, error) {
	root, ok := a.findRoot(rootName)
	if !ok {
		return nil, errors.New("root not found")
	}
	if !a.sharePermitted(a.store.Find(by), root, allowUpload) {
		return nil, errShareForbidden
	}
	if root.VolumeGuard != nil {
		if allowUpload {
			return nil, errGuardedPathUnavailable
		}
		rel, err := guardedShareRelative(relPath)
		if err != nil {
			return nil, err
		}
		pinned, err := a.openGuardedShareVolume(root)
		if err != nil {
			return nil, errGuardedPathUnavailable
		}
		defer pinned.Close()
		info, err := pinned.Stat(rel)
		if err != nil {
			return nil, errGuardedPathUnavailable
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return nil, errGuardedPathUnavailable
		}
		return a.shares.Create(rootName, rel, by, ttl, password, false)
	}
	full, err := safeJoin(root.Path, relPath)
	if err != nil {
		return nil, errors.New("invalid share path")
	}
	if a.isAppDataPath(full) {
		return nil, errors.New("application data cannot be shared")
	}
	return a.shares.Create(rootName, relPath, by, ttl, password, allowUpload)
}

// handleSharesPage — страница «Шары» в панели (создание/отзыв).
func (a *App) handleSharesPage(w http.ResponseWriter, r *http.Request) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Redirect(w, r, a.routePath("/login"), http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		switch r.PostFormValue("action") {
		case "create":
			hours, _ := time.ParseDuration(r.PostFormValue("hours") + "h")
			if hours <= 0 {
				hours = 24 * time.Hour
			}
			s, err := a.createUserShare(
				r.PostFormValue("root"),
				strings.TrimSpace(r.PostFormValue("path")),
				u.Name,
				hours,
				r.PostFormValue("password"),
				r.PostFormValue("allow_upload") != "",
			)
			if errors.Is(err, errGuardedPathUnavailable) {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			if errors.Is(err, errShareForbidden) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if err != nil {
				a.store.Audit(u.Name, "share_create_failed", err.Error())
			} else {
				a.store.Audit(u.Name, "share_create", s.Root+"/"+s.Path)
			}
		case "revoke":
			if a.revokeUserShare(u, r.PostFormValue("token")) {
				a.store.Audit(u.Name, "share_revoke", r.PostFormValue("token"))
			} else {
				http.NotFound(w, r)
				return
			}
		}
		http.Redirect(w, r, a.routePath("/shares"), http.StatusSeeOther)
		return
	}
	cfg := a.configSnapshot()
	roots := make([]Root, 0)
	for _, root := range cfg.Roots {
		if a.sharePermitted(u, root, false) {
			roots = append(roots, root)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = a.tmpl.ExecuteTemplate(w, "shares.html", &sharesView{
		Title: "Шары", Lang: cfg.Lang, Version: version.Version,
		User: u, CSRF: a.browserCSRFToken(r), Cfg: cfg, Roots: roots, Shares: a.userShares(u),
	})
}

type shareCreateRequest struct {
	Root        string `json:"root"`
	Path        string `json:"path"`
	Hours       int    `json:"hours"`
	Password    string `json:"password"`
	AllowUpload bool   `json:"allow_upload"`
}

// handleSharesAPI — JSON API для приложения.
func (a *App) handleSharesAPI(w http.ResponseWriter, r *http.Request) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"shares": a.shareSummaries(u)})
	case http.MethodPost:
		var req shareCreateRequest
		ct := r.Header.Get("Content-Type")
		if strings.Contains(ct, "application/json") {
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
		} else {
			_ = r.ParseForm()
			req.Root = r.PostFormValue("root")
			req.Path = r.PostFormValue("path")
			req.Hours = 24
			if h := r.PostFormValue("hours"); h != "" {
				if n, err := time.ParseDuration(h + "h"); err == nil {
					req.Hours = int(n.Hours())
				}
			}
			req.Password = r.PostFormValue("password")
			req.AllowUpload = r.PostFormValue("allow_upload") != ""
		}
		ttl := time.Duration(req.Hours) * time.Hour
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		s, err := a.createUserShare(req.Root, req.Path, u.Name, ttl, req.Password, req.AllowUpload)
		if errors.Is(err, errGuardedPathUnavailable) {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, errShareForbidden) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a.store.Audit(u.Name, "share_create", s.Root+"/"+s.Path)
		writeJSON(w, map[string]any{"token": s.Token, "url": "/s/" + s.Token})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *App) handleShareRevokeAPI(w http.ResponseWriter, r *http.Request) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodDelete {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/api/v1/shares/")
	if a.revokeUserShare(u, token) {
		a.store.Audit(u.Name, "share_revoke", token)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.NotFound(w, r)
}

// safeJoin не позволяет выйти за пределы базового каталога.
func safeJoin(base, rel string) (string, error) {
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == "." {
		cleaned = ""
	}
	if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("bad path")
	}
	full := filepath.Join(base, cleaned)
	b := filepath.Clean(base)
	if full != b && !strings.HasPrefix(full, b+string(os.PathSeparator)) {
		return "", fmt.Errorf("outside root")
	}
	return full, nil
}

func sharePathWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

// handlePublicShare — публичная страница ссылки /s/<token> и стриминг файла (Range).
func (a *App) handlePublicShare(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.URL.Path, "/s/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	s := a.shares.Get(token)
	if s == nil {
		http.Error(w, "Ссылка не найдена или истекла", http.StatusNotFound)
		return
	}
	root, ok := a.findRoot(s.Root)
	if !ok || !a.sharePermitted(a.store.Find(s.CreatedBy), root, false) {
		http.NotFound(w, r)
		return
	}
	if s.PasswordHash != "" && !a.shares.CheckCookie(token, cookieValue(r, a.shares.CookieName(token))) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if cookie, ok := a.shares.Unlock(token, r.PostFormValue("password")); ok {
				http.SetCookie(w, &http.Cookie{
					Name: a.shares.CookieName(token), Value: cookie, Path: "/",
					Expires: s.ExpiresAt, HttpOnly: true, SameSite: http.SameSiteLaxMode,
				})
				http.Redirect(w, r, a.routePath(r.URL.RequestURI()), http.StatusSeeOther)
				return
			}
			a.renderSharePassword(w, token, "Неверный пароль", http.StatusUnauthorized)
			return
		}
		a.renderSharePassword(w, token, "", http.StatusOK)
		return
	}
	if root.VolumeGuard != nil {
		a.serveGuardedPublicShare(w, r, s, root)
		return
	}
	base, err := safeJoin(root.Path, s.Path)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	sub := r.URL.Query().Get("path")
	target, err := safeJoin(base, sub)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if a.isAppDataPath(target) {
		http.NotFound(w, r)
		return
	}
	// Check both lexical and resolved boundaries before serving a public link.
	// Keep the configured root itself usable when it is a mount or symlink.
	resolvedRoot, err := filepath.EvalSymlinks(root.Path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	resolvedBase, err := filepath.EvalSymlinks(base)
	if err != nil || !sharePathWithin(resolvedRoot, resolvedBase) {
		http.NotFound(w, r)
		return
	}
	resolvedTarget, err := filepath.EvalSymlinks(target)
	if err != nil || !sharePathWithin(resolvedBase, resolvedTarget) || a.isAppDataPath(resolvedTarget) {
		http.NotFound(w, r)
		return
	}
	target = resolvedTarget
	st, err := os.Stat(target)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if st.IsDir() {
		a.renderShareDir(w, s, target, sub)
		return
	}
	f, err := os.Open(target)
	if err != nil {
		http.Error(w, "open failed", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	name := filepath.Base(target)
	ct := mimeByExt(name)
	disposition := "inline"
	if ct == "" {
		ct = "application/octet-stream"
		disposition = "attachment"
	}
	d := mime.FormatMediaType(disposition, map[string]string{"filename": name})
	if d == "" || strings.ContainsAny(d, "\r\n") {
		d = disposition
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", d)
	http.ServeContent(w, r, filepath.Base(target), st.ModTime(), f)
}

func (a *App) renderSharePassword(w http.ResponseWriter, token, errMsg string, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><html lang="ru"><head><meta charset="utf-8">`+
		`<meta name="viewport" content="width=device-width,initial-scale=1"><title>Mounvix — защищённая ссылка</title></head>`+
		`<body style="font-family:system-ui;background:#0f1b2d;color:#fff;display:flex;align-items:center;justify-content:center;min-height:100vh">`+
		`<form method="post" style="background:#fff;color:#17202a;padding:20px;border-radius:10px;width:300px">`+
		`<h3 style="margin-top:0">Защищённая ссылка</h3>%s`+
		`<label>Пароль<br><input type="password" name="password" required style="width:100%%;padding:6px"></label><br><br>`+
		`<button style="width:100%%;padding:8px">Открыть</button></form></body></html>`,
		func() string {
			if errMsg == "" {
				return ""
			}
			return `<p style="color:#b00020">` + html.EscapeString(errMsg) + `</p>`
		}())
}

func (a *App) renderShareDir(w http.ResponseWriter, s *share.Share, target, sub string) {
	entries, err := os.ReadDir(target)
	if err != nil {
		http.Error(w, "read dir failed", http.StatusInternalServerError)
		return
	}
	type row struct {
		Name  string
		IsDir bool
		Size  int64
		URL   string
	}
	rows := make([]row, 0, len(entries))
	for _, e := range entries {
		if a.isAppDataPath(filepath.Join(target, e.Name())) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		rel := filepath.ToSlash(filepath.Join(sub, e.Name()))
		rows = append(rows, row{
			Name:  e.Name(),
			IsDir: e.IsDir(),
			Size:  info.Size(),
			URL:   a.routePath("/s/" + s.Token + "?path=" + urlQueryEscape(rel)),
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="ru"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width,initial-scale=1"><title>Mounvix — ссылка</title></head>`)
	b.WriteString(`<body style="font-family:system-ui;max-width:800px;margin:20px auto;padding:0 12px">`)
	b.WriteString(`<h2>Общий доступ: ` + html.EscapeString(filepath.Base(target)) + `</h2>`)
	if sub != "" {
		parent := filepath.ToSlash(filepath.Dir(sub))
		if parent == "." {
			parent = ""
		}
		b.WriteString(`<p><a href="` + a.routePath("/s/"+s.Token+"?path="+urlQueryEscape(parent)) + `">← Наверх</a></p>`)
	}
	b.WriteString(`<ul style="list-style:none;padding:0">`)
	for _, r := range rows {
		icon := "📄"
		if r.IsDir {
			icon = "📁"
		}
		b.WriteString(`<li style="padding:6px 0;border-bottom:1px solid #e6e9ee"><a href="` + r.URL + `">` + icon + ` ` + html.EscapeString(r.Name) + `</a></li>`)
	}
	b.WriteString(`</ul></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// urlQueryEscape — минимальное экранирование для query-параметра.
func urlQueryEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '/':
			b.WriteRune(r)
		default:
			b.WriteString("%")
			b.WriteString(fmt.Sprintf("%02X", r))
		}
	}
	return b.String()
}
