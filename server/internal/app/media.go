package app

import (
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/media"
	"github.com/tommilevs/Mounvix/server/internal/version"
)

type mediaEntry struct {
	Name     string
	Path     string
	ThumbURL string
	FileURL  string
	IsVideo  bool
}

type mediaView struct {
	CSRF    string
	Title   string
	Lang    string
	User    *User
	Cfg     Config
	Version string
	Root    string
	Path    string
	Entries []mediaEntry
}

func (a *App) mediaAuth(w http.ResponseWriter, r *http.Request) (*User, bool) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	return u, true
}

func (a *App) resolveUserPath(w http.ResponseWriter, r *http.Request, u *User) (string, Root, string, bool) {
	rootName := r.URL.Query().Get("root")
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	root, ok := a.findRoot(rootName)
	if !ok {
		http.NotFound(w, r)
		return "", Root{}, "", false
	}
	if a.userPerm(u, rootName) == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", Root{}, "", false
	}
	if root.VolumeGuard != nil {
		http.Error(w, errGuardedPathUnavailable.Error(), http.StatusServiceUnavailable)
		return "", Root{}, "", false
	}
	full, err := safeJoin(root.Path, path)
	if err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return "", Root{}, "", false
	}
	if a.isAppDataPath(full) {
		http.NotFound(w, r)
		return "", Root{}, "", false
	}
	return rootName, root, full, true
}

func (a *App) handleThumb(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		a.handleVideoPreviewUpload(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.mediaAuth(w, r)
	if !ok {
		return
	}
	if root, found := a.findRoot(r.URL.Query().Get("root")); found && root.VolumeGuard != nil {
		a.serveGuardedStillPreview(w, r, root, a.openGuardedStillVolume)
		return
	}
	rootName, _, full, ok := a.resolveUserPath(w, r, u)
	if !ok {
		return
	}
	cacheDir := filepath.Join(a.cfg.DataDir, "cache", "thumbs")
	maxW := 512
	if v := r.URL.Query().Get("w"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 64 && n <= 1024 {
			maxW = n
		}
	}
	rel := filepath.ToSlash(r.URL.Query().Get("path"))
	if media.IsVideo(full) {
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			http.NotFound(w, r)
			return
		}
		out := media.VideoPosterCachePath(cacheDir, rootName, rel, 300, st.Size(), st.ModTime().UnixNano())
		if _, err := os.Stat(out); err != nil {
			http.NotFound(w, r)
			return
		}
		// The phone poster may be replaced asynchronously by the selected frame.
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, out)
		return
	}
	if !media.Supported(full) {
		http.Error(w, "unsupported media", http.StatusUnsupportedMediaType)
		return
	}
	out := media.CachePath(cacheDir, rootName, rel, maxW)
	if _, err := os.Stat(out); err != nil {
		if _, err := media.Generate(full, out, maxW); err != nil {
			http.Error(w, "thumb failed", http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Cache-Control", "private, max-age=86400")
	http.ServeFile(w, r, out)
}

func (a *App) handleFileStream(w http.ResponseWriter, r *http.Request) {
	u, ok := a.mediaAuth(w, r)
	if !ok {
		return
	}
	if root, found := a.findRoot(r.URL.Query().Get("root")); found && root.VolumeGuard != nil {
		a.serveGuardedMediaFile(w, r, u, root)
		return
	}
	// The legacy resolver trims whitespace. Do not silently serve another
	// object when an ordinary-file query names a whitespace-bearing path.
	// Exact WebDAV filename handling remains unchanged.
	rel := r.URL.Query().Get("path")
	if strings.TrimSpace(rel) != rel {
		http.Error(w, "ambiguous file path", http.StatusBadRequest)
		return
	}
	_, _, full, ok := a.resolveUserPath(w, r, u)
	if !ok {
		return
	}
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	name := filepath.Base(full)
	ct := mimeByExt(name)
	// Preserve the established explicit preview types (including PDF), but
	// never let ServeContent sniff arbitrary uploaded HTML/SVG or unknown
	// bytes into active same-origin content.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if ct == "" {
		ct = "application/octet-stream"
		d := mime.FormatMediaType("attachment", map[string]string{"filename": name})
		if d == "" || strings.ContainsAny(d, "\r\n") {
			d = "attachment"
		}
		w.Header().Set("Content-Disposition", d)
	}
	w.Header().Set("Content-Type", ct)
	http.ServeContent(w, r, name, st.ModTime(), f)
}

func (a *App) handleMediaPage(w http.ResponseWriter, r *http.Request) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Redirect(w, r, a.routePath("/login"), http.StatusSeeOther)
		return
	}
	cfg := a.configSnapshot()
	v := &mediaView{Title: "Медиа", Lang: cfg.Lang, User: u, CSRF: a.browserCSRFToken(r), Cfg: cfg, Version: version.Version}
	rootName := r.URL.Query().Get("root")
	if rootName == "" && len(cfg.Roots) > 0 {
		rootName = cfg.Roots[0].Name
	}
	v.Root = rootName
	v.Path = strings.TrimSpace(r.URL.Query().Get("path"))
	if root, ok := a.findRoot(rootName); ok {
		if a.userPerm(u, rootName) == "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if root.VolumeGuard != nil {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			v.Path = r.URL.Query().Get("path")
			entries, e := a.guardedStillEntries(r, root, v.Path, a.openGuardedStillVolume)
			if e != nil {
				guardedGalleryFailure(w, e)
				return
			}
			freshUser, ok := a.cookieUser(r)
			if !ok || a.userPerm(freshUser, root.Name) == "" {
				guardedGalleryFailure(w, os.ErrPermission)
				return
			}
			v.User = freshUser
			v.Entries = entries
			// Do not expose paths of other ACL-restricted guarded roots in the form.
			v.Cfg.Roots = make([]Root, 0, len(cfg.Roots))
			for _, candidate := range cfg.Roots {
				if a.userPerm(freshUser, candidate.Name) != "" {
					v.Cfg.Roots = append(v.Cfg.Roots, candidate)
				}
			}
			w.Header().Set("Cache-Control", "private, no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
		} else if full, err := safeJoin(root.Path, v.Path); err == nil && !a.isAppDataPath(full) {
			if entries, err := os.ReadDir(full); err == nil {
				for _, e := range entries {
					if e.IsDir() {
						continue
					}
					child := filepath.ToSlash(filepath.Join(v.Path, e.Name()))
					isVideo := media.IsVideo(child)
					if !media.Supported(child) && !isVideo {
						continue
					}
					q := url.Values{"root": {rootName}, "path": {child}}
					thumbURL := a.routePath("/api/v1/thumbs?" + q.Encode() + "&w=300")
					if isVideo {
						if st, err := os.Stat(filepath.Join(root.Path, filepath.FromSlash(child))); err == nil && !st.IsDir() {
							cache := media.VideoPosterCachePath(filepath.Join(cfg.DataDir, "cache", "thumbs"), rootName, child, 300, st.Size(), st.ModTime().UnixNano())
							if _, err := os.Stat(cache); err != nil {
								thumbURL = ""
							}
						} else {
							thumbURL = ""
						}
					}
					v.Entries = append(v.Entries, mediaEntry{
						Name:     e.Name(),
						Path:     child,
						IsVideo:  isVideo,
						FileURL:  a.routePath("/api/v1/file?" + q.Encode()),
						ThumbURL: thumbURL,
					})
				}
			}
		}
	}
	sort.Slice(v.Entries, func(i, j int) bool { return v.Entries[i].Name < v.Entries[j].Name })
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = a.tmpl.ExecuteTemplate(w, "media.html", v)
}

func mimeByExt(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".mp4":
		return "video/mp4"
	case ".webm":
		return "video/webm"
	case ".mkv":
		return "video/x-matroska"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".pdf":
		return "application/pdf"
	}
	return ""
}
