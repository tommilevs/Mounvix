package app

import (
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func guardedShareRelative(raw string) (string, error) {
	if raw == "" || raw == "." {
		return ".", nil
	}
	if len(raw) > 4096 || strings.ContainsAny(raw, "\\\x00") || strings.HasPrefix(raw, "/") || path.Clean(raw) != raw {
		return "", os.ErrPermission
	}
	parts := strings.Split(raw, "/")
	if len(parts) > 128 {
		return "", os.ErrPermission
	}
	for _, part := range parts {
		if part == "" || part == ".." || part == "." || volumeguard.ReservedRootEntry(part) {
			return "", os.ErrPermission
		}
	}
	return raw, nil
}
func (a *App) openGuardedShareVolume(root Root) (*volumeguard.PinnedRoot, error) {
	if root.VolumeGuard == nil {
		return nil, errGuardedPathUnavailable
	}
	pinned, err := volumeguard.Open(*root.VolumeGuard)
	if err != nil {
		return nil, err
	}
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, pinned) {
		pinned.Close()
		return nil, errGuardedPathUnavailable
	}
	return pinned, nil
}
func guardedShareFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, os.ErrPermission) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "file unavailable", http.StatusNotFound)
		return
	}
	w.Header().Set("Retry-After", "30")
	http.Error(w, "storage volume unavailable", http.StatusServiceUnavailable)
}
func (a *App) serveGuardedPublicShare(w http.ResponseWriter, r *http.Request, s *share.Share, root Root) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// A legacy upload-enabled link must not silently change its guarantees.
	if s.AllowUpload {
		guardedShareFailure(w, errGuardedPathUnavailable)
		return
	}
	base, err := guardedShareRelative(s.Path)
	if err != nil {
		guardedShareFailure(w, err)
		return
	}
	sub, err := guardedShareRelative(r.URL.Query().Get("path"))
	if err != nil {
		guardedShareFailure(w, err)
		return
	}
	pinned, err := a.openGuardedShareVolume(root)
	if err != nil {
		guardedShareFailure(w, err)
		return
	}
	defer pinned.Close()
	info, err := pinned.Stat(base)
	if err != nil {
		guardedShareFailure(w, err)
		return
	}
	if sub != "." && !info.IsDir() {
		guardedShareFailure(w, os.ErrPermission)
		return
	}
	target := path.Join(base, sub)
	if _, err = guardedShareRelative(target); err != nil {
		guardedShareFailure(w, err)
		return
	}
	f, err := pinned.OpenFile(target, os.O_RDONLY, 0)
	if err != nil {
		guardedShareFailure(w, err)
		return
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		guardedShareFailure(w, err)
		return
	}
	if info.IsDir() {
		a.renderGuardedShareDir(w, s, pinned, f, target, sub)
		return
	}
	if !info.Mode().IsRegular() {
		guardedShareFailure(w, os.ErrPermission)
		return
	}
	name := path.Base(target)
	ct := mimeByExt(name)
	if ct == "" || ct == "application/pdf" {
		ct = "application/octet-stream"
		d := mime.FormatMediaType("attachment", map[string]string{"filename": name})
		if d == "" {
			d = "attachment"
		}
		w.Header().Set("Content-Disposition", d)
	}
	w.Header().Set("Content-Type", ct)
	http.ServeContent(w, r, name, info.ModTime(), f)
}

type guardedShareRow struct {
	Name string
	Dir  bool
}

func (a *App) renderGuardedShareDir(w http.ResponseWriter, s *share.Share, pinned *volumeguard.PinnedRoot, dir *os.File, target, sub string) {
	// Materialize a capped result before sending any success status. Unknown
	// mount changes or an over-limit directory must not yield a partial 200.
	rows := make([]guardedShareRow, 0, 64)
	visited := 0
	for {
		names, e := dir.Readdirnames(64)
		for _, name := range names {
			visited++
			if visited > maxGuardedDirEntries {
				http.Error(w, "directory limit exceeded", http.StatusInsufficientStorage)
				return
			}
			info, err := pinned.StatChild(dir, name)
			if errors.Is(err, os.ErrPermission) {
				continue
			} // reserved marker, symlinks, special files
			if err != nil {
				guardedShareFailure(w, err)
				return
			}
			rows = append(rows, guardedShareRow{Name: name, Dir: info.IsDir()})
		}
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil || len(names) == 0 {
			guardedShareFailure(w, errGuardedPathUnavailable)
			return
		}
	}
	if err := pinned.VerifyMarker(); err != nil {
		guardedShareFailure(w, err)
		return
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	link := func(relative string) string {
		q := url.Values{}
		if relative != "." {
			q.Set("path", relative)
		}
		return html.EscapeString(a.routePath("/s/" + s.Token + "?" + q.Encode()))
	}
	var b strings.Builder
	b.WriteString("<!doctype html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Mounvix</title><h2>")
	b.WriteString(html.EscapeString(path.Base(target)))
	b.WriteString("</h2>")
	if sub != "." {
		fmt.Fprintf(&b, "<p><a href=\"%s\">←</a></p>", link(path.Dir(sub)))
	}
	b.WriteString("<ul>")
	for _, row := range rows {
		icon := "📄"
		if row.Dir {
			icon = "📁"
		}
		fmt.Fprintf(&b, "<li><a href=\"%s\">%s %s</a></li>", link(path.Join(sub, row.Name)), icon, html.EscapeString(row.Name))
	}
	b.WriteString("</ul>")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
