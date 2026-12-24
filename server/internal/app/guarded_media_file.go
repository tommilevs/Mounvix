package app

import (
	"errors"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// The authenticated ordinary-file route uses only a verified pinned descriptor
// when guarded mode is enabled. No ambient mount path is used for readback.
func (a *App) serveGuardedMediaFile(w http.ResponseWriter, r *http.Request, u *User, root Root) {
	if a.userPerm(u, root.Name) == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	unavailable := func() {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "30")
		http.Error(w, "storage volume unavailable", http.StatusServiceUnavailable)
	}
	pinned, err := volumeguard.Open(*root.VolumeGuard)
	if err != nil {
		unavailable()
		return
	}
	defer pinned.Close()
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, pinned) {
		unavailable()
		return
	}
	rel := r.URL.Query().Get("path")
	if rel == "" || len(rel) > 4096 {
		http.NotFound(w, r)
		return
	}
	f, err := pinned.OpenFile(rel, os.O_RDONLY, 0)
	if err != nil {
		if errors.Is(err, volumeguard.ErrUnavailable) {
			unavailable()
			return
		}
		if errors.Is(err, os.ErrPermission) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		// Unknown I/O or identity failure is not proof of file absence.
		unavailable()
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		unavailable()
		return
	}
	if !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	name := path.Base(rel)
	ct := mimeByExt(name)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Untrusted active formats (including HTML/SVG/PDF) are attachments;
	// image/video/plain text previews use only explicit known MIME types.
	if ct == "" || ct == "application/pdf" {
		ct = "application/octet-stream"
		disposition := mime.FormatMediaType("attachment", map[string]string{"filename": name})
		if disposition == "" || strings.ContainsAny(disposition, "\r\n") {
			disposition = "attachment"
		}
		w.Header().Set("Content-Disposition", disposition)
	}
	w.Header().Set("Content-Type", ct)
	http.ServeContent(w, r, name, info.ModTime(), f)
}
