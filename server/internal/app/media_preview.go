package app

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/media"
)

const videoPreviewMaxBody = 512 << 10

type mediaCapabilitiesResponse struct {
	VideoPreviewUpload bool   `json:"video_preview_upload"`
	AISelection        bool   `json:"ai_video_selection"`
	SourceSize         *int64 `json:"source_size,omitempty"`
	SourceMtimeNS      string `json:"source_mtime_ns,omitempty"`
}

// handleMediaCapabilities advertises only the operations allowed for the caller's root ACL.
func (a *App) handleMediaCapabilities(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.basicUser(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="mounvix"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rootName := strings.TrimSpace(r.URL.Query().Get("root"))
	root, ok := a.findRoot(rootName)
	if !ok {
		http.NotFound(w, r)
		return
	}
	perm := a.userPerm(u, rootName)
	if perm == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if root.VolumeGuard != nil {
		http.Error(w, errGuardedPathUnavailable.Error(), http.StatusServiceUnavailable)
		return
	}
	cfg := a.configSnapshot()
	response := mediaCapabilitiesResponse{
		VideoPreviewUpload: perm == "rw" && !root.ReadOnly,
		AISelection:        cfg.AIBaseURL != "" && cfg.AIModel != "",
	}
	if rel := strings.TrimSpace(r.URL.Query().Get("path")); rel != "" {
		full, err := safeJoin(root.Path, rel)
		if err != nil || a.isAppDataPath(full) || !media.IsVideo(full) {
			http.Error(w, "path unavailable", http.StatusNotFound)
			return
		}
		st, err := os.Stat(full)
		if err != nil || st.IsDir() {
			http.Error(w, "path unavailable", http.StatusNotFound)
			return
		}
		size := st.Size()
		response.SourceSize = &size
		response.SourceMtimeNS = strconv.FormatInt(st.ModTime().UnixNano(), 10)
	}
	writeJSON(w, response)
}

func (a *App) handleVideoPreviewUpload(w http.ResponseWriter, r *http.Request) {
	if ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || ct != "image/jpeg" {
		http.Error(w, "JPEG required", http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > videoPreviewMaxBody {
		http.Error(w, "poster too large", http.StatusRequestEntityTooLarge)
		return
	}
	u, ok := a.basicUser(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="mounvix"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rootName, root, full, ok := a.resolveUserPath(w, r, u)
	if !ok {
		return
	}
	if a.userPerm(u, rootName) != "rw" || root.ReadOnly {
		http.Error(w, "read-only", http.StatusForbidden)
		return
	}
	if !media.IsVideo(full) {
		http.Error(w, "video path required", http.StatusUnsupportedMediaType)
		return
	}
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	sourceSize, err := strconv.ParseInt(r.URL.Query().Get("source_size"), 10, 64)
	if err != nil || sourceSize < 0 {
		http.Error(w, "invalid source revision", http.StatusBadRequest)
		return
	}
	sourceMtimeNS, err := strconv.ParseInt(r.URL.Query().Get("source_mtime_ns"), 10, 64)
	if err != nil {
		http.Error(w, "invalid source revision", http.StatusBadRequest)
		return
	}
	if sourceSize != st.Size() || sourceMtimeNS != st.ModTime().UnixNano() {
		http.Error(w, "source changed", http.StatusConflict)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, videoPreviewMaxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "poster too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "invalid poster", http.StatusBadRequest)
		}
		return
	}
	if raw := r.URL.Query().Get("w"); raw != "" {
		if n, err := strconv.Atoi(raw); err != nil || n < 64 || n > 1024 {
			http.Error(w, "invalid poster width", http.StatusBadRequest)
			return
		}
	}
	current, err := os.Stat(full)
	if err != nil || current.IsDir() || current.Size() != sourceSize || current.ModTime().UnixNano() != sourceMtimeNS {
		http.Error(w, "source changed", http.StatusConflict)
		return
	}
	cacheDir := filepath.Join(a.configSnapshot().DataDir, "cache", "thumbs")
	out := media.VideoPosterCachePath(cacheDir, rootName, filepath.ToSlash(r.URL.Query().Get("path")), 300, sourceSize, sourceMtimeNS)
	if err := media.StoreVideoPosterJPEG(body, out); err != nil {
		http.Error(w, "invalid poster", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
