package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/media"
)

const videoSelectionMaxBody = 768 << 10

type videoSelectionRequest struct {
	Root        string   `json:"root"`
	Path        string   `json:"path"`
	SourceSize  int64    `json:"source_size"`
	SourceMtime string   `json:"source_mtime_ns"`
	Candidates  []string `json:"candidates"`
}

// handleVideoPreviewSelection asks the configured model to choose one of two bounded frames.
func (a *App) handleVideoPreviewSelection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
		return
	}
	if r.ContentLength > videoSelectionMaxBody {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	u, ok := a.basicUser(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="mounvix"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, videoSelectionMaxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "invalid request", http.StatusBadRequest)
		}
		return
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	var input videoSelectionRequest
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(input.Root) == "" || strings.TrimSpace(input.Path) == "" || input.SourceSize < 0 || len(input.Candidates) != 2 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	sourceMtimeNS, err := strconv.ParseInt(input.SourceMtime, 10, 64)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	root, ok := a.findRoot(input.Root)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if a.userPerm(u, input.Root) != "rw" || root.ReadOnly {
		http.Error(w, "read-only", http.StatusForbidden)
		return
	}
	if root.VolumeGuard != nil {
		http.Error(w, errGuardedPathUnavailable.Error(), http.StatusServiceUnavailable)
		return
	}
	full, err := safeJoin(root.Path, input.Path)
	if err != nil || a.isAppDataPath(full) || !media.IsVideo(full) {
		http.NotFound(w, r)
		return
	}
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	if st.Size() != input.SourceSize || st.ModTime().UnixNano() != sourceMtimeNS {
		http.Error(w, "source changed", http.StatusConflict)
		return
	}
	candidates := make([][]byte, len(input.Candidates))
	for i, candidate := range input.Candidates {
		decoded, err := base64.StdEncoding.Strict().DecodeString(candidate)
		if err != nil {
			http.Error(w, "invalid candidate", http.StatusBadRequest)
			return
		}
		candidates[i] = decoded
	}
	cfg := a.configSnapshot()
	if cfg.AIBaseURL == "" || cfg.AIModel == "" {
		http.Error(w, "AI selection unavailable", http.StatusServiceUnavailable)
		return
	}
	a.videoSelectionMu.Lock()
	if a.videoSelectionBusy {
		a.videoSelectionMu.Unlock()
		w.Header().Set("Retry-After", "10")
		http.Error(w, "AI selection busy", http.StatusTooManyRequests)
		return
	}
	a.videoSelectionBusy = true
	a.videoSelectionMu.Unlock()
	defer func() {
		a.videoSelectionMu.Lock()
		a.videoSelectionBusy = false
		a.videoSelectionMu.Unlock()
	}()

	index, err := a.aiClient().SelectFrame(r.Context(), candidates)
	if err != nil {
		http.Error(w, "AI selection failed", http.StatusBadGateway)
		return
	}
	latest, err := os.Stat(full)
	if err != nil || latest.IsDir() || latest.Size() != input.SourceSize || latest.ModTime().UnixNano() != sourceMtimeNS {
		http.Error(w, "source changed", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]int{"index": index})
}
