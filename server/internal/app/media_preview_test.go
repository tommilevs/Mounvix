package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/media"
)

func previewJPEG(t *testing.T, width, height int, quality int) []byte {
	t.Helper()
	var out bytes.Buffer
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: quality}); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func putVideoPreview(t *testing.T, client *http.Client, serverURL, origin, root, rel, user, pass string, body []byte, size, mtime int64) *http.Response {
	t.Helper()
	values := url.Values{
		"root": {root}, "path": {rel}, "w": {"300"},
		"source_size":     {strconv.FormatInt(size, 10)},
		"source_mtime_ns": {strconv.FormatInt(mtime, 10)},
	}
	req, err := http.NewRequest(http.MethodPut, serverURL+"/api/v1/thumbs?"+values.Encode(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "image/jpeg")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestVideoPreviewSelectionEndpointReturnsCandidateOnly(t *testing.T) {
	var upstreamCount int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCount++
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("AI path=%s", r.URL.Path)
		}
		var request struct {
			Messages []struct {
				Content []struct {
					Type     string `json:"type"`
					ImageURL *struct {
						URL string `json:"url"`
					} `json:"image_url"`
				} `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if len(request.Messages) != 1 || len(request.Messages[0].Content) != 3 {
			t.Errorf("AI request did not contain prompt plus two candidates")
		}
		for _, part := range request.Messages[0].Content {
			if part.Type == "image_url" && (part.ImageURL == nil || !strings.HasPrefix(part.ImageURL.URL, "data:image/jpeg;base64,")) {
				t.Errorf("invalid candidate content: %+v", part)
			}
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"index\":1}"}}]}`))
	}))
	defer upstream.Close()
	a, shareDir := newTestApp(t)
	a.cfgMu.Lock()
	a.cfg.AIBaseURL = upstream.URL + "/v1"
	a.cfg.AIModel = "test-vision"
	a.cfgMu.Unlock()
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, _ := os.Stat(videoPath)
	srv := httptest.NewServer(a)
	defer srv.Close()
	frames := [][]byte{previewJPEG(t, 96, 54, 80), previewJPEG(t, 80, 45, 80)}
	encoded, _ := json.Marshal(struct {
		Root          string   `json:"root"`
		Path          string   `json:"path"`
		SourceSize    int64    `json:"source_size"`
		SourceMtimeNS string   `json:"source_mtime_ns"`
		Candidates    []string `json:"candidates"`
	}{"share", "clip.mp4", stat.Size(), strconv.FormatInt(stat.ModTime().UnixNano(), 10), []string{base64.StdEncoding.EncodeToString(frames[0]), base64.StdEncoding.EncodeToString(frames[1])}})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/thumbs/select", bytes.NewReader(encoded))
	req.Header.Set("Origin", srv.URL)
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("admin", testAdminPassword)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("selection status=%d body=%s", resp.StatusCode, body)
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || result["index"] != float64(1) {
		t.Fatalf("selection response=%v", result)
	}
	if upstreamCount != 1 {
		t.Fatalf("AI calls=%d want 1", upstreamCount)
	}
}

func TestVideoPreviewSelectionTimeoutKeepsPhonePosterAndOriginal(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(1 * time.Second):
		}
	}))
	defer upstream.Close()
	a, shareDir := newTestApp(t)
	a.cfgMu.Lock()
	a.cfg.AIBaseURL = upstream.URL
	a.cfg.AIModel = "vision-test"
	a.cfgMu.Unlock()
	original := []byte("synthetic-original")
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, original, 0o600); err != nil {
		t.Fatal(err)
	}
	stat, _ := os.Stat(videoPath)
	srv := httptest.NewServer(a)
	defer srv.Close()
	phone := previewJPEG(t, 96, 54, 80)
	resp := putVideoPreview(t, &http.Client{}, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, phone, stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("fallback upload status=%d", resp.StatusCode)
	}
	selection, _ := json.Marshal(videoSelectionRequest{
		Root: "share", Path: "clip.mp4", SourceSize: stat.Size(),
		SourceMtime: strconv.FormatInt(stat.ModTime().UnixNano(), 10),
		Candidates:  []string{base64.StdEncoding.EncodeToString(phone), base64.StdEncoding.EncodeToString(previewJPEG(t, 80, 45, 80))},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/thumbs/select", bytes.NewReader(selection)).WithContext(ctx)
	req.Host = "local.test"
	req.SetBasicAuth("admin", testAdminPassword)
	req.Header.Set("Origin", "http://local.test")
	req.Header.Set("Content-Type", "application/json")
	record := httptest.NewRecorder()
	a.ServeHTTP(record, req)
	if record.Code == http.StatusOK {
		t.Fatal("timed-out selection unexpectedly succeeded")
	}
	if got, err := os.ReadFile(videoPath); err != nil || !bytes.Equal(got, original) {
		t.Fatalf("original changed after AI timeout: error=%v", err)
	}
	cache := media.VideoPosterCachePath(filepath.Join(a.cfg.DataDir, "cache", "thumbs"), "share", "clip.mp4", 300, stat.Size(), stat.ModTime().UnixNano())
	if got, err := os.ReadFile(cache); err != nil || !bytes.Equal(got, phone) {
		t.Fatalf("phone fallback not retained after AI timeout: error=%v", err)
	}
}

func TestVideoPreviewSelectionRejectsUnauthenticatedAndStaleRequests(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, _ := os.Stat(videoPath)
	srv := httptest.NewServer(a)
	defer srv.Close()
	body, _ := json.Marshal(map[string]any{"root": "share", "path": "clip.mp4", "source_size": stat.Size() + 1, "source_mtime_ns": strconv.FormatInt(stat.ModTime().UnixNano(), 10), "candidates": []string{base64.StdEncoding.EncodeToString(previewJPEG(t, 32, 18, 80)), base64.StdEncoding.EncodeToString(previewJPEG(t, 32, 18, 80))}})
	for _, tc := range []struct {
		name string
		auth bool
		want int
	}{{"unauthenticated", false, http.StatusUnauthorized}, {"stale", true, http.StatusConflict}} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/thumbs/select", bytes.NewReader(body))
			req.Header.Set("Origin", srv.URL)
			req.Header.Set("Content-Type", "application/json")
			if tc.auth {
				req.SetBasicAuth("admin", testAdminPassword)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestVideoPreviewUploadRoundTripAndReplacement(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("synthetic-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(videoPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	client := &http.Client{}
	first := previewJPEG(t, 96, 54, 80)
	resp := putVideoPreview(t, client, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, first, stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT status=%d, want 204", resp.StatusCode)
	}

	reader := loginClient(t, srv.URL)
	getURL := srv.URL + "/api/v1/thumbs?root=share&path=clip.mp4&w=300"
	resp, err = reader.Get(getURL)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	cacheControl := resp.Header.Get("Cache-Control")
	resp.Body.Close()
	if cacheControl != "no-store" {
		t.Fatalf("video poster cache control=%q, want no-store so asynchronous replacement is visible on refresh", cacheControl)
	}
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, first) {
		t.Fatalf("GET status=%d body_matches=%t", resp.StatusCode, bytes.Equal(got, first))
	}
	resp, err = reader.Get(srv.URL + "/api/v1/thumbs?root=share&path=clip.mp4&w=512")
	if err != nil {
		t.Fatal(err)
	}
	got, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, first) {
		t.Fatalf("GET default width status=%d body_matches=%t", resp.StatusCode, bytes.Equal(got, first))
	}

	second := previewJPEG(t, 64, 36, 90)
	resp = putVideoPreview(t, client, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, second, stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("replacement PUT status=%d, want 204", resp.StatusCode)
	}
	resp, err = reader.Get(getURL)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(got, second) {
		t.Fatalf("replacement GET status=%d body_matches=%t", resp.StatusCode, bytes.Equal(got, second))
	}
}

type sourceChangeBody struct {
	reader *bytes.Reader
	onRead func() error
}

func (b *sourceChangeBody) Read(p []byte) (int, error) {
	if b.onRead != nil {
		change := b.onRead
		b.onRead = nil
		if err := change(); err != nil {
			return 0, err
		}
	}
	return b.reader.Read(p)
}

func (b *sourceChangeBody) Close() error { return nil }

func TestVideoPreviewUploadRejectsSourceReplacementDuringPosterTransfer(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("old-video"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(videoPath)
	if err != nil {
		t.Fatal(err)
	}
	poster := previewJPEG(t, 96, 54, 80)
	body := &sourceChangeBody{reader: bytes.NewReader(poster), onRead: func() error {
		if err := os.WriteFile(videoPath, []byte("new-video"), 0o600); err != nil {
			return err
		}
		changed := stat.ModTime().Add(2 * time.Second)
		return os.Chtimes(videoPath, changed, changed)
	}}
	url := fmt.Sprintf("/api/v1/thumbs?root=share&path=clip.mp4&w=300&source_size=%d&source_mtime_ns=%d", stat.Size(), stat.ModTime().UnixNano())
	req := httptest.NewRequest(http.MethodPut, url, body)
	req.SetBasicAuth("admin", testAdminPassword)
	req.Header.Set("Content-Type", "image/jpeg")
	resp := httptest.NewRecorder()
	a.handleVideoPreviewUpload(resp, req)
	if resp.Code != http.StatusConflict {
		t.Fatalf("PUT after source changed status=%d, want 409", resp.Code)
	}
}

func TestVideoPreviewWriteAuthorizationAndOrigin(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(videoPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddUser("reader", "read-pass", "user"); err != nil {
		t.Fatal(err)
	}
	a.store.SetACL("reader", map[string]string{"share": "r"})

	srv := httptest.NewServer(a)
	defer srv.Close()
	poster := previewJPEG(t, 32, 18, 80)
	for _, tc := range []struct {
		name, origin, user, pass string
		want                     int
	}{
		{"anonymous", srv.URL, "", "", http.StatusUnauthorized},
		{"wrong-origin", "http://attacker.example", "admin", testAdminPassword, http.StatusForbidden},
		{"read-only-acl", srv.URL, "reader", "read-pass", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := putVideoPreview(t, &http.Client{}, srv.URL, tc.origin, "share", "clip.mp4", tc.user, tc.pass, poster, stat.Size(), stat.ModTime().UnixNano())
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("PUT status=%d want=%d", resp.StatusCode, tc.want)
			}
		})
	}

	resp := putVideoPreview(t, &http.Client{}, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, poster, stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("admin PUT status=%d, want 204", resp.StatusCode)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a.cfgMu.Lock()
	a.cfg.Roots[0].ReadOnly = true
	a.cfgMu.Unlock()
	resp = putVideoPreview(t, &http.Client{}, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, poster, stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only root PUT status=%d want=403", resp.StatusCode)
	}
}

func TestVideoPreviewCapabilityAndRevision(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/media/capabilities?root=share&path=clip.mp4", nil)
	req.SetBasicAuth("admin", testAdminPassword)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("capabilities status=%d body=%s", resp.StatusCode, body)
	}
	var capability struct {
		VideoPreviewUpload bool   `json:"video_preview_upload"`
		AISelection        bool   `json:"ai_video_selection"`
		SourceSize         int64  `json:"source_size"`
		SourceMtimeNS      string `json:"source_mtime_ns"`
	}
	if err := json.Unmarshal(body, &capability); err != nil {
		t.Fatal(err)
	}
	stat, _ := os.Stat(videoPath)
	if !capability.VideoPreviewUpload || capability.SourceSize != stat.Size() || capability.SourceMtimeNS != strconv.FormatInt(stat.ModTime().UnixNano(), 10) {
		t.Fatalf("capabilities=%+v stat=%+v", capability, stat)
	}
	if capability.AISelection {
		t.Fatal("AI selection advertised without configured AI backend")
	}

	poster := previewJPEG(t, 32, 18, 80)
	resp = putVideoPreview(t, &http.Client{}, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, poster, stat.Size()+1, stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale revision PUT status=%d want=409", resp.StatusCode)
	}

	// No rejected write may leave a cached thumbnail under any revision key.
	cacheDir := filepath.Join(a.cfg.DataDir, "cache", "thumbs")
	entries, err := os.ReadDir(cacheDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("rejected stale revision left cache entries: %v", entries)
	}

	if strings.Contains(string(body), "secret") {
		t.Fatal("capability response unexpectedly exposed a secret")
	}
}

func TestVideoPreviewRejectsMalformedRequests(t *testing.T) {
	a, shareDir := newTestApp(t)
	for _, name := range []string{"clip.mp4", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(shareDir, name), []byte("source"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	clipInfo, _ := os.Stat(filepath.Join(shareDir, "clip.mp4"))
	notesInfo, _ := os.Stat(filepath.Join(shareDir, "notes.txt"))
	srv := httptest.NewServer(a)
	defer srv.Close()
	tooWide := previewJPEG(t, 1025, 1, 80)
	overLimit := append(previewJPEG(t, 32, 18, 80), make([]byte, videoPreviewMaxBody)...)
	for _, tc := range []struct {
		name, rel, contentType string
		body                   []byte
		size, mtime            int64
		want                   int
	}{
		{"non-jpeg", "clip.mp4", "image/jpeg", []byte("not jpeg"), clipInfo.Size(), clipInfo.ModTime().UnixNano(), http.StatusBadRequest},
		{"wrong-content-type", "clip.mp4", "text/plain", []byte("poster"), clipInfo.Size(), clipInfo.ModTime().UnixNano(), http.StatusUnsupportedMediaType},
		{"oversized", "clip.mp4", "image/jpeg", overLimit, clipInfo.Size(), clipInfo.ModTime().UnixNano(), http.StatusRequestEntityTooLarge},
		{"dimensions", "clip.mp4", "image/jpeg", tooWide, clipInfo.Size(), clipInfo.ModTime().UnixNano(), http.StatusBadRequest},
		{"non-video", "notes.txt", "image/jpeg", previewJPEG(t, 32, 18, 80), notesInfo.Size(), notesInfo.ModTime().UnixNano(), http.StatusUnsupportedMediaType},
		{"missing", "missing.mp4", "image/jpeg", previewJPEG(t, 32, 18, 80), 0, 0, http.StatusNotFound},
		{"traversal", "../outside.mp4", "image/jpeg", previewJPEG(t, 32, 18, 80), 0, 0, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := url.Values{"root": {"share"}, "path": {tc.rel}, "w": {"300"}, "source_size": {strconv.FormatInt(tc.size, 10)}, "source_mtime_ns": {strconv.FormatInt(tc.mtime, 10)}}
			req, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/thumbs?"+values.Encode(), bytes.NewReader(tc.body))
			req.Header.Set("Origin", srv.URL)
			req.Header.Set("Content-Type", tc.contentType)
			req.SetBasicAuth("admin", testAdminPassword)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("PUT status=%d want=%d", resp.StatusCode, tc.want)
			}
		})
	}
	cacheDir := filepath.Join(a.cfg.DataDir, "cache", "thumbs")
	entries, err := os.ReadDir(cacheDir)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid writes left cache entries: %v", entries)
	}
}

func TestDAVPutInvalidatesCachedVideoPoster(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("old-video"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, _ := os.Stat(videoPath)
	srv := httptest.NewServer(a)
	defer srv.Close()
	resp := putVideoPreview(t, &http.Client{}, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, previewJPEG(t, 96, 54, 80), stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("preview PUT status=%d", resp.StatusCode)
	}
	cacheDir := filepath.Join(a.cfg.DataDir, "cache", "thumbs")
	cachePath := media.VideoPosterCachePath(cacheDir, "share", "clip.mp4", 300, stat.Size(), stat.ModTime().UnixNano())
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("poster missing before WebDAV replacement: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/dav/share/clip.mp4", strings.NewReader("new-video-content"))
	req.SetBasicAuth("admin", testAdminPassword)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.Fatalf("WebDAV PUT status=%d", resp.StatusCode)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("old poster cache remains after WebDAV replacement: err=%v", err)
	}
}

func TestMediaPageShowsCachedVideoPosterAndFallsBack(t *testing.T) {
	a, shareDir := newTestApp(t)
	videoPath := filepath.Join(shareDir, "clip.mp4")
	if err := os.WriteFile(videoPath, []byte("video-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(videoPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	client := loginClient(t, srv.URL)
	fetchPage := func() string {
		t.Helper()
		resp, err := client.Get(srv.URL + "/media?root=share")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("media page status=%d", resp.StatusCode)
		}
		return string(body)
	}
	before := fetchPage()
	if !strings.Contains(before, "🎬") {
		t.Fatal("video without preview must retain icon fallback")
	}
	resp := putVideoPreview(t, &http.Client{}, srv.URL, srv.URL, "share", "clip.mp4", "admin", testAdminPassword, previewJPEG(t, 96, 54, 80), stat.Size(), stat.ModTime().UnixNano())
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("preview PUT status=%d", resp.StatusCode)
	}
	after := fetchPage()
	if !strings.Contains(after, `src="/api/v1/thumbs?path=clip.mp4&amp;root=share&amp;w=300"`) || strings.Contains(after, "🎬") {
		t.Fatalf("media page did not render the cached video poster: %s", after)
	}
}
