//go:build linux

package app

import (
	"crypto/hmac"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const dedicatedRangeMax = 1 << 20
const dedicatedListMax = 256

// DedicatedShareHTTP is an explicitly obtained read-only handler. No routes
// are registered by this constructor; it cannot start an App or write data.
type DedicatedShareHTTP struct {
	auth    *DedicatedCookieAuth
	slots   chan struct{}
	open    func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)
	current func(*volumeguard.PinnedRoot, volumeguard.Identity) error
}

func NewDedicatedShareHTTP(auth *DedicatedCookieAuth) (http.Handler, error) {
	if auth == nil || auth.store == nil || auth.store.state == nil {
		return nil, ErrDedicatedState
	}
	return &DedicatedShareHTTP{auth: auth, slots: make(chan struct{}, 2), open: volumeguard.Open, current: func(p *volumeguard.PinnedRoot, id volumeguard.Identity) error { return p.VerifyCurrentMount(id) }}, nil
}

func (h *DedicatedShareHTTP) authorization(r *http.Request, tok string) (share.Share, Root, error) {
	cookie, ok := oneDedicatedCookie(r, dedicatedShareCookie)
	if !ok || !validToken(cookie, 32) {
		return share.Share{}, Root{}, ErrDedicatedState
	}
	d := h.auth.store
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	s, e := d.snapshot()
	if e != nil {
		return share.Share{}, Root{}, e
	}
	v, u, ok := h.auth.shareRecord(s, tok)
	if !ok || !hmac.Equal([]byte(cookie), []byte(h.auth.shareMAC(v, u))) {
		return share.Share{}, Root{}, ErrDedicatedState
	}
	root := s.roots[v.Root]
	if root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || !validSharePath(v.Path) {
		return share.Share{}, Root{}, ErrDedicatedState
	}
	return *v, root, nil
}
func sameDedicatedShare(a, b share.Share, r1, r2 Root) bool {
	return a == b && r1.Name == r2.Name && r1.Path == r2.Path && r1.ReadOnly == r2.ReadOnly && r1.VolumeGuard != nil && r2.VolumeGuard != nil && *r1.VolumeGuard == *r2.VolumeGuard
}
func dedicatedFileInfo(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	if info.IsDir() {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return info.Mode().IsRegular() && ok && st.Nlink == 1 && info.Size() >= 0
}

// Single explicit byte range only; suffix/multiple/oversized ranges rejected.
func dedicatedRange(raw string, size int64) (start, count int64, partial bool, ok bool) {
	if raw == "" {
		return 0, size, false, size <= dedicatedRangeMax
	}
	if len(raw) > 80 || !strings.HasPrefix(raw, "bytes=") || size == 0 {
		return 0, 0, false, false
	}
	a, b, yes := strings.Cut(strings.TrimPrefix(raw, "bytes="), "-")
	if !yes || a == "" || strings.ContainsAny(a+b, " ,+\t") {
		return 0, 0, false, false
	}
	start, e := strconv.ParseInt(a, 10, 64)
	if e != nil || start < 0 || start >= size {
		return 0, 0, false, false
	}
	end := size - 1
	if b != "" {
		end, e = strconv.ParseInt(b, 10, 64)
		if e != nil || end < start || end >= size {
			return 0, 0, false, false
		}
	}
	count = end - start + 1
	return start, count, true, count <= dedicatedRangeMax
}

type dedicatedListEntry struct {
	Name      string `json:"name"`
	Directory bool   `json:"directory"`
}

func dedicatedListing(p *volumeguard.PinnedRoot, f *os.File) ([]byte, error) {
	entries, e := f.ReadDir(dedicatedListMax + 9)
	if e != nil && e != io.EOF {
		return nil, ErrDedicatedState
	}
	if len(entries) > dedicatedListMax+8 {
		return nil, ErrDedicatedState
	}
	result := make([]dedicatedListEntry, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if volumeguard.ReservedRootEntry(name) {
			continue
		}
		info, e := p.StatChild(f, name)
		if e != nil || !dedicatedFileInfo(info) || len(name) > 255 {
			return nil, ErrDedicatedState
		}
		result = append(result, dedicatedListEntry{Name: name, Directory: info.IsDir()})
		if len(result) > dedicatedListMax {
			return nil, ErrDedicatedState
		}
	}
	// Ensure completeness, not a truncated listing even if private names
	// consumed the initial scan budget.
	extra, e := f.ReadDir(1)
	if len(extra) != 0 || e != io.EOF {
		return nil, ErrDedicatedState
	}
	return json.Marshal(result)
}
func (h *DedicatedShareHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if h == nil || !secureDedicatedRequest(r, false) {
		http.Error(w, "unavailable", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tok := strings.TrimPrefix(r.URL.Path, "/s/")
	if !strings.HasPrefix(r.URL.Path, "/s/") || !validToken(tok, 16) || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	v, root, e := h.authorization(r, tok)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	p, e := h.open(*root.VolumeGuard)
	if e != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer p.Close()
	f, e := p.OpenFile(v.Path, os.O_RDONLY, 0)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil || !dedicatedFileInfo(before) {
		http.NotFound(w, r)
		return
	}
	// Revalidate the held inode, pathname, exact mount and current auth after
	// bounded read, before sending any bytes. No file descriptors escape.
	verify := func() bool {
		after, e := f.Stat()
		if e != nil || !dedicatedFileInfo(after) || !volumeguard.SameProofMetadata(before, after) {
			return false
		}
		named, e := p.Stat(v.Path)
		if e != nil || !volumeguard.SameProofMetadata(before, named) || h.current(p, *root.VolumeGuard) != nil {
			return false
		}
		now, currentRoot, e := h.authorization(r, tok)
		return e == nil && sameDedicatedShare(v, now, root, currentRoot)
	}
	if before.IsDir() {
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		b, e := dedicatedListing(p, f)
		if e != nil {
			w.WriteHeader(http.StatusInsufficientStorage)
			return
		}
		if !verify() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", "attachment; filename=directory.json")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	raw := r.Header.Values("Range")
	if len(raw) > 1 {
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	rangeValue := ""
	if len(raw) == 1 {
		rangeValue = raw[0]
	}
	start, count, partial, ok := dedicatedRange(rangeValue, before.Size())
	if r.Method == http.MethodHead && rangeValue == "" {
		count = before.Size()
		ok = true
	}
	if !ok {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", before.Size()))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	var b []byte
	if r.Method == http.MethodGet {
		b, e = io.ReadAll(io.NewSectionReader(f, start, count))
		if e != nil || int64(len(b)) != count {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	if !verify() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	name := path.Base(v.Path)
	if name == "." || name == "/" {
		name = "download.bin"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Length", strconv.FormatInt(count, 10))
	if partial {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+count-1, before.Size()))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	}
}
