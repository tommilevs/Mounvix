package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/image/webp"
)

const guardedStillMaxBytes = 2 << 20
const guardedStillMaxDimension = 4096
const guardedStillMaxPixels = 8 << 20
const guardedMediaScanLimit = 512
const guardedMediaTileLimit = 64

// A bounded pair of in-flight buffers, no queued allocations, no decoding of
// full pixels, ffmpeg, generated thumbnails, cache writes or background scan.
var guardedStillSlots = make(chan struct{}, 2)
var errGuardedStillUnsupported = errors.New("guarded still-image preview unsupported")
var errGuardedStillLimit = errors.New("guarded preview exceeds limit")

type guardedStillOpen func(Root) (*volumeguard.PinnedRoot, error)

func (a *App) openGuardedStillVolume(root Root) (*volumeguard.PinnedRoot, error) {
	if root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint {
		return nil, volumeguard.ErrUnavailable
	}
	p, e := volumeguard.Open(*root.VolumeGuard)
	if e != nil {
		return nil, e
	}
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, p) {
		p.Close()
		return nil, volumeguard.ErrUnavailable
	}
	return p, nil
}
func (a *App) guardedStillACL(r *http.Request, root Root) bool {
	u, ok := a.cookieUser(r)
	current, found := a.findRoot(root.Name)
	return ok && found && a.userPerm(u, root.Name) != "" && current.Path == root.Path && current.ReadOnly == root.ReadOnly && root.VolumeGuard != nil && current.VolumeGuard != nil && *current.VolumeGuard == *root.VolumeGuard
}
func stillExtension(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".webp":
		return "image/webp"
	default:
		return ""
	}
}

// Validate bounded container structure and dimensions only. PNG animation
// chunks and WebP animation flags/chunks are denied. Never inflate image data.
func stillPNG(b []byte) bool {
	if len(b) < 8 || !bytes.Equal(b[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10}) {
		return false
	}
	idat := false
	for off, count := 8, 0; off < len(b); count++ {
		if count >= 512 || len(b)-off < 12 {
			return false
		}
		n := uint64(binary.BigEndian.Uint32(b[off : off+4]))
		if n > uint64(len(b)-off-12) {
			return false
		}
		end := off + 8 + int(n)
		kind := string(b[off+4 : off+8])
		if count == 0 && (kind != "IHDR" || n != 13) {
			return false
		}
		if crc32.ChecksumIEEE(b[off+4:end]) != binary.BigEndian.Uint32(b[end:end+4]) {
			return false
		}
		switch kind {
		case "acTL", "fcTL", "fdAT":
			return false
		case "IDAT":
			idat = true
		case "IEND":
			return n == 0 && idat && end+4 == len(b)
		}
		off = end + 4
	}
	return false
}
func stillWebP(b []byte) bool {
	if len(b) < 12 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WEBP" || uint64(binary.LittleEndian.Uint32(b[4:8])) != uint64(len(b)-8) {
		return false
	}
	images := 0
	for off, count := 12, 0; off < len(b); count++ {
		if count >= 512 || len(b)-off < 8 {
			return false
		}
		n := uint64(binary.LittleEndian.Uint32(b[off+4 : off+8]))
		padded := n + n%2
		if padded > uint64(len(b)-off-8) {
			return false
		}
		kind := string(b[off : off+4])
		switch kind {
		case "ANIM", "ANMF":
			return false
		case "VP8X":
			if n != 10 || b[off+8]&2 != 0 {
				return false
			}
		case "VP8 ", "VP8L":
			images++
		}
		off += 8 + int(padded)
	}
	return images == 1
}
func validStillImage(b []byte, ct string) bool {
	var config image.Config
	var e error
	switch ct {
	case "image/jpeg":
		if len(b) < 4 || b[0] != 0xff || b[1] != 0xd8 || b[len(b)-2] != 0xff || b[len(b)-1] != 0xd9 {
			return false
		}
		config, e = jpeg.DecodeConfig(bytes.NewReader(b))
	case "image/png":
		if !stillPNG(b) {
			return false
		}
		config, e = png.DecodeConfig(bytes.NewReader(b))
	case "image/webp":
		if !stillWebP(b) {
			return false
		}
		config, e = webp.DecodeConfig(bytes.NewReader(b))
	default:
		return false
	}
	return e == nil && config.Width > 0 && config.Height > 0 && config.Width <= guardedStillMaxDimension && config.Height <= guardedStillMaxDimension && int64(config.Width)*int64(config.Height) <= guardedStillMaxPixels
}

func readGuardedStill(ctx context.Context, p *volumeguard.PinnedRoot, rel string) ([]byte, os.FileInfo, string, error) {
	ct := stillExtension(rel)
	if ct == "" {
		return nil, nil, "", errGuardedStillUnsupported
	}
	f, e := p.OpenFile(rel, os.O_RDONLY, 0)
	if e != nil {
		return nil, nil, "", e
	}
	defer f.Close()
	before, e := f.Stat()
	if e != nil {
		return nil, nil, "", volumeguard.ErrUnavailable
	}
	if !before.Mode().IsRegular() {
		return nil, nil, "", errGuardedStillUnsupported
	}
	if before.Size() <= 0 || before.Size() > guardedStillMaxBytes {
		return nil, nil, "", errGuardedStillLimit
	}
	if e := ctx.Err(); e != nil {
		return nil, nil, "", e
	}
	b, e := io.ReadAll(io.LimitReader(f, guardedStillMaxBytes+1))
	if e != nil || ctx.Err() != nil {
		return nil, nil, "", volumeguard.ErrUnavailable
	}
	after, e := f.Stat()
	if e != nil || !volumeguard.SameProofMetadata(before, after) || int64(len(b)) != before.Size() || p.VerifyMarker() != nil {
		return nil, nil, "", volumeguard.ErrUnavailable
	}
	if !validStillImage(b, ct) {
		return nil, nil, "", errGuardedStillUnsupported
	}
	return b, before, ct, nil
}

// Reopen the current configured volume only after bounded snapshot is read.
// A retained descriptor alone is not proof of attached volume; exact mount
// instance, path, inode/change-time and authorization must still match.
func (a *App) guardedStillRecheck(r *http.Request, root Root, open guardedStillOpen, p *volumeguard.PinnedRoot, rel string, info os.FileInfo) error {
	if !a.guardedStillACL(r, root) {
		return os.ErrPermission
	}
	before, e := p.VerifiedMountInstance()
	if e != nil || r.Context().Err() != nil {
		return volumeguard.ErrUnavailable
	}
	fresh, e := open(root)
	if e != nil || fresh == nil {
		return volumeguard.ErrUnavailable
	}
	defer fresh.Close()
	after, e := fresh.VerifiedMountInstance()
	now, statErr := fresh.Stat(rel)
	if e != nil || statErr != nil || before != after || !volumeguard.SameProofMetadata(info, now) || fresh.VerifyMarker() != nil || p.VerifyMarker() != nil || r.Context().Err() != nil {
		return volumeguard.ErrUnavailable
	}
	if !a.guardedStillACL(r, root) {
		return os.ErrPermission
	}
	return nil
}
func guardedStillFailure(w http.ResponseWriter, e error) {
	w.Header().Set("Cache-Control", "private, no-store")
	switch {
	case errors.Is(e, errGuardedStillUnsupported):
		http.Error(w, "unsupported guarded still-image preview", http.StatusUnsupportedMediaType)
	case errors.Is(e, errGuardedStillLimit):
		http.Error(w, "guarded preview limit exceeded", http.StatusRequestEntityTooLarge)
	case errors.Is(e, os.ErrPermission):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(e, os.ErrNotExist):
		http.Error(w, "preview unavailable", http.StatusNotFound)
	default:
		http.Error(w, "storage volume unavailable", http.StatusServiceUnavailable)
	}
}
func (a *App) serveGuardedStillPreview(w http.ResponseWriter, r *http.Request, root Root, open guardedStillOpen) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.guardedStillACL(r, root) {
		guardedStillFailure(w, os.ErrPermission)
		return
	}
	rel, e := guardedShareRelative(r.URL.Query().Get("path"))
	if e != nil || rel == "." {
		guardedStillFailure(w, os.ErrPermission)
		return
	}
	select {
	case guardedStillSlots <- struct{}{}:
		defer func() { <-guardedStillSlots }()
	default:
		w.Header().Set("Retry-After", "2")
		http.Error(w, "guarded preview busy", http.StatusTooManyRequests)
		return
	}
	p, e := open(root)
	if e != nil || p == nil {
		guardedStillFailure(w, volumeguard.ErrUnavailable)
		return
	}
	defer p.Close()
	b, info, ct, e := readGuardedStill(r.Context(), p, rel)
	if e != nil {
		guardedStillFailure(w, e)
		return
	}
	if e := a.guardedStillRecheck(r, root, open, p, rel, info); e != nil {
		guardedStillFailure(w, e)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Accept-Ranges", "none")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	}
}

// Single bounded directory listing; only candidate still-image names/sizes,
// never a feed/index, recursive walk or pixel decode. The preview request
// independently checks the exact candidate before returning any bytes.
func (a *App) guardedStillEntries(r *http.Request, root Root, raw string, open guardedStillOpen) ([]mediaEntry, error) {
	if !a.guardedStillACL(r, root) {
		return nil, os.ErrPermission
	}
	rel, e := guardedShareRelative(raw)
	if e != nil {
		return nil, e
	}
	p, e := open(root)
	if e != nil || p == nil {
		return nil, volumeguard.ErrUnavailable
	}
	defer p.Close()
	dir, e := p.OpenFile(rel, os.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	before, e := dir.Stat()
	if e != nil || !before.IsDir() {
		return nil, volumeguard.ErrUnavailable
	}
	entries := make([]mediaEntry, 0, 16)
	scanned := 0
	for {
		if r.Context().Err() != nil {
			return nil, volumeguard.ErrUnavailable
		}
		names, e := dir.Readdirnames(32)
		for _, n := range names {
			scanned++
			if scanned > guardedMediaScanLimit {
				return nil, errGuardedStillLimit
			}
			if volumeguard.ReservedRootEntry(n) || stillExtension(n) == "" {
				continue
			}
			st, se := p.StatChild(dir, n)
			if errors.Is(se, os.ErrPermission) {
				continue
			}
			if se != nil {
				return nil, volumeguard.ErrUnavailable
			}
			if !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > guardedStillMaxBytes {
				continue
			}
			if len(entries) >= guardedMediaTileLimit {
				return nil, errGuardedStillLimit
			}
			child := path.Join(rel, n)
			q := url.Values{"root": {root.Name}, "path": {child}}
			link := a.routePath("/api/v1/thumbs?" + q.Encode())
			entries = append(entries, mediaEntry{Name: n, Path: child, ThumbURL: link, FileURL: link})
		}
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil || len(names) == 0 {
			return nil, volumeguard.ErrUnavailable
		}
	}
	after, e := dir.Stat()
	if e != nil || !volumeguard.SameProofMetadata(before, after) {
		return nil, volumeguard.ErrUnavailable
	}
	if e := a.guardedStillRecheck(r, root, open, p, rel, before); e != nil {
		return nil, e
	}
	return entries, nil
}

func guardedGalleryFailure(w http.ResponseWriter, e error) {
	if errors.Is(e, errGuardedStillLimit) {
		w.Header().Set("Cache-Control", "private, no-store")
		http.Error(w, "guarded gallery limit exceeded", http.StatusInsufficientStorage)
		return
	}
	guardedStillFailure(w, e)
}
