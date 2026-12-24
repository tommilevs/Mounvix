package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const renamePreviewMax = 64
const renamePreviewBodyMax = 40 << 10
const renamePreviewOutputMax = 512 << 10

var renamePreviewGate sync.Mutex
var errRenameInvalid = errors.New("invalid selection or rename rule")
var errRenameConflict = errors.New("selection or proposed destination conflicts")
var errRenameUnknown = errors.New("filesystem state unavailable")
var errRenameDenied = errors.New("forbidden")

type renamePreviewRequest struct {
	root, operation, text, replacement string
	paths                              []string
}
type renamePreviewItem struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Directory   bool   `json:"directory"`
	Unchanged   bool   `json:"unchanged"`
}
type renamePreviewResponse struct {
	DryRun bool                `json:"dry_run"`
	Items  []renamePreviewItem `json:"items"`
}

func validRenameText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return !strings.ContainsAny(s, "/\\")
}
func validRenamePath(s string) bool {
	if len(s) == 0 || len(s) > 512 || s == "." || strings.HasPrefix(s, "/") || path.Clean(s) != s {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) > 12 {
		return false
	}
	for _, leaf := range parts {
		if leaf == "" || leaf == "." || leaf == ".." || !validRenameText(leaf, 255) || volumeguard.ReservedRootEntry(leaf) {
			return false
		}
	}
	return true
}
func renameFoldSame(a, b string) bool { return strings.EqualFold(a, b) }
func renameOverlap(a, b string) bool {
	aa, bb := strings.Split(a, "/"), strings.Split(b, "/")
	n := len(aa)
	if len(bb) < n {
		n = len(bb)
	}
	for i := 0; i < n; i++ {
		if !renameFoldSame(aa[i], bb[i]) {
			return false
		}
	}
	return true
}
func (q renamePreviewRequest) proposals() ([]renamePreviewItem, error) {
	if len(q.root) == 0 || !validRenameText(q.root, 128) || len(q.paths) == 0 || len(q.paths) > renamePreviewMax || !validRenameText(q.text, 64) || !validRenameText(q.replacement, 64) {
		return nil, errRenameInvalid
	}
	switch q.operation {
	case "prefix", "suffix":
		if q.text == "" || q.replacement != "" {
			return nil, errRenameInvalid
		}
	case "replace":
		if q.text == "" {
			return nil, errRenameInvalid
		}
	default:
		return nil, errRenameInvalid
	}
	out := make([]renamePreviewItem, 0, len(q.paths))
	for _, src := range q.paths {
		if !validRenamePath(src) {
			return nil, errRenameInvalid
		}
		for _, old := range out {
			if renameOverlap(src, old.Source) {
				return nil, errRenameConflict
			}
		}
		leaf := path.Base(src)
		switch q.operation {
		case "prefix":
			leaf = q.text + leaf
		case "suffix":
			leaf += q.text
		case "replace":
			leaf = strings.ReplaceAll(leaf, q.text, q.replacement)
		}
		dst := path.Join(path.Dir(src), leaf)
		if leaf == "" || leaf == "." || leaf == ".." || !validRenamePath(dst) {
			return nil, errRenameInvalid
		}
		for _, old := range out {
			if renameFoldSame(dst, old.Destination) {
				return nil, errRenameConflict
			}
		}
		out = append(out, renamePreviewItem{Source: src, Destination: dst, Unchanged: src == dst})
	}
	return out, nil
}
func decodeRenamePreview(w http.ResponseWriter, r *http.Request) (renamePreviewRequest, error) {
	var q renamePreviewRequest
	if r.ContentLength > renamePreviewBodyMax {
		return q, &http.MaxBytesError{Limit: renamePreviewBodyMax}
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, renamePreviewBodyMax))
	t, e := d.Token()
	if e != nil {
		return q, e
	}
	if t != json.Delim('{') {
		return q, errRenameInvalid
	}
	seen := make(map[string]bool, 5)
	for d.More() {
		t, e = d.Token()
		if e != nil {
			return q, e
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return q, errRenameInvalid
		}
		seen[k] = true
		switch k {
		case "root", "operation", "text", "replacement":
			var v *string
			if e = d.Decode(&v); e != nil {
				return q, e
			}
			if v == nil {
				return q, errRenameInvalid
			}
			switch k {
			case "root":
				q.root = *v
			case "operation":
				q.operation = *v
			case "text":
				q.text = *v
			case "replacement":
				q.replacement = *v
			}
		case "paths":
			t, e = d.Token()
			if e != nil {
				return q, e
			}
			if t != json.Delim('[') {
				return q, errRenameInvalid
			}
			for d.More() {
				if len(q.paths) >= renamePreviewMax {
					return q, errRenameInvalid
				}
				var v *string
				if e = d.Decode(&v); e != nil {
					return q, e
				}
				if v == nil {
					return q, errRenameInvalid
				}
				q.paths = append(q.paths, *v)
			}
			t, e = d.Token()
			if e != nil {
				return q, e
			}
			if t != json.Delim(']') {
				return q, errRenameInvalid
			}
		default:
			return q, errRenameInvalid
		}
	}
	t, e = d.Token()
	if e != nil {
		return q, e
	}
	if t != json.Delim('}') {
		return q, errRenameInvalid
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		if e == nil {
			e = errRenameInvalid
		}
		return q, e
	}
	if !seen["root"] || !seen["paths"] || !seen["operation"] || !seen["text"] || q.operation == "replace" && !seen["replacement"] {
		return q, errRenameInvalid
	}
	return q, nil
}
func (a *App) renamePreviewRoot(name string) (Root, bool) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if !a.cfg.GuardedRenamePreviewEnabled {
		return Root{}, false
	}
	for _, rt := range a.cfg.Roots {
		if rt.Name == name {
			if rt.VolumeGuard != nil {
				id := *rt.VolumeGuard
				rt.VolumeGuard = &id
			}
			return rt, true
		}
	}
	return Root{}, false
}

type renameWitness struct{ source, parent os.FileInfo }

func renameEvidence(pin *volumeguard.PinnedRoot, item renamePreviewItem) (renameWitness, error) {
	// Same parent; verify its metadata around the source/destination lookups.
	parent := path.Dir(item.Source)
	before, e := pin.Stat(parent)
	if e != nil || !before.IsDir() {
		return renameWitness{}, errRenameUnknown
	}
	src, e := pin.Stat(item.Source)
	if e != nil || (!src.IsDir() && !src.Mode().IsRegular()) {
		return renameWitness{}, errRenameUnknown
	}
	if !item.Unchanged {
		_, e = pin.Stat(item.Destination)
		if e == nil {
			return renameWitness{}, errRenameConflict
		}
		if !errors.Is(e, os.ErrNotExist) {
			return renameWitness{}, errRenameUnknown
		}
	}
	after, e := pin.Stat(parent)
	if e != nil || !volumeguard.SameProofMetadata(before, after) {
		return renameWitness{}, errRenameUnknown
	}
	return renameWitness{source: src, parent: after}, nil
}
func renamePreviewError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, errRenameInvalid):
		http.Error(w, "invalid rename preview", 400)
	case errors.Is(e, errRenameConflict):
		http.Error(w, "rename preview conflict", 409)
	case errors.Is(e, errRenameDenied):
		http.Error(w, "forbidden", 403)
	default:
		w.Header().Set("Retry-After", "30")
		http.Error(w, "rename preview unavailable", 503)
	}
}
func (a *App) handleGuardedRenamePreview(w http.ResponseWriter, r *http.Request) {
	a.serveGuardedRenamePreview(w, r, volumeguard.Open)
}
func (a *App) serveGuardedRenamePreview(w http.ResponseWriter, r *http.Request, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !a.configSnapshot().GuardedRenamePreviewEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	typ, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || typ != "application/json" {
		http.Error(w, "JSON required", 415)
		return
	}
	if r.URL.RawQuery != "" {
		renamePreviewError(w, errRenameInvalid)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	ctl := http.NewResponseController(w)
	deadline := time.Now().Add(10 * time.Second)
	if e = ctl.SetReadDeadline(deadline); e != nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	q, e := decodeRenamePreview(w, r)
	if e != nil {
		var max *http.MaxBytesError
		if errors.As(e, &max) {
			http.Error(w, "preview limit exceeded", 413)
		} else {
			renamePreviewError(w, errRenameInvalid)
		}
		return
	}
	if status := a.guardedZIPPermission(r, q.root); status != 200 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	items, e := q.proposals()
	if e != nil {
		renamePreviewError(w, e)
		return
	}
	root, ok := a.renamePreviewRoot(q.root)
	if !ok || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	if !renamePreviewGate.TryLock() {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "preview busy", 429)
		return
	}
	defer renamePreviewGate.Unlock()
	if e = ctl.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	pin, e := open(*root.VolumeGuard)
	if e != nil || pin == nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	defer pin.Close()
	mount, e := pin.VerifiedMountInstance()
	if e != nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	check := func(p *volumeguard.PinnedRoot) error {
		if ctx.Err() != nil {
			return errRenameUnknown
		}
		if a.guardedZIPPermission(r, q.root) != 200 {
			return errRenameDenied
		}
		current, ok := a.renamePreviewRoot(q.root)
		if !ok || !sameZIPRoot(root, current) || p.VerifyMarker() != nil || !guardedStateIsolated(a.configSnapshot(), a.cfgPath, p) {
			return errRenameUnknown
		}
		return nil
	}
	witnesses := make([]renameWitness, len(items))
	for i, item := range items {
		if e = check(pin); e == nil {
			witnesses[i], e = renameEvidence(pin, item)
		}
		if e != nil {
			renamePreviewError(w, e)
			return
		}
		items[i].Directory = witnesses[i].source.IsDir()
	}
	if e = check(pin); e != nil {
		renamePreviewError(w, e)
		return
	}
	fresh, e := open(*root.VolumeGuard)
	if e != nil || fresh == nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	defer fresh.Close()
	m, e := fresh.VerifiedMountInstance()
	if e != nil || m != mount {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	for i, item := range items {
		if e = check(fresh); e != nil {
			renamePreviewError(w, e)
			return
		}
		now, e := renameEvidence(fresh, item)
		if e != nil {
			renamePreviewError(w, e)
			return
		}
		if !volumeguard.SameProofMetadata(witnesses[i].source, now.source) || !volumeguard.SameProofMetadata(witnesses[i].parent, now.parent) {
			renamePreviewError(w, errRenameUnknown)
			return
		}
	}
	body, e := json.Marshal(renamePreviewResponse{DryRun: true, Items: items})
	if e != nil || len(body) > renamePreviewOutputMax {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	if e = check(fresh); e != nil {
		renamePreviewError(w, e)
		return
	}
	if e = ctl.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		renamePreviewError(w, errRenameUnknown)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	w.Write(body)
}
