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
	"sort"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const metadataSearchBodyMax = 4096
const metadataSearchOutputMax = 128 << 10
const metadataSearchMaxResults = 64

var errMetadataSearchInvalid = errors.New("invalid metadata search")
var errMetadataSearchUnknown = errors.New("metadata search unavailable")
var errMetadataSearchDenied = errors.New("forbidden")

type metadataSearchRequest struct {
	root, subdir, kind, extension, contains string
	min, max                                *int64
	after, before                           *time.Time
}
type metadataSearchItem struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Size     *int64    `json:"size_bytes"`
	Modified time.Time `json:"modified_utc"`
}
type metadataSearchReport struct {
	Complete    bool                 `json:"traversal_complete"`
	EntryLimit  int                  `json:"entry_limit"`
	ResultLimit int                  `json:"result_limit"`
	Reasons     []string             `json:"partial_reasons"`
	Items       []metadataSearchItem `json:"items"`
}
type metadataSearchWitness struct {
	item metadataSearchItem
	info os.FileInfo
}

func (q metadataSearchRequest) validate() error {
	if q.root == "" || !validRenameText(q.root, 128) || !validRenamePath(q.subdir) || !validRenameText(q.contains, 64) {
		return errMetadataSearchInvalid
	}
	if q.kind != "" && q.kind != "file" && q.kind != "directory" {
		return errMetadataSearchInvalid
	}
	if len(q.extension) > 16 {
		return errMetadataSearchInvalid
	}
	for _, r := range q.extension {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return errMetadataSearchInvalid
		}
	}
	if q.min != nil && *q.min < 0 || q.max != nil && *q.max < 0 || q.min != nil && q.max != nil && *q.min > *q.max {
		return errMetadataSearchInvalid
	}
	if q.after != nil && q.before != nil && !q.after.Before(*q.before) {
		return errMetadataSearchInvalid
	}
	if q.kind == "directory" && (q.extension != "" || q.min != nil || q.max != nil) {
		return errMetadataSearchInvalid
	}
	if q.kind == "" && q.extension == "" && q.contains == "" && q.min == nil && q.max == nil && q.after == nil && q.before == nil {
		return errMetadataSearchInvalid
	}
	return nil
}
func (q metadataSearchRequest) matches(name string, info os.FileInfo) (metadataSearchItem, bool, error) {
	var item metadataSearchItem
	if info == nil || !info.IsDir() && !info.Mode().IsRegular() {
		return item, false, errMetadataSearchUnknown
	}
	modified := info.ModTime().UTC()
	if modified.Year() < 1 || modified.Year() > 9999 {
		return item, false, errMetadataSearchUnknown
	}
	kind := "file"
	var size *int64
	if info.IsDir() {
		kind = "directory"
	} else {
		n := info.Size()
		if n < 0 {
			return item, false, errMetadataSearchUnknown
		}
		size = &n
	}
	if q.kind != "" && q.kind != kind {
		return item, false, nil
	}
	if q.contains != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(q.contains)) {
		return item, false, nil
	}
	if q.extension != "" {
		ext := path.Ext(name)
		if kind != "file" || ext == "" || ext == name || !strings.EqualFold(strings.TrimPrefix(ext, "."), q.extension) {
			return item, false, nil
		}
	}
	if q.min != nil && (size == nil || *size < *q.min) || q.max != nil && (size == nil || *size > *q.max) {
		return item, false, nil
	}
	if q.after != nil && modified.Before(*q.after) || q.before != nil && !modified.Before(*q.before) {
		return item, false, nil
	}
	return metadataSearchItem{Name: name, Kind: kind, Size: size, Modified: modified}, true, nil
}
func decodeMetadataSearch(w http.ResponseWriter, r *http.Request) (metadataSearchRequest, error) {
	var q metadataSearchRequest
	if r.ContentLength > metadataSearchBodyMax {
		return q, &http.MaxBytesError{Limit: metadataSearchBodyMax}
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, metadataSearchBodyMax))
	t, e := d.Token()
	if e != nil {
		return q, e
	}
	if t != json.Delim('{') {
		return q, errMetadataSearchInvalid
	}
	seen := make(map[string]bool, 9)
	for d.More() {
		t, e = d.Token()
		if e != nil {
			return q, e
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return q, errMetadataSearchInvalid
		}
		seen[k] = true
		switch k {
		case "root", "subdir", "kind", "extension", "name_contains", "modified_after", "modified_before":
			var v *string
			if e = d.Decode(&v); e != nil {
				return q, e
			}
			if v == nil {
				return q, errMetadataSearchInvalid
			}
			switch k {
			case "root":
				q.root = *v
			case "subdir":
				q.subdir = *v
			case "kind":
				q.kind = *v
			case "extension":
				q.extension = *v
			case "name_contains":
				q.contains = *v
			case "modified_after", "modified_before":
				if len(*v) > 40 {
					return q, errMetadataSearchInvalid
				}
				tm, e := time.Parse(time.RFC3339Nano, *v)
				if e != nil {
					return q, errMetadataSearchInvalid
				}
				tm = tm.UTC()
				if k == "modified_after" {
					q.after = &tm
				} else {
					q.before = &tm
				}
			}
		case "min_bytes", "max_bytes":
			var n *int64
			if e = d.Decode(&n); e != nil {
				return q, e
			}
			if n == nil {
				return q, errMetadataSearchInvalid
			}
			if k == "min_bytes" {
				q.min = n
			} else {
				q.max = n
			}
		default:
			return q, errMetadataSearchInvalid
		}
	}
	t, e = d.Token()
	if e != nil {
		return q, e
	}
	if t != json.Delim('}') {
		return q, errMetadataSearchInvalid
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		if e == nil {
			e = errMetadataSearchInvalid
		}
		return q, e
	}
	return q, q.validate()
}

// Only immediate entries, no recursion. The returned witnesses must be
// revalidated on a fresh pinned mount before publication.
func scanMetadataSearch(tree usageMapTree, q metadataSearchRequest, expected os.FileInfo, check func() error, now func() time.Time, deadline time.Time, entryLimit, resultLimit int) (metadataSearchReport, []metadataSearchWitness, error) {
	if q.validate() != nil || entryLimit < 1 || entryLimit > usageMapMaxEntries || resultLimit < 1 || resultLimit > metadataSearchMaxResults {
		return metadataSearchReport{}, nil, errMetadataSearchInvalid
	}
	report := metadataSearchReport{Complete: true, EntryLimit: entryLimit, ResultLimit: resultLimit, Reasons: make([]string, 0), Items: make([]metadataSearchItem, 0, resultLimit)}
	witnesses := make([]metadataSearchWitness, 0, resultLimit)
	reasons := make(map[string]bool, 4)
	partial := func(reason string) { report.Complete = false; reasons[reason] = true }
	if e := check(); e != nil {
		return metadataSearchReport{}, nil, e
	}
	dir, e := tree.OpenUsageDirectory(q.subdir, expected)
	if e != nil {
		return metadataSearchReport{}, nil, errMetadataSearchUnknown
	}
	defer dir.Close()
	for visited := 0; ; {
		if e = check(); e != nil {
			return metadataSearchReport{}, nil, e
		}
		if visited >= entryLimit {
			partial("entry_limit")
			break
		}
		if !now().Before(deadline) {
			partial("time_limit")
			break
		}
		if len(witnesses) >= resultLimit {
			partial("result_limit")
			break
		}
		entries, readErr := dir.ReadDir(1)
		if len(entries) == 0 {
			if readErr != io.EOF {
				partial("directory_read")
			}
			break
		}
		visited++
		name := entries[0].Name()
		if !volumeguard.ReservedRootEntry(name) {
			if !validRenamePath(path.Join(q.subdir, name)) || !validRenameText(name, 255) || name == "." || name == ".." {
				partial("unsupported_entry")
			} else {
				if e = check(); e != nil {
					return metadataSearchReport{}, nil, e
				}
				info, e := tree.StatChild(dir, name)
				if e != nil {
					partial("unknown_metadata")
				} else {
					item, match, e := q.matches(name, info)
					if e != nil {
						partial("unknown_metadata")
					} else if match {
						witnesses = append(witnesses, metadataSearchWitness{item, info})
					}
				}
			}
		}
		if readErr != nil && readErr != io.EOF {
			partial("directory_read")
			break
		}
		if readErr == io.EOF {
			break
		}
	}
	after, e := dir.Stat()
	current, statErr := tree.Stat(q.subdir)
	if e != nil || statErr != nil || !volumeguard.SameProofMetadata(expected, after) || !volumeguard.SameProofMetadata(expected, current) {
		return metadataSearchReport{}, nil, errMetadataSearchUnknown
	}
	sort.Slice(witnesses, func(i, j int) bool { return witnesses[i].item.Name < witnesses[j].item.Name })
	for _, w := range witnesses {
		report.Items = append(report.Items, w.item)
	}
	for reason := range reasons {
		report.Reasons = append(report.Reasons, reason)
	}
	sort.Strings(report.Reasons)
	return report, witnesses, nil
}
func verifyMetadataSearch(tree usageMapTree, subdir string, expected os.FileInfo, witnesses []metadataSearchWitness, check func() error) error {
	if len(witnesses) > metadataSearchMaxResults {
		return errMetadataSearchInvalid
	}
	if e := check(); e != nil {
		return e
	}
	dir, e := tree.OpenUsageDirectory(subdir, expected)
	if e != nil {
		return errMetadataSearchUnknown
	}
	defer dir.Close()
	for _, w := range witnesses {
		if e = check(); e != nil {
			return e
		}
		info, e := tree.StatChild(dir, w.item.Name)
		if e != nil || !volumeguard.SameProofMetadata(w.info, info) {
			return errMetadataSearchUnknown
		}
	}
	after, e := dir.Stat()
	current, statErr := tree.Stat(subdir)
	if e != nil || statErr != nil || !volumeguard.SameProofMetadata(expected, after) || !volumeguard.SameProofMetadata(expected, current) {
		return errMetadataSearchUnknown
	}
	return check()
}
func (a *App) metadataSearchRoot(name string) (Root, bool) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if !a.cfg.GuardedMetadataSearchEnabled {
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
func metadataSearchError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, errMetadataSearchInvalid):
		http.Error(w, "invalid metadata search", 400)
	case errors.Is(e, errMetadataSearchDenied):
		http.Error(w, "forbidden", 403)
	default:
		w.Header().Set("Retry-After", "30")
		http.Error(w, "metadata search unavailable", 503)
	}
}
func (a *App) handleGuardedMetadataSearch(w http.ResponseWriter, r *http.Request) {
	a.serveGuardedMetadataSearch(w, r, volumeguard.Open, nil)
}
func (a *App) serveGuardedMetadataSearch(w http.ResponseWriter, r *http.Request, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error), admit usageMapAdmission) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !a.configSnapshot().GuardedMetadataSearchEnabled {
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
		metadataSearchError(w, errMetadataSearchInvalid)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), usageMapRequestLimit)
	defer cancel()
	r = r.WithContext(ctx)
	ctl := http.NewResponseController(w)
	if e = ctl.SetReadDeadline(time.Now().Add(3 * time.Second)); e != nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	q, e := decodeMetadataSearch(w, r)
	if e != nil {
		var max *http.MaxBytesError
		if errors.As(e, &max) {
			http.Error(w, "metadata request too large", 413)
		} else {
			metadataSearchError(w, errMetadataSearchInvalid)
		}
		return
	}
	if status := a.guardedZIPPermission(r, q.root); status != 200 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	root, ok := a.metadataSearchRoot(q.root)
	if !ok || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	// Share the usage-map slot: no simultaneous metadata map/search scans.
	if !usageMapGate.TryLock() {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "metadata scan busy", 429)
		return
	}
	defer usageMapGate.Unlock()
	if e = ctl.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	pin, e := open(*root.VolumeGuard)
	if e != nil || pin == nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	var release func()
	defer func() {
		pin.Close()
		if release != nil {
			release()
		}
	}()
	mount, e := pin.VerifiedMountInstance()
	if e != nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	check := func(p *volumeguard.PinnedRoot) error {
		if ctx.Err() != nil {
			return errMetadataSearchUnknown
		}
		if a.guardedZIPPermission(r, q.root) != 200 {
			return errMetadataSearchDenied
		}
		current, ok := a.metadataSearchRoot(q.root)
		if !ok || !sameZIPRoot(root, current) || p.VerifyMarker() != nil {
			return errMetadataSearchUnknown
		}
		return nil
	}
	if e = check(pin); e != nil {
		metadataSearchError(w, e)
		return
	}
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, pin) {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	if admit != nil {
		release, e = admit(ctx, *root.VolumeGuard, mount)
		if e != nil || release == nil {
			metadataSearchError(w, errMetadataSearchUnknown)
			return
		}
	}
	if e = check(pin); e != nil {
		metadataSearchError(w, e)
		return
	}
	expected, e := pin.Stat(q.subdir)
	if e != nil || !expected.IsDir() {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	searchDeadline := time.Now().Add(usageMapScanLimit)
	report, witnesses, e := scanMetadataSearch(pin, q, expected, func() error { return check(pin) }, time.Now, searchDeadline.Add(-time.Second), usageMapMaxEntries, metadataSearchMaxResults)
	if e != nil {
		metadataSearchError(w, e)
		return
	}
	if e = check(pin); e != nil {
		metadataSearchError(w, e)
		return
	}
	fresh, e := open(*root.VolumeGuard)
	if e != nil || fresh == nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	defer fresh.Close()
	m, e := fresh.VerifiedMountInstance()
	if e != nil || m != mount || !guardedStateIsolated(a.configSnapshot(), a.cfgPath, fresh) {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	if e = verifyMetadataSearch(fresh, q.subdir, expected, witnesses, func() error {
		if !time.Now().Before(searchDeadline) {
			return errMetadataSearchUnknown
		}
		return check(fresh)
	}); e != nil {
		metadataSearchError(w, e)
		return
	}
	body, e := json.Marshal(report)
	if e != nil || len(body) > metadataSearchOutputMax {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	if e = check(fresh); e != nil {
		metadataSearchError(w, e)
		return
	}
	if e = ctl.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		metadataSearchError(w, errMetadataSearchUnknown)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	w.Write(body)
}
