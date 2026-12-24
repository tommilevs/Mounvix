package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const usageMapBodyMax = 2048
const usageMapOutputMax = 64 << 10
const usageMapMaxEntries = 512
const usageMapMaxDepth = 8
const usageMapGroups = 24
const usageMapScanLimit = 4 * time.Second
const usageMapRequestLimit = 10 * time.Second

var usageMapGate sync.Mutex
var errUsageInvalid = errors.New("invalid usage map selection")
var errUsageUnknown = errors.New("usage map unavailable")
var errUsageDenied = errors.New("forbidden")

// A later R2 adapter may acquire an exact target lease; it must retain it
// until all scan descriptors have closed. No auto-wiring or background job.
type usageMapAdmission func(context.Context, volumeguard.Identity, uint64) (release func(), err error)

type usageMapRequest struct{ root, subtree string }
type usageMapTotals struct {
	Files        uint64 `json:"files"`
	Directories  uint64 `json:"directories"`
	LogicalBytes uint64 `json:"observed_logical_bytes"`
}
type usageMapGroup struct {
	Name  string `json:"name,omitempty"`
	Other bool   `json:"other,omitempty"`
	usageMapTotals
	Complete bool `json:"traversal_complete"`
}
type usageMapReport struct {
	Basis      string          `json:"basis"`
	Complete   bool            `json:"traversal_complete"`
	EntryLimit int             `json:"entry_limit"`
	DepthLimit int             `json:"depth_limit"`
	Reasons    []string        `json:"partial_reasons"`
	Total      usageMapTotals  `json:"total"`
	Groups     []usageMapGroup `json:"groups"`
}
type usageMapTree interface {
	OpenUsageDirectory(string, os.FileInfo) (*os.File, error)
	StatChild(*os.File, string) (os.FileInfo, error)
	Stat(string) (os.FileInfo, error)
}
type usageMapScan struct {
	tree                 usageMapTree
	check                func() error
	now                  func() time.Time
	deadline             time.Time
	maxEntries, maxDepth int
	entries              int
	report               usageMapReport
	reasons              map[string]bool
	other                *usageMapGroup
}

func (s *usageMapScan) partial(reason string) {
	s.report.Complete = false
	s.reasons[reason] = true
}
func (s *usageMapScan) budget() bool {
	if s.entries >= s.maxEntries {
		s.partial("entry_limit")
		return false
	}
	if !s.now().Before(s.deadline) {
		s.partial("time_limit")
		return false
	}
	return true
}
func (s *usageMapScan) add(g *usageMapGroup, info os.FileInfo) bool {
	if info.IsDir() {
		s.report.Total.Directories++
		g.Directories++
		return true
	}
	if !info.Mode().IsRegular() || info.Size() < 0 {
		s.partial("unknown_metadata")
		return false
	}
	n := uint64(info.Size())
	if math.MaxUint64-s.report.Total.LogicalBytes < n || math.MaxUint64-g.LogicalBytes < n {
		s.partial("counter_overflow")
		return false
	}
	s.report.Total.Files++
	g.Files++
	s.report.Total.LogicalBytes += n
	g.LogicalBytes += n
	return true
}
func (s *usageMapScan) group(name string) *usageMapGroup {
	if len(s.report.Groups) < usageMapGroups {
		s.report.Groups = append(s.report.Groups, usageMapGroup{Name: name, Complete: true})
		return &s.report.Groups[len(s.report.Groups)-1]
	}
	if s.other == nil {
		s.other = &usageMapGroup{Other: true, Complete: true}
	}
	return s.other
}

// Bounded DFS, one directory descriptor per depth, one directory entry per
// ReadDir call. All stat operations remain below the exact pinned root.
func (s *usageMapScan) walk(rel string, expected os.FileInfo, depth int, g *usageMapGroup) (complete bool, err error) {
	if err = s.check(); err != nil {
		return false, err
	}
	if depth > s.maxDepth {
		s.partial("depth_limit")
		return false, nil
	}
	if !s.budget() {
		return false, nil
	}
	dir, e := s.tree.OpenUsageDirectory(rel, expected)
	if e != nil {
		s.partial("unknown_metadata")
		return false, nil
	}
	defer dir.Close()
	complete = true
	for {
		if err = s.check(); err != nil {
			return false, err
		}
		if !s.budget() {
			complete = false
			break
		}
		list, e := dir.ReadDir(1)
		if len(list) == 0 {
			if e != io.EOF {
				s.partial("directory_read")
				complete = false
			}
			break
		}
		s.entries++
		name := list[0].Name()
		// Service-private names are outside the measured namespace. Never echo
		// their existence or attempt to inspect them.
		if volumeguard.ReservedRootEntry(name) {
			continue
		}
		child := path.Join(rel, name)
		if !validRenamePath(child) || !validRenameText(name, 255) || strings.ContainsAny(name, "/\\") {
			s.partial("unsupported_entry")
			complete = false
			continue
		}
		if err = s.check(); err != nil {
			return false, err
		}
		info, statErr := s.tree.StatChild(dir, name)
		if statErr != nil || info == nil || (!info.IsDir() && !info.Mode().IsRegular()) {
			s.partial("unknown_metadata")
			complete = false
			continue
		}
		current := g
		if current == nil {
			current = s.group(name)
		}
		ok := s.add(current, info)
		if info.IsDir() && ok {
			var childComplete bool
			childComplete, err = s.walk(child, info, depth+1, current)
			if err != nil {
				return false, err
			}
			ok = childComplete
		}
		if !ok {
			current.Complete = false
			complete = false
		}
		if e != nil && e != io.EOF {
			s.partial("directory_read")
			complete = false
			break
		}
		if e == io.EOF {
			break
		}
	}
	// Descriptor unchanged AND still present at the pinned path. A directory
	// renamed mid-scan does not become fresh evidence for a new path.
	after, e := dir.Stat()
	current, statErr := s.tree.Stat(rel)
	if e != nil || statErr != nil || !volumeguard.SameProofMetadata(expected, after) || !volumeguard.SameProofMetadata(expected, current) {
		return false, errUsageUnknown
	}
	return complete, nil
}
func runUsageMap(tree usageMapTree, rel string, expected os.FileInfo, check func() error, now func() time.Time, deadline time.Time, maxEntries, maxDepth int) (usageMapReport, error) {
	if maxEntries < 1 || maxEntries > usageMapMaxEntries || maxDepth < 0 || maxDepth > usageMapMaxDepth {
		return usageMapReport{}, errUsageInvalid
	}
	s := usageMapScan{tree: tree, check: check, now: now, deadline: deadline, maxEntries: maxEntries, maxDepth: maxDepth,
		report: usageMapReport{Basis: "logical_namespace_bytes_per_path_not_physical", Complete: true, EntryLimit: maxEntries, DepthLimit: maxDepth, Groups: make([]usageMapGroup, 0, usageMapGroups+1), Reasons: make([]string, 0)}, reasons: make(map[string]bool)}
	all, e := s.walk(rel, expected, 0, nil)
	if e != nil {
		return usageMapReport{}, e
	}
	if !all {
		s.report.Complete = false
	}
	sort.Slice(s.report.Groups, func(i, j int) bool { return s.report.Groups[i].Name < s.report.Groups[j].Name })
	if s.other != nil {
		s.report.Groups = append(s.report.Groups, *s.other)
	}
	for reason := range s.reasons {
		s.report.Reasons = append(s.report.Reasons, reason)
	}
	sort.Strings(s.report.Reasons)
	return s.report, nil
}
func decodeUsageMap(w http.ResponseWriter, r *http.Request) (usageMapRequest, error) {
	var q usageMapRequest
	if r.ContentLength > usageMapBodyMax {
		return q, &http.MaxBytesError{Limit: usageMapBodyMax}
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, usageMapBodyMax))
	t, e := d.Token()
	if e != nil {
		return q, e
	}
	if t != json.Delim('{') {
		return q, errUsageInvalid
	}
	seen := make(map[string]bool, 2)
	for d.More() {
		t, e = d.Token()
		if e != nil {
			return q, e
		}
		k, ok := t.(string)
		if !ok || seen[k] || (k != "root" && k != "subtree") {
			return q, errUsageInvalid
		}
		seen[k] = true
		var value *string
		if e = d.Decode(&value); e != nil {
			return q, e
		}
		if value == nil {
			return q, errUsageInvalid
		}
		if k == "root" {
			q.root = *value
		} else {
			q.subtree = *value
		}
	}
	t, e = d.Token()
	if e != nil {
		return q, e
	}
	if t != json.Delim('}') {
		return q, errUsageInvalid
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		if e == nil {
			e = errUsageInvalid
		}
		return q, e
	}
	if q.root == "" || !validRenameText(q.root, 128) || !validRenamePath(q.subtree) {
		return q, errUsageInvalid
	}
	return q, nil
}
func (a *App) usageMapRoot(name string) (Root, bool) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if !a.cfg.GuardedUsageMapEnabled {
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
func usageMapError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, errUsageInvalid):
		http.Error(w, "invalid usage map selection", 400)
	case errors.Is(e, errUsageDenied):
		http.Error(w, "forbidden", 403)
	default:
		w.Header().Set("Retry-After", "30")
		http.Error(w, "usage map unavailable", 503)
	}
}
func (a *App) handleGuardedUsageMap(w http.ResponseWriter, r *http.Request) {
	a.serveGuardedUsageMap(w, r, volumeguard.Open, nil)
}
func (a *App) serveGuardedUsageMap(w http.ResponseWriter, r *http.Request, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error), admit usageMapAdmission) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !a.configSnapshot().GuardedUsageMapEnabled {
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
		usageMapError(w, errUsageInvalid)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), usageMapRequestLimit)
	defer cancel()
	r = r.WithContext(ctx)
	ctl := http.NewResponseController(w)
	if e = ctl.SetReadDeadline(time.Now().Add(3 * time.Second)); e != nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	q, e := decodeUsageMap(w, r)
	if e != nil {
		var max *http.MaxBytesError
		if errors.As(e, &max) {
			http.Error(w, "usage request too large", 413)
		} else {
			usageMapError(w, errUsageInvalid)
		}
		return
	}
	if status := a.guardedZIPPermission(r, q.root); status != 200 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	root, ok := a.usageMapRoot(q.root)
	if !ok || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	if !usageMapGate.TryLock() {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "usage map busy", 429)
		return
	}
	defer usageMapGate.Unlock()
	if e = ctl.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	pin, e := open(*root.VolumeGuard)
	if e != nil || pin == nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	// Lease, when configured, outlives pin close (including error exits).
	var release func()
	defer func() {
		pin.Close()
		if release != nil {
			release()
		}
	}()
	mount, e := pin.VerifiedMountInstance()
	if e != nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	check := func(p *volumeguard.PinnedRoot) error {
		if ctx.Err() != nil {
			return errUsageUnknown
		}
		if a.guardedZIPPermission(r, q.root) != 200 {
			return errUsageDenied
		}
		current, ok := a.usageMapRoot(q.root)
		if !ok || !sameZIPRoot(root, current) || p.VerifyMarker() != nil {
			return errUsageUnknown
		}
		return nil
	}
	if e = check(pin); e != nil {
		usageMapError(w, e)
		return
	}
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, pin) {
		usageMapError(w, errUsageUnknown)
		return
	}
	if admit != nil {
		release, e = admit(ctx, *root.VolumeGuard, mount)
		if e != nil || release == nil {
			usageMapError(w, errUsageUnknown)
			return
		}
	}
	if e = check(pin); e != nil {
		usageMapError(w, e)
		return
	}
	expected, e := pin.Stat(q.subtree)
	if e != nil || !expected.IsDir() {
		usageMapError(w, errUsageUnknown)
		return
	}
	// Scan deadline separate from request deadline allows a bounded partial
	// result to be checked and returned instead of silently claiming zero.
	report, e := runUsageMap(pin, q.subtree, expected, func() error { return check(pin) }, time.Now, time.Now().Add(usageMapScanLimit), usageMapMaxEntries, usageMapMaxDepth)
	if e != nil {
		usageMapError(w, e)
		return
	}
	if e = check(pin); e != nil {
		usageMapError(w, e)
		return
	}
	fresh, e := open(*root.VolumeGuard)
	if e != nil || fresh == nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	defer fresh.Close()
	m, e := fresh.VerifiedMountInstance()
	if e != nil || m != mount || !guardedStateIsolated(a.configSnapshot(), a.cfgPath, fresh) {
		usageMapError(w, errUsageUnknown)
		return
	}
	after, e := fresh.Stat(q.subtree)
	if e != nil || !volumeguard.SameProofMetadata(expected, after) {
		usageMapError(w, errUsageUnknown)
		return
	}
	body, e := json.Marshal(report)
	if e != nil || len(body) > usageMapOutputMax {
		usageMapError(w, errUsageUnknown)
		return
	}
	if e = check(fresh); e != nil {
		usageMapError(w, e)
		return
	}
	if e = ctl.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		usageMapError(w, errUsageUnknown)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	w.Write(body)
}
