package app

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const diagnosticCapacity = 256

type diagnosticEntry struct {
	At         time.Time `json:"at"`
	RequestID  string    `json:"request_id"`
	Subsystem  string    `json:"subsystem"`
	Method     string    `json:"method"`
	Level      string    `json:"level"`
	Code       string    `json:"code"`
	Status     int       `json:"status"`
	DurationMS int64     `json:"duration_ms"`
	InBytes    uint64    `json:"in_bytes"`
	OutBytes   uint64    `json:"out_bytes"`
}

type requestDiagnostics struct {
	seq         atomic.Uint64
	mu          sync.Mutex
	entries     [diagnosticCapacity]diagnosticEntry
	next, count int
	overwritten uint64
}

func (d *requestDiagnostics) newID(started time.Time) string {
	return fmt.Sprintf("mvx-%x-%x", started.UnixNano(), d.seq.Add(1))
}

func diagnosticSubsystem(path, base string) string {
	if base != "" && strings.HasPrefix(path, base+"/") {
		path = strings.TrimPrefix(path, base)
	}
	switch {
	case strings.HasPrefix(path, "/dav/"):
		return "webdav"
	case path == "/backup" || strings.HasPrefix(path, "/api/v1/backup/"):
		return "backup"
	case path == "/shares" || strings.HasPrefix(path, "/s/") || path == "/api/v1/shares" || strings.HasPrefix(path, "/api/v1/shares/"):
		return "shares"
	case path == "/login" || path == "/logout" || path == "/register" || path == "/registrations" || path == "/api/v1/session" || path == "/users":
		return "auth"
	case strings.HasPrefix(path, "/api/v1/jobs") || strings.HasPrefix(path, "/api/v1/plugin") || strings.HasPrefix(path, "/plugins") || strings.HasPrefix(path, "/api/v1/rclone"):
		return "jobs"
	case strings.HasPrefix(path, "/api/v1/notifications") || path == "/notifications":
		return "notifications"
	case strings.HasPrefix(path, "/api/v1/feeds") || strings.HasPrefix(path, "/feed/"):
		return "feeds"
	case strings.HasPrefix(path, "/api/v1/ai") || path == "/ai":
		return "ai"
	case path == "/media" || strings.HasPrefix(path, "/api/v1/thumbs") || path == "/api/v1/file":
		return "media"
	default:
		return "panel"
	}
}

func diagnosticMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK":
		return method
	default:
		return "OTHER"
	}
}

func (d *requestDiagnostics) record(now time.Time, id, subsystem, method string, status int, duration time.Duration, in, out uint64) {
	level, code := "info", "mutation"
	switch {
	case status >= 500:
		level, code = "error", "http_5xx"
	case status >= 400:
		level, code = "warn", "http_4xx"
	case duration >= time.Second:
		level, code = "warn", "slow_request"
	case isSafeMethod(method):
		return
	}
	entry := diagnosticEntry{At: now.UTC(), RequestID: id, Subsystem: subsystem, Method: diagnosticMethod(method), Level: level, Code: code, Status: status, DurationMS: duration.Milliseconds(), InBytes: in, OutBytes: out}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries[d.next] = entry
	d.next = (d.next + 1) % diagnosticCapacity
	if d.count < diagnosticCapacity {
		d.count++
	} else {
		d.overwritten++
	}
}

type diagnosticFilter struct {
	Level, Subsystem, RequestID, Code string
	Limit                             int
}

var diagnosticLevels = []string{"info", "warn", "error"}
var diagnosticCodes = []string{"http_4xx", "http_5xx", "slow_request", "mutation"}
var diagnosticSubsystems = []string{"webdav", "backup", "shares", "auth", "jobs", "notifications", "feeds", "ai", "media", "panel"}

func parseDiagnosticFilter(q url.Values) (diagnosticFilter, error) {
	f := diagnosticFilter{Level: q.Get("level"), Subsystem: q.Get("subsystem"), RequestID: q.Get("request_id"), Code: q.Get("code"), Limit: 100}
	has := func(values []string, value string) bool {
		for _, v := range values {
			if v == value {
				return true
			}
		}
		return false
	}
	if f.Level != "" && !has(diagnosticLevels, f.Level) || f.Subsystem != "" && !has(diagnosticSubsystems, f.Subsystem) || f.Code != "" && !has(diagnosticCodes, f.Code) || len(q["code"]) > 1 {
		return f, fmt.Errorf("invalid diagnostic filter")
	}
	if f.RequestID != "" {
		if len(f.RequestID) > 64 || !strings.HasPrefix(f.RequestID, "mvx-") {
			return f, fmt.Errorf("invalid request ID")
		}
		for _, c := range strings.TrimPrefix(f.RequestID, "mvx-") {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
				return f, fmt.Errorf("invalid request ID")
			}
		}
	}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > diagnosticCapacity {
			return f, fmt.Errorf("invalid diagnostic limit")
		}
		f.Limit = n
	}
	return f, nil
}

type diagnosticView struct {
	Entries                   []diagnosticEntry `json:"entries"`
	Retained                  int               `json:"retained"`
	Overwritten               uint64            `json:"overwritten"`
	Capacity                  int               `json:"capacity"`
	MatchedRetained           int               `json:"matched_retained"`
	Shown                     int               `json:"shown"`
	Truncated                 bool              `json:"truncated"`
	Filter                    diagnosticFilter  `json:"-"`
	Levels, Subsystems, Codes []string          `json:"-"`
	ExportURL                 string            `json:"-"`
}

func (d *requestDiagnostics) snapshot(f diagnosticFilter) diagnosticView {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := diagnosticView{Entries: make([]diagnosticEntry, 0, min(f.Limit, d.count)), Retained: d.count, Overwritten: d.overwritten, Capacity: diagnosticCapacity, Filter: f, Levels: diagnosticLevels, Subsystems: diagnosticSubsystems, Codes: diagnosticCodes}
	// Count matches only in the existing fixed ring, even after the displayed limit.
	for i := 0; i < d.count; i++ {
		e := d.entries[(d.next-1-i+diagnosticCapacity)%diagnosticCapacity]
		if f.Level != "" && e.Level != f.Level || f.Subsystem != "" && e.Subsystem != f.Subsystem || f.RequestID != "" && e.RequestID != f.RequestID || f.Code != "" && e.Code != f.Code {
			continue
		}
		v.MatchedRetained++
		if len(v.Entries) < f.Limit {
			v.Entries = append(v.Entries, e)
		}
	}
	v.Shown = len(v.Entries)
	v.Truncated = v.Shown < v.MatchedRetained
	return v
}

func (a *App) diagnosticSnapshot(r *http.Request) (diagnosticView, error) {
	f, err := parseDiagnosticFilter(r.URL.Query())
	if err != nil {
		return diagnosticView{}, err
	}
	v := a.diagnostics.snapshot(f)
	params := url.Values{"limit": {strconv.Itoa(f.Limit)}}
	if f.Level != "" {
		params.Set("level", f.Level)
	}
	if f.Subsystem != "" {
		params.Set("subsystem", f.Subsystem)
	}
	if f.RequestID != "" {
		params.Set("request_id", f.RequestID)
	}
	if f.Code != "" {
		params.Set("code", f.Code)
	}
	v.ExportURL = a.routePath("/api/v1/diagnostics/http") + "?" + params.Encode()
	return v, nil
}

func (a *App) handleHTTPDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !u.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	v, err := a.diagnosticSnapshot(r)
	if err != nil {
		http.Error(w, "invalid diagnostic filter", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=mounvix-http-diagnostics.json")
	writeJSON(w, v)
}
