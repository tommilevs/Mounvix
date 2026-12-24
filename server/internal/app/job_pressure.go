package app

import (
	"context"
	"errors"
	"hash/fnv"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/plugins"
	"github.com/tommilevs/Mounvix/server/internal/pressure"
	"github.com/tommilevs/Mounvix/server/internal/pressureobs"
	"github.com/tommilevs/Mounvix/server/internal/sysbusy"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

// Opt-in foundation only. App.New and routing remain unchanged until real
// verified scope/mount collectors and policy are wired. Existing generic
// plugin, rclone, package payloads cannot safely be classified by kind alone.
const maxPressureScopes = 100
const maxPressureRules = 32

type jobPressureKey struct{ Kind, PluginID, JobID, Operation string }
type jobPressureRule struct {
	Job     jobPressureKey
	Network pressure.Requirements
}
type jobPressureConfig struct {
	Enabled bool
	// Durable, independently verified authorized volume identity (not mount ID,
	// path or inferred device). The mount ref is supplied by each live observation.
	VolumeID     string
	Gate         pressure.Config
	Observations pressureobs.Policy
	ScopeMaxAge  time.Duration
	Rules        []jobPressureRule
}
type jobPressureScope struct {
	RunID      string
	Job        jobPressureKey
	VolumeID   string
	Mount      sysbusy.MountRef
	ObservedAt time.Time
	// A trusted producer must independently validate the *actual durable job*
	// payload and executor scope, including all reads/writes and route policy.
	// It must guarantee target binding while the job runs. Never infer this
	// from safe JobRecord alone, from client fields or from a plugin's claim.
	Verified, AllIOOnTarget, RouteVerified bool
	Network                                pressure.Requirements
}
type jobPressure struct {
	mu                    sync.Mutex
	enabled               bool
	now                   func() time.Time
	cfg                   jobPressureConfig
	gate                  *pressure.Gate
	rules                 map[jobPressureKey]pressure.Requirements
	scopes                map[string]jobPressureScope
	mount                 sysbusy.MountRef
	localValid            bool
	report                pressureobs.Report
	lastCycle, mountEpoch time.Time
}

func pressureToken(s string, max int) bool {
	if len(s) == 0 || len(s) > max || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
func supportedPressureKey(k jobPressureKey) bool {
	if !pressureToken(k.JobID, 128) {
		return false
	}
	switch k.Kind {
	case "plugin":
		return pressureToken(k.PluginID, 128) && (k.Operation == "run" || k.Operation == "scheduled")
	case "rclone":
		return k.PluginID == "" && k.JobID == "rclone.sync" && k.Operation == "sync"
	case "package":
		return pressureToken(k.PluginID, 128) && k.JobID == k.PluginID && (k.Operation == "install" || k.Operation == "update" || k.Operation == "remove")
	}
	return false
}
func pressureKey(r plugins.JobRecord) jobPressureKey {
	return jobPressureKey{r.Kind, r.PluginID, r.JobID, r.Operation}
}
func newJobPressure(c jobPressureConfig, now func() time.Time) (*jobPressure, error) {
	if !c.Enabled {
		return &jobPressure{}, nil
	}
	if now == nil || !pressureToken(c.VolumeID, 128) || c.ScopeMaxAge <= 0 || c.ScopeMaxAge > 2*time.Minute || len(c.Rules) == 0 || len(c.Rules) > maxPressureRules {
		return nil, errors.New("invalid guarded job pressure configuration")
	}
	// Validate real observation and gate policy up front; never silently enable
	// a broken policy or guess WAN/VPN requirements for unknown jobs.
	if _, _, e := pressureobs.Build(time.Unix(1, 0), c.Observations, pressureobs.Input{}); e != nil {
		return nil, e
	}
	gate, e := pressure.New(c.Gate, now)
	if e != nil {
		return nil, e
	}
	rules := make(map[jobPressureKey]pressure.Requirements, len(c.Rules))
	for _, r := range c.Rules {
		if !supportedPressureKey(r.Job) || r.Network.VPN && !r.Network.WAN {
			return nil, errors.New("invalid guarded job identity or network policy")
		}
		if _, ok := rules[r.Job]; ok {
			return nil, errors.New("duplicate guarded job identity")
		}
		rules[r.Job] = r.Network
	}
	c.Rules = nil
	return &jobPressure{enabled: true, now: now, cfg: c, gate: gate, rules: rules, scopes: make(map[string]jobPressureScope, maxPressureScopes)}, nil
}

// Default uses the original store constructor. Guarded mode must choose
// retaining-pending on every process start before constructing JobManager.
func (p *jobPressure) openStore(dataDir string) (*plugins.JobStore, error) {
	if p != nil && p.enabled {
		return plugins.NewJobStoreRetainingPending(dataDir)
	}
	return plugins.NewJobStore(dataDir)
}
func (p *jobPressure) install(m *plugins.JobManager) error {
	if p == nil || !p.enabled {
		return nil
	}
	if m == nil {
		return errors.New("job manager is required")
	}
	return m.SetAdmissionHook(p.admit)
}

// Read only the newest cached host observation, including a failed sample.
// Never search backwards for the last healthy value or refresh its timestamp.
func (m *hostMetrics) latestPressureHost() pressureobs.CPUAndMemory {
	if m == nil {
		return pressureobs.CPUAndMemory{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var best hostMetricMinute
	for _, slot := range m.minutes {
		if slot.recorded && (!best.recorded || slot.minute > best.minute) {
			best = slot
		}
	}
	if !best.recorded || !best.valid {
		return pressureobs.CPUAndMemory{}
	}
	return pressureobs.CPUAndMemory{Snapshot: best.sample, Collected: true}
}

// latestPressureCapacity reads only the latest bounded source window. It
// never renews its timestamp or infers authorized volume identity from rows.
// Build checks freshness, coherent timing and independently verified target.
func (h *hostCapacityState) latestPressureCapacity(now time.Time) pressureobs.CapacityObservation {
	if h == nil || h.disabled || now.IsZero() {
		return pressureobs.CapacityObservation{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.startedAt.IsZero() || h.at.IsZero() || h.startedAt.After(h.at) || h.at.After(now) ||
		!h.sample.Available || len(h.sample.Filesystems) == 0 || len(h.sample.Filesystems) > syscapacity.MaxFilesystems {
		return pressureobs.CapacityObservation{}
	}
	s := h.sample
	s.Filesystems = append([]syscapacity.Filesystem(nil), s.Filesystems...)
	return pressureobs.CapacityObservation{Snapshot: s, ObservedAt: h.startedAt}
}

// ObserveCached accepts a coherent independent cached pressureobs input.
// The existing panel IO throughput cache cannot prove disk-busy utilization;
// sysbusy snapshots and verified exact mount must be supplied by a bounded
// passive collector. Panel capacity completion timestamp is NOT a capacity
// observation start time. Never use cached throughput or infer WAN/VPN health.
func (p *jobPressure) observeCached(m *hostMetrics, volumeID string, in pressureobs.Input) (pressureobs.Report, error) {
	if p == nil || !p.enabled {
		return pressureobs.Report{}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	in.Host = m.latestPressureHost()
	return p.observeLocked(now, volumeID, in)
}

// observeCachedResources explicitly sources host and capacity from existing
// collectors. No caller override or fresh I/O. Target, disk busy and passive
// health still need independent observations; this is not workload authority
// and is not installed by App.New.
func (p *jobPressure) observeCachedResources(m *hostMetrics, volumeID string, in pressureobs.Input) (pressureobs.Report, error) {
	if p == nil || !p.enabled {
		return pressureobs.Report{}, nil
	}
	// Serialize acquisition with all other gate observations. The cache
	// mutexes protect only fixed in-memory values; collectors never acquire
	// p.mu and hold no disk/network work under their cache locks.
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	in.Capacity = pressureobs.CapacityObservation{}
	if m != nil {
		in.Capacity = m.capacity.latestPressureCapacity(now)
	}
	in.Host = m.latestPressureHost()
	return p.observeLocked(now, volumeID, in)
}

func (p *jobPressure) observe(volumeID string, in pressureobs.Input) (pressureobs.Report, error) {
	if p == nil || !p.enabled {
		return pressureobs.Report{}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.observeLocked(p.now(), volumeID, in)
}

// observeLocked applies an observation while p.mu is held. Cached callers
// hold the same lock from before acquisition through publication.
func (p *jobPressure) observeLocked(now time.Time, volumeID string, in pressureobs.Input) (pressureobs.Report, error) {
	// Identity disagreement or missing verification immediately blocks the
	// local gate. Health observations are still independent and timestamped.
	if volumeID != p.cfg.VolumeID {
		in.Target = pressureobs.Target{}
	}
	sample, report, e := pressureobs.Build(now, p.cfg.Observations, in)
	accepted := p.gate.Observe(sample)
	p.report = report
	oldMount := p.mount
	p.mount = sysbusy.MountRef{}
	p.localValid = false
	if accepted && e == nil && report.Local == pressureobs.Valid && report.Target == pressureobs.Valid {
		p.mount = in.Target.Mount
		p.localValid = true
		if p.mount != oldMount {
			p.mountEpoch = now
		}
	}
	if now.IsZero() || !now.After(p.lastCycle) {
		p.localValid = false
		p.mount = sysbusy.MountRef{}
		p.gate.Observe(pressure.Sample{})
		return report, errors.New("nonadvancing pressure assembly clock")
	}
	p.lastCycle = now
	if !accepted && e == nil {
		return report, errors.New("pressure observation rejected")
	}
	return report, e
}
func (p *jobPressure) scopeFresh(s jobPressureScope, now time.Time) bool {
	return !now.IsZero() && !s.ObservedAt.IsZero() && !s.ObservedAt.After(now) && now.Sub(s.ObservedAt) <= p.cfg.ScopeMaxAge
}

// Publish only a trusted independently verified cached per-run scope.
// Invalid/failed replacement revokes earlier authorization for that run.
// No durable payload, path contents or secrets retained. All state bounded
// by JobManager's queue capacity; excess records fail closed, never evict live.
func (p *jobPressure) recordScope(s jobPressureScope) error {
	if p == nil || !p.enabled {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !pressureToken(s.RunID, 128) {
		return errors.New("invalid job scope identity")
	}
	now := p.now()
	req, ok := p.rules[s.Job]
	if !ok || !s.Verified || !s.AllIOOnTarget || !s.RouteVerified || s.VolumeID != p.cfg.VolumeID || s.Mount.MountID == 0 || len(s.Mount.MountPoint) > 4096 || len(s.Mount.Device) > 32 || len(s.Mount.FileSystem) > 32 || req != s.Network || !p.scopeFresh(s, now) {
		p.revokeScope(s.RunID, now)
		return errors.New("unverified guarded job scope")
	}
	if prev, ok := p.scopes[s.RunID]; ok {
		if !s.ObservedAt.After(prev.ObservedAt) {
			if s != prev {
				p.revokeScope(s.RunID, now)
				return errors.New("conflicting or older guarded job scope")
			}
			return nil
		}
	}
	for id, prev := range p.scopes {
		if !p.scopeFresh(prev, now) {
			delete(p.scopes, id)
		}
	}
	if _, exists := p.scopes[s.RunID]; !exists && len(p.scopes) >= maxPressureScopes {
		return errors.New("guarded scope cache full")
	}
	p.scopes[s.RunID] = s
	return nil
}

// Keep a bounded revocation watermark, so a replay cannot revive a scope
// before its original observation would become stale.
func (p *jobPressure) revokeScope(id string, now time.Time) {
	if old, ok := p.scopes[id]; ok {
		if old.ObservedAt.After(now) {
			now = old.ObservedAt
		}
		p.scopes[id] = jobPressureScope{RunID: id, ObservedAt: now}
	}
}
func (p *jobPressure) forget(runID string) {
	if p == nil || !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.scopes, runID)
}
func (p *jobPressure) setPaused(paused bool) {
	if p == nil || !p.enabled {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gate.SetPaused(paused)
}
func (p *jobPressure) admit(ctx context.Context, r plugins.JobRecord, attempt uint) (plugins.JobAdmissionLease, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := fnv.New64a()
	_, _ = h.Write([]byte(r.RunID))
	delay := p.gate.RetryDelay(attempt, h.Sum64())
	if ctx.Err() != nil || !p.localValid {
		return nil, delay
	}
	now := p.now()
	s, ok := p.scopes[r.RunID]
	key := pressureKey(r)
	req, allowed := p.rules[key]
	if !ok || !allowed || !s.Verified || !s.AllIOOnTarget || !s.RouteVerified || s.ObservedAt.Before(p.mountEpoch) || s.Job != key || s.Mount != p.mount || s.VolumeID != p.cfg.VolumeID || s.Network != req || !p.scopeFresh(s, now) || now.Before(p.lastCycle) {
		return nil, delay
	}
	// No generic lightweight bypass: every currently supported executor can
	// run native code or touch another volume. Only explicitly verified heavy
	// scopes acquire the shared lease. The manager owns it until return and
	// terminal-state handling; pressure never kills active jobs.
	lease, decision := p.gate.TryAcquire(req)
	if !decision.Allowed {
		return nil, delay
	}
	if ctx.Err() != nil {
		lease.Release()
		return nil, delay
	}
	return lease, 0
}

// Diagnostic status is fixed codes and counts only, no target IDs, paths,
// job name, user content or raw observations.
type jobPressureStatus struct {
	Enabled    bool
	Reason     pressure.Reason
	Report     pressureobs.Report
	ScopeCount int
}

func (p *jobPressure) status() jobPressureStatus {
	if p == nil || !p.enabled {
		return jobPressureStatus{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.gate.Admission(pressure.Requirements{})
	reason := d.Reasons
	if !p.localValid {
		reason |= pressure.Stale
	}
	return jobPressureStatus{true, reason, p.report, len(p.scopes)}
}
