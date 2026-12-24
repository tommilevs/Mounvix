package app

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/capacityrollup"
	"github.com/tommilevs/Mounvix/server/internal/iorollup"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

const hostCapacityInterval = 1 * time.Minute

type hostCapacityState struct {
	disabled  bool // immutable after App startup; zero value preserves collection
	mu        sync.Mutex
	at        time.Time // completion for existing panel/history
	startedAt time.Time // conservative start for pressure only
	sample    syscapacity.Snapshot
	history   atomic.Pointer[capacityrollup.History]
}

func (h *hostCapacityState) record(at time.Time, s syscapacity.Snapshot) {
	// Completion-only records are not eligible for pressure admission.
	h.recordWindow(time.Time{}, at, s)
}

func (h *hostCapacityState) recordWindow(start, at time.Time, s syscapacity.Snapshot) {
	if h.disabled {
		return
	}
	if len(s.Filesystems) > syscapacity.MaxFilesystems {
		s.Filesystems = s.Filesystems[:syscapacity.MaxFilesystems]
		s.Partial = true
		start = time.Time{} // impossible for the bounded collector
	}
	s.Filesystems = append([]syscapacity.Filesystem(nil), s.Filesystems...)
	h.mu.Lock()
	defer h.mu.Unlock()
	if at.Before(h.at) {
		return
	}
	// A sequential sampler cannot validly duplicate/overlap a completed window.
	if start.IsZero() || at.IsZero() || start.After(at) || !h.at.IsZero() && (at.Equal(h.at) || start.Before(h.at)) {
		start = time.Time{}
	}
	h.at = at
	h.startedAt = start
	h.sample = s
}

// startHostCapacitySampler skips the entire optional worker, including opening
// and persisting capacity history. Other background work is unchanged.
func (a *App) startHostCapacitySampler(ctx context.Context, dataDir string, run func(context.Context, string)) {
	if a.hostMetrics.capacity.disabled {
		return
	}
	a.background.Add(1)
	go func() { defer a.background.Done(); run(ctx, dataDir) }()
}

func (h *hostCapacityState) run(ctx context.Context, dataDir string) {
	if h.disabled {
		return
	}
	history := capacityrollup.Open(filepath.Join(dataDir, "host-capacity-rollup.json"), time.Now())
	h.history.Store(history)
	defer func() { _ = history.Persist(time.Now(), true) }()
	h.runSamplerObserved(ctx, hostCapacityInterval, syscapacity.Read, func(at time.Time, sample syscapacity.Snapshot) {
		history.Record(at, iorollup.CurrentBootID(), sample)
		_ = history.Persist(at, false)
	})
}

// One worker at a time, beginning after the initial interval. Local statfs
// may get stuck in the kernel: App.Close must not wait on a stuck syscall,
// and no further workers are launched until the preceding sample returns.
// The buffered channel permits an in-flight worker to finish after cancellation
// without writing application state or blocking forever.
func (h *hostCapacityState) runSampler(ctx context.Context, interval time.Duration, collect func(context.Context) syscapacity.Snapshot) {
	h.runSamplerObserved(ctx, interval, collect, nil)
}

func (h *hostCapacityState) runSamplerObserved(ctx context.Context, interval time.Duration, collect func(context.Context) syscapacity.Snapshot, observe func(time.Time, syscapacity.Snapshot)) {
	if h.disabled || interval <= 0 || collect == nil {
		return
	}
	for {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		result := make(chan syscapacity.Snapshot, 1)
		startedAt := time.Now() // before dispatch, never at probe completion
		go func() { result <- collect(ctx) }()
		select {
		case <-ctx.Done():
			return
		case sample := <-result:
			if ctx.Err() != nil {
				return
			}
			at := time.Now()
			h.recordWindow(startedAt, at, sample)
			if observe != nil {
				observe(at, sample)
			}
		}
	}
}

type hostCapacityRow struct{ Mount, FS, Total, Used, Free, Available string }
type hostCapacityView struct {
	State, At string
	Partial   bool
	Rows      []hostCapacityRow
}

func capacityGiB(n uint64) string { return fmt.Sprintf("%.2f", float64(n)/(1<<30)) }
func (h *hostCapacityState) snapshot(now time.Time) hostCapacityView {
	if h.disabled {
		return hostCapacityView{State: "host_capacity_disabled"}
	}
	h.mu.Lock()
	at, s := h.at, h.sample
	h.mu.Unlock()
	v := hostCapacityView{State: "host_waiting"}
	if at.IsZero() {
		return v
	}
	v.At = at.UTC().Format(time.RFC3339)
	v.Partial = s.Partial
	if now.Before(at) || now.Sub(at) > 2*hostCapacityInterval {
		v.State = "host_stale"
		return v
	}
	if !s.Available || len(s.Filesystems) == 0 {
		v.State = "host_unavailable"
		return v
	}
	for _, f := range s.Filesystems {
		if f.MountPoint == "" || f.FileSystem == "" || f.TotalBytes == 0 || f.FreeBytes > f.TotalBytes || f.AvailableBytes > f.FreeBytes || f.UsedBytes != f.TotalBytes-f.FreeBytes {
			v.Partial = true
			continue
		}
		v.Rows = append(v.Rows, hostCapacityRow{Mount: f.MountPoint, FS: f.FileSystem, Total: capacityGiB(f.TotalBytes), Used: capacityGiB(f.UsedBytes), Free: capacityGiB(f.FreeBytes), Available: capacityGiB(f.AvailableBytes)})
	}
	if len(v.Rows) == 0 {
		v.State = "host_unavailable"
		return v
	}
	v.State = "host_available"
	return v
}
