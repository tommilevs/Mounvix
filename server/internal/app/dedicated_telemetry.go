package app

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const dedicatedHostCheckpoint = "host-metrics-rollup.json"
const dedicatedHTTPCheckpoint = "http-history-rollup.json"

type telemetryCheckpointIO interface {
	ReadCheckpoint(string) ([]byte, *volumeguard.StateCheckpoint, error)
	CompareReplaceCheckpoint(string, *volumeguard.StateCheckpoint, []byte) (*volumeguard.StateCheckpoint, error)
}

type telemetryCheckpointState struct {
	stamp   *volumeguard.StateCheckpoint
	last    int64
	blocked bool
}

// DedicatedTelemetry persists bounded existing CPU/RAM and HTTP rollup
// schemas via the pinned namespace checkpoint API. It does not sample procfs,
// start workers, modify legacy rollups or admit guarded startup. A trusted
// exclusive provisioner owns one adapter per dedicated namespace lifetime.
type DedicatedTelemetry struct {
	mu     sync.Mutex
	io     telemetryCheckpointIO
	states map[string]telemetryCheckpointState
}

func NewDedicatedTelemetry(ns *volumeguard.StateNamespace) (*DedicatedTelemetry, error) {
	if ns == nil || ns.Verify() != nil {
		return nil, ErrDedicatedState
	}
	return &DedicatedTelemetry{io: ns, states: map[string]telemetryCheckpointState{}}, nil
}

func decodeStrictCheckpoint[T any](b []byte, limit int, day, week string) (T, error) {
	var zero T
	if len(b) == 0 || len(b) > limit {
		return zero, ErrDedicatedState
	}
	// Existing typed fixed arrays discard extra values and zero-fill missing
	// values; reject either before decoding. Also reject repeated fields.
	dec := json.NewDecoder(bytes.NewReader(b))
	t, e := dec.Token()
	if e != nil || t != json.Delim('{') {
		return zero, ErrDedicatedState
	}
	seen := map[string]bool{}
	for dec.More() {
		key, e := dec.Token()
		k, ok := key.(string)
		if e != nil || !ok || seen[k] || len(seen) >= 8 {
			return zero, ErrDedicatedState
		}
		seen[k] = true
		var raw json.RawMessage
		if e = dec.Decode(&raw); e != nil {
			return zero, ErrDedicatedState
		}
		if k == day || k == week {
			var list []json.RawMessage
			if json.Unmarshal(raw, &list) != nil {
				return zero, ErrDedicatedState
			}
			expected := hostDaySlots
			if k == week {
				expected = hostWeekSlots
			}
			if len(list) != expected {
				return zero, ErrDedicatedState
			}
		}
	}
	if _, e = dec.Token(); e != nil || !seen[day] || !seen[week] || len(seen) != 4 {
		return zero, ErrDedicatedState
	}
	if _, e = dec.Token(); e != io.EOF {
		return zero, ErrDedicatedState
	}
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var result T
	if e = dec.Decode(&result); e != nil {
		return zero, ErrDedicatedState
	}
	return result, nil
}
func (d *DedicatedTelemetry) block(name string) error {
	st := d.states[name]
	st.blocked = true
	d.states[name] = st
	return ErrDedicatedState
}
func (d *DedicatedTelemetry) LoadHost(now time.Time) (hostRollupFile, error) {
	if d == nil || d.io == nil {
		return hostRollupFile{}, ErrDedicatedState
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if st := d.states[dedicatedHostCheckpoint]; st.blocked || st.stamp != nil {
		return hostRollupFile{}, ErrDedicatedState
	}
	b, stamp, e := d.io.ReadCheckpoint(dedicatedHostCheckpoint)
	if e != nil || stamp == nil {
		return hostRollupFile{}, d.block(dedicatedHostCheckpoint)
	}
	data, e := decodeStrictCheckpoint[hostRollupFile](b, maxHostRollupFile, "day", "week")
	if e != nil || !validRollupFile(data, now) {
		return hostRollupFile{}, d.block(dedicatedHostCheckpoint)
	}
	d.states[dedicatedHostCheckpoint] = telemetryCheckpointState{stamp: stamp, last: data.LastMinute}
	return data, nil
}
func (d *DedicatedTelemetry) LoadHTTP(now time.Time) (httpHistoryFile, error) {
	if d == nil || d.io == nil {
		return httpHistoryFile{}, ErrDedicatedState
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if st := d.states[dedicatedHTTPCheckpoint]; st.blocked || st.stamp != nil {
		return httpHistoryFile{}, ErrDedicatedState
	}
	b, stamp, e := d.io.ReadCheckpoint(dedicatedHTTPCheckpoint)
	if e != nil || stamp == nil {
		return httpHistoryFile{}, d.block(dedicatedHTTPCheckpoint)
	}
	data, e := decodeStrictCheckpoint[httpHistoryFile](b, httpHistoryLimit, "Day", "Week")
	if e != nil || !validHTTPHistory(data, now) {
		return httpHistoryFile{}, d.block(dedicatedHTTPCheckpoint)
	}
	d.states[dedicatedHTTPCheckpoint] = telemetryCheckpointState{stamp: stamp, last: data.LastMinute}
	return data, nil
}
func (d *DedicatedTelemetry) save(name string, last int64, raw []byte, limit int, force, create bool) error {
	st := d.states[name]
	if st.blocked || len(raw) > limit || (!create && st.stamp == nil) || (create && st.stamp != nil) {
		return ErrDedicatedState
	}
	if !create {
		if last <= st.last {
			return ErrDedicatedState
		}
		if !force && last/15 <= st.last/15 {
			return ErrDedicatedState
		}
	}
	stamp, e := d.io.CompareReplaceCheckpoint(name, st.stamp, raw)
	if e != nil || stamp == nil {
		return d.block(name)
	}
	d.states[name] = telemetryCheckpointState{stamp: stamp, last: last}
	return nil
}

// Initialize explicitly creates a new valid checkpoint only if no file exists.
// Missing/corrupt Load is sticky blocked and cannot silently bootstrap.
func (d *DedicatedTelemetry) InitializeHost(data hostRollupFile, now time.Time) error {
	return d.saveHost(data, now, true, true)
}
func (d *DedicatedTelemetry) InitializeHTTP(data httpHistoryFile, now time.Time) error {
	return d.saveHTTP(data, now, true, true)
}
func (d *DedicatedTelemetry) SaveHost(data hostRollupFile, now time.Time, force bool) error {
	return d.saveHost(data, now, force, false)
}
func (d *DedicatedTelemetry) SaveHTTP(data httpHistoryFile, now time.Time, force bool) error {
	return d.saveHTTP(data, now, force, false)
}
func (d *DedicatedTelemetry) saveHost(data hostRollupFile, now time.Time, force, create bool) error {
	if d == nil || d.io == nil || !validRollupFile(data, now) {
		return ErrDedicatedState
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	b, e := json.Marshal(data)
	if e != nil {
		return ErrDedicatedState
	}
	return d.save(dedicatedHostCheckpoint, data.LastMinute, b, maxHostRollupFile, force, create)
}
func (d *DedicatedTelemetry) saveHTTP(data httpHistoryFile, now time.Time, force, create bool) error {
	if d == nil || d.io == nil || !validHTTPHistory(data, now) {
		return ErrDedicatedState
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	b, e := json.Marshal(data)
	if e != nil {
		return ErrDedicatedState
	}
	return d.save(dedicatedHTTPCheckpoint, data.LastMinute, b, httpHistoryLimit, force, create)
}
