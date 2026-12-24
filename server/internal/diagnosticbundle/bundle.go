// Package diagnosticbundle defines the public, bounded support export. Its
// schema deliberately has no arbitrary strings, maps, file contents or names.
// It cannot serialize a request identity, mount name, address or credential.
package diagnosticbundle

import (
	"encoding/json"
	"errors"
	"fmt"
)

const MaxBytes = 32 * 1024
const Minutes = 60
const SchemaVersion = 1

type State uint8

const (
	Waiting State = iota
	Available
	Stale
	Unavailable
	Saved
	Failed
	Blocked
	Busy
)

func (s State) MarshalJSON() ([]byte, error) {
	switch s {
	case Waiting:
		return []byte(`"waiting"`), nil
	case Available:
		return []byte(`"available"`), nil
	case Stale:
		return []byte(`"stale"`), nil
	case Unavailable:
		return []byte(`"unavailable"`), nil
	case Saved:
		return []byte(`"saved"`), nil
	case Failed:
		return []byte(`"failed"`), nil
	case Blocked:
		return []byte(`"blocked"`), nil
	case Busy:
		return []byte(`"busy"`), nil
	default:
		return nil, errors.New("invalid diagnostic state")
	}
}

type Counts struct {
	Requests     uint64 `json:"requests"`
	ClientErrors uint64 `json:"client_errors"`
	ServerErrors uint64 `json:"server_errors"`
	InBytes      uint64 `json:"in_bytes"`
	OutBytes     uint64 `json:"out_bytes"`
}

// Minute bins are ordered oldest to newest, relative to export time; a false
// observed flag indicates no recorded request completion in that bin. No
// timestamp, identity or unobserved values are reconstructed.
type Minute struct {
	Observed bool `json:"observed"`
	Counts
}
type HTTP struct {
	Total   Counts          `json:"total_since_start"`
	Active  uint64          `json:"active_requests"`
	Latency [14]uint64      `json:"latency_bucket_counts"`
	History [Minutes]Minute `json:"last_60_minutes"`
}
type Diagnostics struct {
	Retained    uint64 `json:"retained"`
	Overwritten uint64 `json:"overwritten"`
	HTTP4xx     uint64 `json:"http_4xx"`
	HTTP5xx     uint64 `json:"http_5xx"`
	Slow        uint64 `json:"slow_request"`
	Mutation    uint64 `json:"mutation"`
	Other       uint64 `json:"other"`
}
type Host struct {
	State   State      `json:"state"`
	Current *HostGauge `json:"current"`
}
type HostGauge struct {
	CPUPercent           float64    `json:"cpu_percent"`
	MemoryPercent        float64    `json:"memory_used_percent"`
	MemoryTotalBytes     uint64     `json:"memory_total_bytes"`
	MemoryAvailableBytes uint64     `json:"memory_available_bytes"`
	LoadAverage          [3]float64 `json:"load_average"`
}
type Capacity struct {
	State   State          `json:"state"`
	Partial bool           `json:"partial"`
	Current *CapacityGauge `json:"current"`
}
type CapacityGauge struct {
	ObservedFilesystems    uint64  `json:"observed_filesystems"`
	LowestAvailablePercent float64 `json:"lowest_available_percent"`
}
type IO struct {
	State   State    `json:"state"`
	Partial bool     `json:"partial"`
	Current *IOGauge `json:"current"`
}
type IOGauge struct {
	ObservedSources uint64 `json:"observed_sources"`
	// Each maximum is over individual logical devices/interfaces, not a sum.
	MaxInBytesPerSecond  float64 `json:"max_individual_in_bytes_per_second"`
	MaxOutBytesPerSecond float64 `json:"max_individual_out_bytes_per_second"`
}
type Checkpoints struct {
	Host     State `json:"host"`
	IO       State `json:"io"`
	Capacity State `json:"capacity"`
}
type Snapshot struct {
	Jobs        JobDiagnostics `json:"job_diagnostics"`
	HTTP        HTTP           `json:"http"`
	Diagnostics Diagnostics    `json:"diagnostic_code_counts"`
	Host        Host           `json:"host"`
	Capacity    Capacity       `json:"local_capacity"`
	Disk        IO             `json:"disk_io"`
	Network     IO             `json:"network_io"`
	Checkpoints Checkpoints    `json:"checkpoint_state"`
}

// Encode completes entirely before the HTTP response is started. Fixed
// cardinality bounds allocations even before the explicit max-size check.
func Encode(s Snapshot) ([]byte, error) {
	payload := struct {
		Schema          int        `json:"schema_version"`
		LatencyBoundsMS [13]uint64 `json:"latency_upper_bounds_ms"`
		Snapshot
	}{Schema: SchemaVersion, LatencyBoundsMS: [13]uint64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000}, Snapshot: s}
	b, e := json.Marshal(payload)
	if e != nil {
		return nil, fmt.Errorf("cannot encode sanitized bundle: %w", e)
	}
	if len(b) > MaxBytes {
		return nil, errors.New("sanitized bundle too large")
	}
	return b, nil
}
