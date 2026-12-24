package diagnosticbundle

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestBundleEncodedBoundAndFinite(t *testing.T) {
	max := uint64(math.MaxUint64)
	c := Counts{max, max, max, max, max}
	h := HTTP{Total: c, Active: max}
	for i := range h.Latency {
		h.Latency[i] = max
	}
	for i := range h.History {
		h.History[i] = Minute{true, c}
	}
	s := Snapshot{HTTP: h, Diagnostics: Diagnostics{max, max, max, max, max, max, max}, Host: Host{Available, &HostGauge{100, 100, max, max, [3]float64{math.MaxFloat64, math.MaxFloat64, math.MaxFloat64}}}, Capacity: Capacity{Available, true, &CapacityGauge{max, 100}}, Disk: IO{Available, true, &IOGauge{max, math.MaxFloat64, math.MaxFloat64}}, Network: IO{Available, true, &IOGauge{max, math.MaxFloat64, math.MaxFloat64}}, Checkpoints: Checkpoints{Saved, Failed, Blocked}}
	jobs := JobCounts{max, max, max, max, max, max, max, max, &max}
	s.Jobs = JobDiagnostics{Journal: JobJournal{Available, &JobJournalGauge{max, max, jobs, jobs}}, Manager: JobManager{Available, &JobManagerGauge{true, true, max, max, max}}, RetryCount: &max, TransferBytes: &max}
	b, e := Encode(s)
	if e != nil || len(b) > MaxBytes || !json.Valid(b) {
		t.Fatalf("maximal fixture len=%d err=%v", len(b), e)
	}
	t.Logf("maximal fixture bytes=%d cap=%d", len(b), MaxBytes)
	s.Host.Current.CPUPercent = math.NaN()
	if b, e = Encode(s); e == nil || b != nil {
		t.Fatal("invalid float yielded partial export")
	}
	s.Host.Current = nil
	s.Host.State = State(255)
	if b, e = Encode(s); e == nil || b != nil {
		t.Fatal("invalid state yielded partial export")
	}
}
func TestBundleUnknownIsNull(t *testing.T) {
	b, e := Encode(Snapshot{})
	if e != nil || !strings.Contains(string(b), `"host":{"state":"waiting","current":null}`) || !strings.Contains(string(b), `"schema_version":1`) {
		t.Fatalf("invalid default: %v", e)
	}
}
