package promsnapshot

import (
	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"math"
	"strings"
	"testing"
)

func TestPromSnapshotKnownZeroAndUnknown(t *testing.T) {
	b, e := Render(Input{Host: diagnosticbundle.Host{State: diagnosticbundle.Available, Current: &diagnosticbundle.HostGauge{MemoryTotalBytes: 100, MemoryAvailableBytes: 100}}, Disk: diagnosticbundle.IO{State: diagnosticbundle.Stale, Current: &diagnosticbundle.IOGauge{ObservedSources: 1, MaxInBytesPerSecond: 5}}, Capacity: diagnosticbundle.Capacity{State: diagnosticbundle.Available, Current: &diagnosticbundle.CapacityGauge{ObservedFilesystems: 1, LowestAvailablePercent: 0}}})
	if e != nil {
		t.Fatal(e)
	}
	s := string(b)
	for _, want := range []string{"mounvix_host_data_known 1\n", "mounvix_host_cpu_usage_ratio 0\n", "mounvix_local_capacity_min_available_ratio 0\n", "mounvix_disk_data_known 0\n", "mounvix_network_data_known 0\n", "# TYPE mounvix_http_requests_total counter\n"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(s, "mounvix_disk_max_individual") || strings.Contains(s, "{") {
		t.Fatal("stale value or label exported")
	}
}
func TestPromSnapshotBoundedAndFinite(t *testing.T) {
	max := uint64(math.MaxUint64)
	in := Input{HTTP: diagnosticbundle.Counts{Requests: max, ClientErrors: max, ServerErrors: max, InBytes: max, OutBytes: max}, Active: max, Host: diagnosticbundle.Host{State: diagnosticbundle.Available, Current: &diagnosticbundle.HostGauge{CPUPercent: 100, MemoryPercent: 100, MemoryTotalBytes: max, LoadAverage: [3]float64{math.MaxFloat64, math.MaxFloat64, math.MaxFloat64}}}, Capacity: diagnosticbundle.Capacity{State: diagnosticbundle.Available, Partial: true, Current: &diagnosticbundle.CapacityGauge{ObservedFilesystems: max, LowestAvailablePercent: 100}}, Disk: diagnosticbundle.IO{State: diagnosticbundle.Available, Current: &diagnosticbundle.IOGauge{ObservedSources: max, MaxInBytesPerSecond: math.MaxFloat64, MaxOutBytesPerSecond: math.MaxFloat64}}, Network: diagnosticbundle.IO{State: diagnosticbundle.Available, Current: &diagnosticbundle.IOGauge{ObservedSources: max, MaxInBytesPerSecond: math.MaxFloat64, MaxOutBytesPerSecond: math.MaxFloat64}}}
	b, e := Render(in)
	if e != nil || len(b) > MaxBytes || !strings.HasSuffix(string(b), "\n") {
		t.Fatalf("bound=%d err=%v", len(b), e)
	}
	t.Logf("maximal numeric fixture %d/%d bytes", len(b), MaxBytes)
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || seen[f[0]] || strings.Contains(line, "{") {
			t.Fatalf("invalid or duplicate sample %q", line)
		}
		seen[f[0]] = true
	}
	in.Network.Current.MaxInBytesPerSecond = math.NaN()
	in.Host.Current.CPUPercent = math.Inf(1)
	b, e = Render(in)
	if e != nil || strings.Contains(string(b), "NaN") || strings.Contains(string(b), "+Inf") || !strings.Contains(string(b), "mounvix_network_data_known 0\n") || !strings.Contains(string(b), "mounvix_host_data_known 0\n") {
		t.Fatal("nonfinite data not omitted")
	}
}
