package pressure

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sample(at time.Time) Sample {
	return Sample{At: at, CPU: Percent{30, true}, DiskBusy: Percent{20, true},
		Memory: Capacity{128 << 20, 256 << 20, true}, Disk: Capacity{2 << 30, 8 << 30, true}, WAN: HealthOK, VPN: HealthOK}
}
func fixture(t *testing.T) (*Gate, *time.Time, Config) {
	t.Helper()
	now := time.Unix(100000, 0)
	c := DefaultConfig()
	c.RecoveryFor = 10 * time.Second
	c.MaxAge = 30 * time.Second
	g, err := New(c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return g, &now, c
}
func observe(g *Gate, now *time.Time, fn func(*Sample)) {
	*now = now.Add(5 * time.Second)
	s := sample(*now)
	if fn != nil {
		fn(&s)
	}
	g.Observe(s)
}
func recoverGate(g *Gate, now *time.Time) {
	for i := 0; i < 3; i++ {
		observe(g, now, nil)
	}
}
func expect(t *testing.T, d Decision, allow bool, reason Reason) {
	t.Helper()
	if d.Allowed != allow || d.Reasons&reason != reason {
		t.Fatalf("decision=%+v want allowed=%v reason mask=%v", d, allow, reason)
	}
	if !allow && reason != LeaseClosed && d.RetryAfter <= 0 {
		t.Fatal("no retry delay")
	}
	if allow && d.Reasons != 0 {
		t.Fatal("allowed with reason")
	}
}
func TestUnknownStartupAndRecoveryHysteresis(t *testing.T) {
	g, n, _ := fixture(t)
	expect(t, g.Admission(Requirements{}), false, Stale)
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), false, Recovering)
	if g.Observe(sample(*n)) {
		t.Fatal("duplicate observation accepted")
	}
	if g.Observe(sample(n.Add(-time.Second))) {
		t.Fatal("older observation accepted")
	}
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), false, Recovering)
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), true, 0)
	observe(g, n, func(s *Sample) { s.CPU.Value = 75 })
	expect(t, g.Admission(Requirements{}), true, 0) // between watermarks: retain ready
	observe(g, n, func(s *Sample) { s.CPU.Value = 85 })
	expect(t, g.Admission(Requirements{}), false, CPUHigh)
	observe(g, n, func(s *Sample) { s.CPU.Value = 70 })
	expect(t, g.Admission(Requirements{}), false, Recovering)
	observe(g, n, nil)
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), false, Recovering)
	observe(g, n, func(s *Sample) { s.CPU.Value = 70 }) // interrupted recovery
	observe(g, n, nil)
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), false, Recovering)
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), true, 0)
}
func TestPressureImmediateAndUnknown(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Sample)
		reason Reason
	}{
		{"cpu", func(s *Sample) { s.CPU.Value = 99 }, CPUHigh},
		{"invalid cpu", func(s *Sample) { s.CPU.Value = math.NaN() }, CPUUnknown},
		{"missing cpu", func(s *Sample) { s.CPU.Known = false }, CPUUnknown},
		{"low ram bytes", func(s *Sample) { s.Memory = Capacity{16 << 20, 32 << 20, true} }, MemoryLow},
		{"low ram percent", func(s *Sample) { s.Memory = Capacity{80 << 20, 2 << 30, true} }, MemoryLow},
		{"impossible ram", func(s *Sample) { s.Memory.Available = s.Memory.Total + 1 }, MemoryUnknown},
		{"disk reserve", func(s *Sample) { s.Disk = Capacity{100 << 20, 256 << 20, true} }, DiskLow},
		{"disk reserve percent", func(s *Sample) { s.Disk = Capacity{512 << 20, 16 << 30, true} }, DiskLow},
		{"disk unknown", func(s *Sample) { s.Disk.Known = false }, DiskUnknown},
		{"slow io proxy", func(s *Sample) { s.DiskBusy.Value = 99 }, DiskBusyHigh},
		{"io unknown", func(s *Sample) { s.DiskBusy.Known = false }, DiskBusyUnknown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g, n, _ := fixture(t)
			recoverGate(g, n)
			lease, d := g.TryAcquire(Requirements{})
			expect(t, d, true, 0)
			observe(g, n, tc.change)
			expect(t, lease.Checkpoint(), false, tc.reason)
			expect(t, g.Admission(Requirements{}), false, Occupied|tc.reason)
			lease.Release()
			expect(t, g.Admission(Requirements{}), false, tc.reason)
		})
	}
}
func TestNetworkOnlyGatesNetworkWork(t *testing.T) {
	g, n, _ := fixture(t)
	recoverGate(g, n)
	observe(g, n, func(s *Sample) { s.WAN = HealthUnknown; s.VPN = HealthFailed })
	expect(t, g.Admission(Requirements{}), true, 0)
	expect(t, g.Admission(Requirements{WAN: true}), false, WANUnknown)
	expect(t, g.Admission(Requirements{VPN: true}), false, VPNFailed)
	expect(t, g.Admission(Requirements{WAN: true, VPN: true}), false, WANUnknown|VPNFailed)
	recoverGate(g, n)
	expect(t, g.Admission(Requirements{WAN: true, VPN: true}), true, 0)
}
func TestStaleGapAndClockAnomalies(t *testing.T) {
	g, n, c := fixture(t)
	recoverGate(g, n)
	*n = n.Add(c.MaxAge + time.Second)
	expect(t, g.Admission(Requirements{}), false, Stale)
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), false, Recovering)
	recoverGate(g, n)
	expect(t, g.Admission(Requirements{}), true, 0)
	*n = n.Add(c.MaxAge + time.Second) // lapse without querying gate
	observe(g, n, nil)
	expect(t, g.Admission(Requirements{}), false, Recovering)
	recoverGate(g, n)
	if g.Observe(sample(n.Add(time.Second))) {
		t.Fatal("future observation accepted")
	}
	expect(t, g.Admission(Requirements{}), false, Stale)
	recoverGate(g, n)
	expect(t, g.Admission(Requirements{}), true, 0)
	*n = n.Add(-time.Second)
	expect(t, g.Admission(Requirements{}), false, Stale)
}
func TestManualPauseAndOldLeaseCannotReleaseNew(t *testing.T) {
	g, n, _ := fixture(t)
	recoverGate(g, n)
	l, d := g.TryAcquire(Requirements{})
	expect(t, d, true, 0)
	g.SetPaused(true)
	expect(t, l.Checkpoint(), false, ManualPause)
	expect(t, g.Admission(Requirements{}), false, ManualPause|Occupied)
	l.Release()
	g.SetPaused(false)
	l2, d := g.TryAcquire(Requirements{})
	expect(t, d, true, 0)
	l.Release()
	expect(t, g.Admission(Requirements{}), false, Occupied)
	expect(t, l.Checkpoint(), false, LeaseClosed)
	l2.Release()
	expect(t, g.Admission(Requirements{}), true, 0)
}
func TestConcurrentSingleLease(t *testing.T) {
	g, n, _ := fixture(t)
	recoverGate(g, n)
	var wins atomic.Int32
	leases := make(chan *Lease, 64)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l, d := g.TryAcquire(Requirements{}); d.Allowed {
				wins.Add(1)
				leases <- l
			}
		}()
	}
	wg.Wait()
	close(leases)
	if wins.Load() != 1 {
		t.Fatalf("wins=%d", wins.Load())
	}
	for l := range leases {
		l.Release()
	}
	expect(t, g.Admission(Requirements{}), true, 0)
}
func TestMinimumRecoveryTimeAndRetryBound(t *testing.T) {
	now := time.Unix(1000, 0)
	c := DefaultConfig()
	g, err := New(c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		now = now.Add(time.Second)
		g.Observe(sample(now))
	}
	expect(t, g.Admission(Requirements{}), false, Recovering)
	now = now.Add(30 * time.Second)
	g.Observe(sample(now))
	expect(t, g.Admission(Requirements{}), true, 0)
	for attempt := uint(0); attempt < 64; attempt++ {
		d := g.RetryDelay(attempt, 1234)
		if d < c.RetryBase*3/4 || d > c.RetryMax {
			t.Fatalf("retry=%v", d)
		}
		if d != g.RetryDelay(attempt, 1234) {
			t.Fatal("non-deterministic jitter")
		}
	}
	if d := g.RetryDelay(^uint(0), 100); d < c.RetryMax*3/4 || d > c.RetryMax {
		t.Fatalf("overflow retry=%v", d)
	}
}
func TestInvalidConfig(t *testing.T) {
	for _, mutate := range []func(*Config){func(c *Config) { c.CPU.Resume = c.CPU.Stop }, func(c *Config) { c.Memory.ResumeBytes = c.Memory.StopBytes }, func(c *Config) { c.RecoverySamples = 0 }, func(c *Config) { c.MaxAge = 0 }, func(c *Config) { c.RetryMax = 0 }} {
		c := DefaultConfig()
		mutate(&c)
		if _, err := New(c, time.Now); err == nil {
			t.Fatal("unsafe config accepted")
		}
	}
	if _, err := New(DefaultConfig(), nil); err == nil {
		t.Fatal("nil clock accepted")
	}
}
