package iorollup

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/sysio"
)

const boot1 = "12345678-1234-1234-1234-123456789abc"
const boot2 = "12345678-1234-1234-1234-123456789abd"

func atMinute(n int64) time.Time { return time.Unix(n*60, 0) }
func counters(name, id string, in, out uint64) sysio.IOCounterSet {
	return sysio.IOCounterSet{Available: true, Counters: map[string]sysio.IOCounter{name: {Identity: id, InBytes: in, OutBytes: out}}}
}
func sample(in uint64) sysio.IOSnapshot {
	return sysio.IOSnapshot{Disk: counters("sda", "8:0", in, in*2), Network: counters("eth0", "eth0", in*3, in*4)}
}
func ids() map[string]string { return map[string]string{"eth0": "ifindex:2"} }
func observe(h *History, minute int64, in uint64) {
	h.Record(atMinute(minute), boot1, sample(in), ids())
}
func countAvailable(ps []Point) (n, samples int) {
	for _, p := range ps {
		if p.Available {
			n++
			samples += p.Samples
		}
	}
	return
}
func onlyDisk(t *testing.T, h *History) []SeriesInfo {
	t.Helper()
	var out []SeriesInfo
	for _, s := range h.Series() {
		if s.Kind == Disk {
			out = append(out, s)
		}
	}
	return out
}
func near(a, b float64) bool { return math.Abs(a-b) < 0.000001 }

func TestWeightedObservedRatesAndIndependentSeries(t *testing.T) {
	h := &History{}
	start := atMinute(1000).Add(10 * time.Second)
	h.Record(start, boot1, sample(100), ids())
	h.Record(start.Add(50*time.Second), boot1, sample(1100), ids())
	h.Record(start.Add(120*time.Second), boot1, sample(6700), ids())
	if len(h.Series()) != 2 {
		t.Fatal("missing independent disk/network")
	}
	for _, s := range h.Series() {
		day := h.Points(s.Generation, Day, start.Add(120*time.Second))
		week := h.Points(s.Generation, Week, start.Add(120*time.Second))
		if len(day) != DaySlots || len(week) != WeekSlots {
			t.Fatal("incorrect fixed slots")
		}
		// 1000 bytes/50s + 5600 bytes/70s = 55 bytes/s weighted.
		if n, samples := countAvailable(day); n != 1 || samples != 2 {
			t.Fatal("bucket count")
		}
		p := day[len(day)-1]
		scale := 1.0
		if s.Kind == Network {
			scale = 3
		}
		if !p.Available || p.ObservedSeconds != 120 || !near(p.InBytesPerSec, 55*scale) {
			t.Fatalf("bad rate %+v %+v", s, p)
		}
		if day[len(day)-2].Available {
			t.Fatal("missing sample inferred as present")
		}
	}
}

func TestDuplicateMinuteResetRetiresGeneration(t *testing.T) {
	h := &History{}
	observe(h, 1000, 100)
	observe(h, 1001, 200)
	observe(h, 1001, 200) // exact duplicate, no second count
	h.Record(atMinute(1001).Add(10*time.Second), boot1, sample(500), ids())
	h.Record(atMinute(1001).Add(20*time.Second), boot1, sample(300), ids()) // reset still above original baseline
	observe(h, 1002, 400)
	observe(h, 1003, 500)
	list := onlyDisk(t, h)
	if len(list) != 2 || list[0].Active || !list[1].Active || list[0].Generation == list[1].Generation {
		t.Fatalf("generation mixed: %+v", list)
	}
	for _, s := range list {
		if n, k := countAvailable(h.Points(s.Generation, Day, atMinute(1003))); n != 1 || k != 1 {
			t.Fatal("duplicate count or reset mixed")
		}
	}
}
func TestObservedMissingGapBootAndIdentityNeverMix(t *testing.T) {
	h := &History{}
	observe(h, 1000, 100)
	observe(h, 1001, 200)
	// explicit missing; no old baseline across reappearance.
	h.Record(atMinute(1002), boot1, sysio.IOSnapshot{}, nil)
	observe(h, 1003, 800)
	observe(h, 1004, 900)
	// missing minute even without an explicit failed observation.
	observe(h, 1006, 1000)
	observe(h, 1007, 1100)
	h.Record(atMinute(1008), boot2, sample(10), ids())
	h.Record(atMinute(1009), boot2, sample(20), ids())
	changed := sample(30)
	changed.Disk = counters("sda", "8:16", 30, 60)
	h.Record(atMinute(1010), boot2, changed, map[string]string{"eth0": "ifindex:3"})
	changed = sample(40)
	changed.Disk = counters("sda", "8:16", 40, 80)
	h.Record(atMinute(1011), boot2, changed, map[string]string{"eth0": "ifindex:3"})
	h.Record(atMinute(1012), "", sample(999), ids())
	list := onlyDisk(t, h)
	if len(list) != 5 {
		t.Fatalf("expected five generations, got %+v", list)
	}
	for i, s := range list {
		if i < 3 && s.BootID != boot1 || i >= 3 && s.BootID != boot2 || s.Active {
			t.Fatalf("identity not separated %+v", s)
		}
		if n, k := countAvailable(h.Points(s.Generation, Week, atMinute(1012))); n != 1 || k != 1 {
			t.Fatalf("generations merged: %+v", s)
		}
	}
}
func TestNetworkNeedsObservedIdentity(t *testing.T) {
	h := &History{}
	h.Record(atMinute(1000), boot1, sample(100), nil)
	h.Record(atMinute(1001), boot1, sample(200), nil)
	if len(h.Series()) != 1 || h.Series()[0].Kind != Disk {
		t.Fatal("name-only network accepted")
	}
	got := StableNetworkIDs(map[string]string{"eth0": "ifindex:1", "eth1": "ifindex:2", "eth2": "ifindex:2", "eth3": "ifindex:4"}, map[string]string{"eth0": "ifindex:1", "eth1": "ifindex:2", "eth2": "ifindex:2", "eth3": "ifindex:5"})
	if len(got) != 1 || got["eth0"] != "ifindex:1" {
		t.Fatalf("unstable IDs accepted: %+v", got)
	}
}
func TestBoundedSeriesAndEviction(t *testing.T) {
	h := &History{}
	build := func(prefix string, v uint64) (sysio.IOSnapshot, map[string]string) {
		s := sysio.IOSnapshot{Disk: sysio.IOCounterSet{Available: true, Counters: map[string]sysio.IOCounter{}}, Network: sysio.IOCounterSet{Available: true, Counters: map[string]sysio.IOCounter{}}}
		ids := map[string]string{}
		for i := 0; i < 20; i++ {
			name := fmt.Sprintf("%s%02d", prefix, i)
			s.Disk.Counters[name] = sysio.IOCounter{Identity: fmt.Sprintf("8:%d", i), InBytes: v, OutBytes: v}
			s.Network.Counters[name] = sysio.IOCounter{Identity: name, InBytes: v, OutBytes: v}
			ids[name] = fmt.Sprintf("ifindex:%d", i+1)
		}
		return s, ids
	}
	for i := 0; i < 4; i++ {
		prefix := "old"
		if i >= 2 {
			prefix = "new"
		}
		s, ids := build(prefix, uint64(i)*100)
		h.Record(atMinute(1000+int64(i)), boot1, s, ids)
	}
	series := h.Series()
	if len(series) != MaxSeries || len(h.active) > MaxSeries {
		t.Fatal("series/baseline bound exceeded")
	}
	for _, s := range series {
		if s.Name[:3] != "new" || !s.Active {
			t.Fatalf("inactive generation retained instead of active replacement: %+v", s)
		}
		later := atMinute(1003 + 7*24*60 + 120)
		if n, _ := countAvailable(h.Points(s.Generation, Week, later)); n != 0 {
			t.Fatal("expired ring slot visible")
		}
	}
}
func TestKernelIdentityBounds(t *testing.T) {
	if b := CurrentBootID(); b != "" && !validBoot(b) {
		t.Fatal("invalid boot id")
	}
	net := NetworkIDs()
	if len(net) > MaxInputCounters {
		t.Fatal("network ID limit")
	}
	for name, id := range net {
		if !validName(name) || !validIdentity(Network, id) {
			t.Fatal("invalid network identity")
		}
	}
}
