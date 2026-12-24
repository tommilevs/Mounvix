package capacityrollup

import (
	"fmt"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

const boot1 = "12345678-1234-1234-1234-123456789abc"
const boot2 = "12345678-1234-1234-1234-123456789abd"

func at(n int64) time.Time { return time.Unix(n*60, 0) }
func gauge(id uint64, device, point string, total, free, available uint64) syscapacity.Filesystem {
	return syscapacity.Filesystem{MountID: id, Device: device, MountPoint: point, FileSystem: "ext4",
		TotalBytes: total, UsedBytes: total - free, FreeBytes: free, AvailableBytes: available}
}
func sample(rows ...syscapacity.Filesystem) syscapacity.Snapshot {
	return syscapacity.Snapshot{Available: true, Filesystems: rows}
}
func one(free, avail uint64) syscapacity.Snapshot {
	return sample(gauge(7, "8:2", "/tmp/mnt/test", 100, free, avail))
}
func rec(h *History, minute int64, free, avail uint64) { h.Record(at(minute), boot1, one(free, avail)) }
func available(ps []Point) (n, samples int) {
	for _, p := range ps {
		if p.Available {
			n++
			samples += p.Samples
		}
	}
	return
}

func TestLastGaugeMinAvailableAndGaps(t *testing.T) {
	h := &History{}
	rec(h, 1000, 60, 40)
	rec(h, 1001, 30, 0)
	rec(h, 1002, 50, 20)
	list := h.Series()
	if len(list) != 1 || !list[0].Active {
		t.Fatal("mount series missing")
	}
	for _, window := range []Window{Day, Week} {
		ps := h.Points(list[0].Generation, window, at(1002))
		n := DaySlots
		if window == Week {
			n = WeekSlots
		}
		if len(ps) != n || ps[n-2].Available {
			t.Fatal("fixed slots/unknown gap")
		}
		p := ps[n-1]
		if !p.Available || p.Samples != 3 || p.ObservedAt != at(1002).UTC() || p.TotalBytes != 100 || p.FreeBytes != 50 || p.AvailableBytes != 20 || p.MinAvailableBytes != 0 {
			t.Fatalf("last/min gauge=%+v", p)
		}
	}
	// Genuine observed full disk is distinct from absence.
	rec(h, 1003, 5, 0)
	p := h.Points(list[0].Generation, Day, at(1003))[DaySlots-1]
	if !p.Available || p.AvailableBytes != 0 || p.Samples != 4 {
		t.Fatal("valid zero unavailable")
	}
	h.Record(at(1005), boot1, syscapacity.Snapshot{})
	ps := h.Points(list[0].Generation, Day, at(1020))
	if ps[len(ps)-1].Available {
		t.Fatal("missing bucket inferred zero")
	}
}

func TestDuplicateMissingGapBootMountChangeSeparate(t *testing.T) {
	h := &History{}
	rec(h, 1000, 60, 40)
	rec(h, 1001, 50, 30)
	rec(h, 1001, 10, 5) // duplicate does not replace last or min
	s := h.Series()[0]
	p := h.Points(s.Generation, Day, at(1001))[DaySlots-1]
	if p.Samples != 2 || p.AvailableBytes != 30 || p.MinAvailableBytes != 30 {
		t.Fatal("duplicate contributed")
	}
	h.Record(at(1001).Add(10*time.Second), boot1, syscapacity.Snapshot{Available: true, Partial: true})
	rec(h, 1002, 40, 20) // observed disappearance/reappearance, even same minute as prior accepted sample
	rec(h, 1004, 30, 10) // missed minute
	h.Record(at(1005), boot2, one(20, 5))
	h.Record(at(1006), boot2, sample(gauge(8, "8:2", "/tmp/mnt/test", 100, 10, 0)))
	h.Record(at(1007), boot2, sample(gauge(8, "8:3", "/tmp/mnt/test", 100, 20, 10)))
	h.Record(at(1008), boot2, sample(gauge(8, "8:3", "/tmp/mnt/other", 100, 40, 30)))
	h.Record(at(1009), "", one(60, 40))
	list := h.Series()
	if len(list) != 7 {
		t.Fatalf("expected 7 distinct generations: %+v", list)
	}
	for _, s := range list {
		if s.Active {
			t.Fatal("unknown boot left active continuity")
		}
	}
	for _, s := range list {
		_, n := available(h.Points(s.Generation, Week, at(1009)))
		want := 1
		if s.Generation == 1 {
			want = 2
		}
		if n != want {
			t.Fatalf("mixed generations: %+v samples=%d", s, n)
		}
	}
}

func TestAmbiguousInvalidAndPartialRows(t *testing.T) {
	h := &History{}
	a := gauge(1, "8:1", "/a", 100, 60, 40)
	b := gauge(2, "8:2", "/b", 100, 60, 40)
	h.Record(at(1000), boot1, sample(a, b))
	// duplicate mount ID, same mountpoint and same device alias each rejected.
	b2 := b
	b2.MountID = 1
	b2.MountPoint = "/different"
	c := gauge(3, "8:3", "/c", 100, 60, 40)
	c2 := gauge(4, "8:4", "/c", 100, 60, 40)
	d := gauge(5, "8:5", "/d", 100, 60, 40)
	d2 := gauge(6, "8:5", "/alias", 100, 60, 40)
	bad := gauge(7, "8:7", "/bad", 100, 60, 70)
	remote := gauge(8, "0:9", "/remote", 100, 50, 40)
	remote.FileSystem = "nfs"
	valid := gauge(9, "8:9", "/ok", 100, 40, 20)
	rows := sample(a, b2, c, c2, d, d2, bad, remote, valid)
	rows.Partial = true
	h.Record(at(1001), boot1, rows)
	list := h.Series()
	if len(list) != 3 {
		t.Fatalf("ambiguous rows admitted: %+v", list)
	}
	for _, s := range list {
		if s.Active != (s.MountPoint == "/ok") {
			t.Fatalf("omitted mount active: %+v", s)
		}
	}
	// unsupported path/ambiguous ID with malformed row remains unknown.
	malformed := valid
	malformed.MountPoint = string(make([]byte, MaxMountPointBytes+1))
	h.Record(at(1002), boot1, sample(valid, malformed))
	for _, s := range h.Series() {
		if s.Active {
			t.Fatal("malformed duplicate accepted")
		}
	}
}

func TestSeriesCapEvictionAndExpiredRing(t *testing.T) {
	h := &History{}
	build := func(prefix string, start uint64) syscapacity.Snapshot {
		rows := make([]syscapacity.Filesystem, 0, MaxSeries)
		for i := 0; i < MaxSeries; i++ {
			rows = append(rows, gauge(start+uint64(i), fmt.Sprintf("8:%d", start+uint64(i)), fmt.Sprintf("/%s%02d", prefix, i), 100, 60, 40))
		}
		return sample(rows...)
	}
	h.Record(at(1000), boot1, build("old", 1))
	h.Record(at(1001), boot1, build("new", 101))
	ss := h.Series()
	if len(ss) != MaxSeries || len(h.active) > MaxSeries {
		t.Fatal("series bound")
	}
	for _, s := range ss {
		if !s.Active || s.MountPoint[:4] != "/new" {
			t.Fatal("inactive generation retained over current")
		}
		ps := h.Points(s.Generation, Week, at(1001+8*24*60))
		if n, _ := available(ps); n != 0 {
			t.Fatal("expired ring visible")
		}
	}
}
