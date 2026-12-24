package app

import (
	"github.com/tommilevs/Mounvix/server/internal/capacityrollup"
	"github.com/tommilevs/Mounvix/server/internal/iorollup"
	"strings"
	"testing"
	"time"
)

func TestHostGraphLineExactFormatting(t *testing.T) {
	for _, p := range [][]hostPlotPoint{nil, {}, {{"1.0", "0.0"}}, {{"1.0", "0.0"}, {"", ""}, {"2.3", "-0.0"}, {" ", "x"}}} {
		parts := make([]string, len(p))
		for i, q := range p {
			parts[i] = q.X + "," + q.Y
		}
		if got, want := hostLine(p), strings.Join(parts, " "); got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
}
func TestHostGraphPreallocationAndSegments(t *testing.T) {
	io := make([]iorollup.Point, iorollup.DaySlots)
	capacity := make([]capacityrollup.Point, capacityrollup.DaySlots)
	for _, i := range []int{0, 1, 3, 4, 6} {
		io[i] = iorollup.Point{Available: true, Samples: 1, ObservedSeconds: 60, InBytesPerSec: float64(i), OutBytesPerSec: 0}
		capacity[i] = capacityrollup.Point{Available: true, Samples: 1, ObservedAt: time.Unix(int64(i*60), 0), TotalBytes: 100, FreeBytes: 50, AvailableBytes: uint64(i), MinAvailableBytes: 0}
	}
	a := ioLongChart(iorollup.Disk, iorollup.Day, io)
	if a.Observed != 5 || cap(a.InPoints) != 5 || cap(a.OutPoints) != 5 || len(a.InLines) != 2 || len(a.OutLines) != 2 || a.InLines[0] != hostLine(a.InPoints[:2]) || a.InLines[1] != hostLine(a.InPoints[2:4]) || a.OutLines[0] != hostLine(a.OutPoints[:2]) || a.OutLines[1] != hostLine(a.OutPoints[2:4]) {
		t.Fatal("gap/singleton or point allocation changed")
	}
	c := capacityLongChart(capacityrollup.Day, capacity)
	if c.Observed != 5 || cap(c.Points) != 5 || len(c.FreeLines) != 2 || len(c.AvailLines) != 2 || len(c.MinLines) != 2 {
		t.Fatal("capacity gap/singleton or point allocation changed")
	}
	for i := 0; i < 2; i++ {
		j := i * 2
		if c.FreeLines[i] != hostLine([]hostPlotPoint{c.Points[j].FreePoint, c.Points[j+1].FreePoint}) || c.AvailLines[i] != hostLine([]hostPlotPoint{c.Points[j].AvailPoint, c.Points[j+1].AvailPoint}) || c.MinLines[i] != hostLine([]hostPlotPoint{c.Points[j].MinPoint, c.Points[j+1].MinPoint}) {
			t.Fatal("segment corrupted after buffer reuse")
		}
	}
}
