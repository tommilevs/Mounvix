package sysbusy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func row(major, minor int, name, ticks string) string {
	return fmt.Sprintf("%d %d %s 1 2 3 4 5 6 7 8 9 %s 11 12 13 14 15 16 17\n", major, minor, name, ticks)
}
func TestCounterPositionsAndExactMountMapping(t *testing.T) {
	at := time.Now()
	old := parseDiskstats([]byte(row(8, 0, "sda", "10")+row(8, 2, "sda2", "20")+row(253, 0, "dm-0", "30")), at)
	now := parseDiskstats([]byte(row(8, 0, "sda", "960")+row(8, 2, "sda2", "120")+row(253, 0, "dm-0", "1130")), at.Add(time.Second))
	m := MountRef{MountID: 5, Device: "8:2", MountPoint: "/tmp/mnt/test", FileSystem: "ext4"}
	got := Between(old, now, m, m)
	if !got.Available || got.State != Valid || got.Percent != 10 {
		t.Fatalf("expected 10%% partition only: %+v", got)
	}
	m.Device = "8:0"
	if got := Between(old, now, m, m); !got.Available || got.Percent != 95 {
		t.Fatalf("expected 95%% disk only: %+v", got)
	}
	m.Device = "253:0"
	if got := Between(old, now, m, m); got.Available || got.State != DeltaInvalid {
		t.Fatalf("impossible delta accepted: %+v", got)
	}
	// No device mapping fallback for filesystem with anonymous dev_t.
	m.Device = "0:89"
	if got := Between(old, now, m, m); got.Available || got.State != CounterMissing {
		t.Fatalf("missing mapping accepted: %+v", got)
	}
}

func TestCounterUnavailableAndAmbiguousRows(t *testing.T) {
	at := time.Now()
	data := row(8, 0, "sda", "1") + row(8, 0, "sda", "2") + row(8, 0, "sda", "3") +
		row(8, 1, "sdb", "1") + row(8, 2, "sdb", "2") +
		"8 3 sda3 1 2 3 4\n" +
		row(8, 4, "sda4", "bad") + row(8, 5, "sda5", "17")
	got := parseDiskstats([]byte(data), at)
	if !got.Available || !got.Partial || len(got.Counters) != 1 || got.Counters["8:5"].BusyMillis != 17 {
		t.Fatalf("bad/duplicate rows accepted: %+v", got)
	}
	for _, bad := range []string{"", row(8, 0, "sda", "10")[:10], strings.Repeat("x", maxDiskstatsBytes+1), strings.Repeat("x\n", maxDiskstatsRows+1)} {
		if got := parseDiskstats([]byte(bad), at); got.Available {
			t.Fatal("unbounded/incomplete snapshot accepted")
		}
	}
}

func TestCounterBoundsAndStableSelection(t *testing.T) {
	var b strings.Builder
	for i := MaxCounters + 3; i >= 0; i-- {
		b.WriteString(row(8, i, fmt.Sprintf("disk%d", i), "1"))
	}
	got := parseDiskstats([]byte(b.String()), time.Now())
	if !got.Available || !got.Partial || len(got.Counters) != MaxCounters || got.Counters["8:0"].Device != "8:0" || got.Counters[fmt.Sprintf("8:%d", MaxCounters)].Device != "" {
		t.Fatal("diskstats cap/stability")
	}
}

func TestMissingResetMountAndTimeChanges(t *testing.T) {
	at := time.Now()
	old := parseDiskstats([]byte(row(8, 2, "sda2", "100")), at)
	newSnapshot := func(name, ticks string, when time.Time) Snapshot {
		return parseDiskstats([]byte(row(8, 2, name, ticks)), when)
	}
	now := newSnapshot("sda2", "100", at.Add(time.Second))
	m := MountRef{MountID: 7, Device: "8:2", MountPoint: "/tmp/mnt/test", FileSystem: "ext4"}
	if got := Between(old, now, m, m); !got.Available || got.Percent != 0 {
		t.Fatal("verified idle unavailable")
	}
	cases := []struct {
		a, b     Snapshot
		old, new MountRef
		want     State
	}{
		{Snapshot{}, now, m, m, Unavailable},
		{old, now, MountRef{}, m, MountUnknown},
		{old, now, m, MountRef{MountID: 8, Device: m.Device, MountPoint: m.MountPoint, FileSystem: m.FileSystem}, MountChanged},
		{old, newSnapshot("sdz2", "101", at.Add(time.Second)), m, m, DeviceChanged},
		{old, newSnapshot("sda2", "99", at.Add(time.Second)), m, m, CounterReset},
		{old, newSnapshot("sda2", "101", at), m, m, IntervalInvalid},
		{old, newSnapshot("sda2", "101", at.Add(MaxInterval+time.Second)), m, m, IntervalInvalid},
		{old, newSnapshot("sda2", "1101", at.Add(time.Second)), m, m, DeltaInvalid},
	}
	for _, c := range cases {
		got := Between(c.a, c.b, c.old, c.new)
		if got.Available || got.State != c.want {
			t.Fatalf("got=%+v want=%v", got, c.want)
		}
	}
}

func TestReadBoundedAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := Read(ctx); got.Available {
		t.Fatal("canceled read")
	}
	got := Read(context.Background())
	if len(got.Counters) > MaxCounters {
		t.Fatal("unbounded read")
	}
	for k, c := range got.Counters {
		if k != c.Device || !deviceKey(k) || !deviceName(c.Name) {
			t.Fatal("invalid observed identity")
		}
	}
}
