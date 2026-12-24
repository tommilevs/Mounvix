package syscapacity

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

func row(id, parent, major, minor int, root, point, kind, source string) string {
	return fmt.Sprintf("%d %d %d:%d %s %s rw - %s %s rw\n", id, parent, major, minor, root, point, kind, source)
}
func fixture() string {
	return row(1, 99, 0, 1, "/", "/", "rootfs", "rootfs") +
		row(2, 1, 0, 2, "/", "/tmp", "tmpfs", "tmpfs") +
		row(3, 2, 8, 2, "/", `/tmp/mnt/usb\040disk`, "ext4", "/dev/sda2") +
		row(4, 1, 8, 3, "/", "/opt", "ext4", "/dev/sdb1") +
		row(5, 1, 0, 4, "/", "/remote", "nfs", "host:/share") +
		row(6, 5, 8, 4, "/", "/remote/local", "ext4", "/dev/sdc1") +
		row(7, 1, 0, 5, "/", "/smb", "cifs", "//host/share") +
		row(8, 1, 8, 5, "/", "/hidden", "ext4", "/dev/sdd1") +
		row(9, 8, 0, 6, "/", "/hidden", "cifs", "//host/share") +
		row(10, 1, 8, 3, "/sub", "/bind", "ext4", "/dev/sdb1") +
		row(11, 1, 8, 3, "/", "/alias-opt", "ext4", "/dev/sdb1") +
		row(12, 1, 0, 7, "/", "/fuse", "fuseblk", "/dev/sde1")
}

func TestSelectLocalVisibleMounts(t *testing.T) {
	ms, err := parseMounts([]byte(fixture()))
	if err != nil {
		t.Fatal(err)
	}
	selected, partial := chooseMounts(ms)
	if !partial || len(selected) != 2 || selected[0].Point != "/opt" || selected[1].Point != "/tmp/mnt/usb disk" {
		t.Fatalf("selected=%+v partial=%v", selected, partial)
	}
}

func TestRejectMalformedAndOversizedTopology(t *testing.T) {
	good := row(1, 99, 0, 1, "/", "/", "rootfs", "rootfs")
	cases := []string{"", good[:len(good)-1], "bad\n", good + good, strings.Repeat("x", maxMountBytes+1),
		good + row(2, 1, 8, 2, "/", "/tmp/../usb", "ext4", "/dev/sda2"),
		good + row(2, 1, 8, 2, "/", `/tmp/a\012b`, "ext4", "/dev/sda2"),
		good + row(2, 1, 8, 2, "/", `/tmp/a\123b`, "ext4", "/dev/sda2")}
	for i, x := range cases {
		if _, err := parseMounts([]byte(x)); err == nil {
			t.Fatalf("invalid topology %d accepted", i)
		}
	}
}

func TestBoundedSelectionAndCounters(t *testing.T) {
	s := row(1, 99, 0, 1, "/", "/", "rootfs", "rootfs")
	for i := 0; i < MaxFilesystems+2; i++ {
		s += row(i+2, 1, 8, i+1, "/", fmt.Sprintf("/disk-%02d", i), "ext4", fmt.Sprintf("/dev/sdb%d", i))
	}
	ms, err := parseMounts([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	chosen, partial := chooseMounts(ms)
	if !partial || len(chosen) != MaxFilesystems || chosen[0].Point != "/disk-00" {
		t.Fatal("mount cap")
	}
	f, err := capacity(chosen[0], 4096, 100, 30, 20)
	if err != nil || f.TotalBytes != 409600 || f.UsedBytes != 286720 || f.FreeBytes != 122880 || f.AvailableBytes != 81920 {
		t.Fatalf("capacity=%+v err=%v", f, err)
	}
	for _, c := range [][4]uint64{{0, 1, 0, 0}, {4096, math.MaxUint64, 0, 0}, {4096, 0, 0, 0}, {4096, 4, 5, 0}, {4096, 4, 3, 4}, {1 << 21, 1, 1, 1}} {
		if _, err := capacity(chosen[0], c[0], c[1], c[2], c[3]); err == nil {
			t.Fatal("invalid counters accepted")
		}
	}
}

func TestCollectorNeverStatsRemoteOrChangedMounts(t *testing.T) {
	ms, err := parseMounts([]byte(fixture()))
	if err != nil {
		t.Fatal(err)
	}
	// The second read observes USB replacement after descriptor pinning.
	replaced := append([]mount(nil), ms...)
	for i := range replaced {
		if replaced[i].ID == 3 {
			replaced[i].Kind = "nfs"
			replaced[i].Source = "host:/share"
		}
	}
	calls := 0
	pins := []uint64{}
	stats := []uint64{}
	closed := 0
	ops := operations{
		read: func() ([]mount, error) {
			calls++
			if calls == 1 {
				return ms, nil
			}
			return replaced, nil
		},
		pin: func(m mount) (int, error) { pins = append(pins, m.ID); return int(m.ID), nil },
		stat: func(fd int, m mount) (Filesystem, error) {
			stats = append(stats, m.ID)
			return capacity(m, 4096, 100, 30, 20)
		},
		close: func(int) { closed++ },
	}
	got := collect(context.Background(), ops)
	if !got.Available || !got.Partial || len(got.Filesystems) != 1 || got.Filesystems[0].MountID != 4 ||
		len(pins) != 2 || len(stats) != 1 || stats[0] != 4 || closed != 2 || calls != 3 {
		t.Fatalf("got=%+v pins=%v stats=%v closes=%d calls=%d", got, pins, stats, closed, calls)
	}
	// A stale association after stat is not published either.
	calls = 0
	closed = 0
	stats = nil
	ops.read = func() ([]mount, error) {
		calls++
		if calls <= 2 {
			return ms, nil
		}
		return replaced, nil
	}
	got = collect(context.Background(), ops)
	if len(got.Filesystems) != 1 || got.Filesystems[0].MountID != 4 || len(stats) != 2 || closed != 2 {
		t.Fatal("stale capacity exposed")
	}
	// Failed pin and failed table are unavailable/partial instead of silently
	// accepting an unverified pathname.
	calls = 0
	stats = nil
	ops.read = func() ([]mount, error) {
		calls++
		if calls == 1 {
			return ms, nil
		}
		return nil, errors.New("mount table lost")
	}
	ops.pin = func(m mount) (int, error) {
		if m.ID == 3 {
			return -1, errors.New("pin failed")
		}
		return 1, nil
	}
	got = collect(context.Background(), ops)
	if got.Available || !got.Partial || len(stats) != 0 || len(got.Filesystems) != 0 {
		t.Fatal("unverified stats exposed")
	}
}
