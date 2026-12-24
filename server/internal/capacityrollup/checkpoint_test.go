package capacityrollup

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckpointRoundTripRestartThrottle(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history.json")
	h := Open(p, at(1000))
	rec(h, 1000, 60, 40)
	rec(h, 1001, 50, 30)
	if e := h.Persist(at(1001), false); e != nil {
		t.Fatal(e)
	}
	old, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if runtime.GOOS != "windows" {
		fi, e := os.Stat(p)
		if e != nil || fi.Mode().Perm() != 0600 {
			t.Fatal("mode")
		}
	}
	rec(h, 1002, 40, 20)
	if e := h.Persist(at(1002), false); e != nil {
		t.Fatal(e)
	}
	same, _ := os.ReadFile(p)
	if string(same) != string(old) {
		t.Fatal("ordinary checkpoint throttle")
	}
	if e := h.Persist(at(1002), true); e != nil {
		t.Fatal(e)
	}
	h = Open(p, at(1002))
	if h.Status() != Saved || len(h.Series()) != 1 || h.Series()[0].Active {
		t.Fatal("valid checkpoint rejected or active lifetime resumed")
	}
	rec(h, 1002, 40, 20)
	rec(h, 1003, 30, 10)
	list := h.Series()
	if len(list) != 2 || list[0].Generation == list[1].Generation {
		t.Fatal("restart mixed mount generations")
	}
	if _, n := available(h.Points(list[0].Generation, Day, at(1003))); n != 3 {
		t.Fatal("old data lost")
	}
	if _, n := available(h.Points(list[1].Generation, Day, at(1003))); n != 1 {
		t.Fatal("duplicate checkpoint minute accepted")
	}
}
func TestCheckpointCorruptAndExternalChangePreserved(t *testing.T) {
	for _, raw := range []string{"{bad", strings.Repeat("x", maxCheckpointBytes+1), "\x7b\x22version\x22:1,\x22last_minute\x22:999999999,\x22next_generation\x22:0,\x22series\x22:[]\x7d"} {
		p := filepath.Join(t.TempDir(), "history.json")
		if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		h := Open(p, at(1000))
		if h.Status() != Blocked {
			t.Fatal("corrupt accepted")
		}
		rec(h, 1000, 60, 40)
		rec(h, 1001, 50, 30)
		if len(h.Series()) != 1 {
			t.Fatal("volatile history unavailable")
		}
		if e := h.Persist(at(1001), true); !errors.Is(e, ErrBlocked) {
			t.Fatal("blocked write not rejected")
		}
		after, _ := os.ReadFile(p)
		if string(after) != raw {
			t.Fatal("corrupt data overwritten")
		}
	}
	p := filepath.Join(t.TempDir(), "history.json")
	h := Open(p, at(1000))
	rec(h, 1000, 60, 40)
	if e := h.Persist(at(1000), true); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte("external change"), 0600); e != nil {
		t.Fatal(e)
	}
	rec(h, 1001, 50, 30)
	if e := h.Persist(at(1001), true); !errors.Is(e, ErrBlocked) {
		t.Fatal("external change overwritten")
	}
	got, _ := os.ReadFile(p)
	if string(got) != "external change" {
		t.Fatal("external data lost")
	}
}
func TestRejectInvalidCheckpointSchema(t *testing.T) {
	h := &History{}
	rec(h, 1000, 60, 40)
	rec(h, 1001, 50, 30)
	raw, e := encodeCheckpoint(h.data)
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*fileData){
		func(f *fileData) { f.Series[0].Day[0].N = 16 },
		func(f *fileData) { f.Series[0].Day[0].N = 10 }, // more samples than observed minutes
		func(f *fileData) { f.Series[0].Week[0].Free = 101 },
		func(f *fileData) { f.Series[0].Day[0].MinAvail = 31 },
		func(f *fileData) { f.Series[0].Day = append(f.Series[0].Day, f.Series[0].Day[0]) },
		func(f *fileData) { f.Series[0].BootID = "name" },
		func(f *fileData) { f.Series[0].MountID = 0 },
		func(f *fileData) { f.Series[0].MountPoint = "/a/../b" },
		func(f *fileData) { f.Series[0].FileSystem = "cifs" },
	} {
		var d fileData
		_ = json.Unmarshal(raw, &d)
		change(&d)
		broken, _ := json.Marshal(d)
		if _, e := decodeCheckpoint(broken, at(1001)); e == nil {
			t.Fatal("bad checkpoint accepted")
		}
	}
	if _, e := decodeCheckpoint(append(raw, []byte("{}")...), at(1001)); e == nil {
		t.Fatal("trailing checkpoint data accepted")
	}
}
func TestMaximumCheckpointBound(t *testing.T) {
	// Use realistically large wall-minute numbers and maximum counter sizes;
	// all fixed slots and mount generations populated.
	const last int64 = 30000059
	d := historyData{LastMinute: last}
	for i := 0; i < MaxSeries; i++ {
		d.NextGeneration++
		m := MountIdentity{MountID: uint64(i + 1), Device: fmt.Sprintf("8:%d", i), MountPoint: fmt.Sprintf("/%d", i), FileSystem: "ext4"}
		s := series{Descriptor: Descriptor{Generation: d.NextGeneration, BootID: boot1, MountIdentity: m, FirstMinute: 0, LastMinute: last}}
		for j := 0; j < DaySlots; j++ {
			slot := last/DayMinutes - int64(j)
			minute := slot*DayMinutes + DayMinutes - 1
			s.Day[index(slot, DaySlots)] = bucket{Slot: slot, LastMinute: minute, N: DayMinutes, Total: math.MaxUint64, Free: math.MaxUint64, Avail: math.MaxUint64, MinAvail: math.MaxUint64}
		}
		for j := 0; j < WeekSlots; j++ {
			slot := last/WeekMinutes - int64(j)
			minute := slot*WeekMinutes + WeekMinutes - 1
			s.Week[index(slot, WeekSlots)] = bucket{Slot: slot, LastMinute: minute, N: WeekMinutes, Total: math.MaxUint64, Free: math.MaxUint64, Avail: math.MaxUint64, MinAvail: math.MaxUint64}
		}
		d.Series = append(d.Series, s)
	}
	b, e := encodeCheckpoint(d)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("maximal capacity checkpoint bytes=%d bound=%d", len(b), maxCheckpointBytes)
	if len(b) > maxCheckpointBytes {
		t.Fatal("checkpoint exceeded maximum")
	}
	decoded, e := decodeCheckpoint(b, at(last))
	if e != nil || len(decoded.Series) != MaxSeries {
		t.Fatalf("maximal data rejected: %v", e)
	}
}
func TestSymlinkCheckpointPreserved(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if e := os.WriteFile(target, []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "history.json")
	if e := os.Symlink(target, p); e != nil {
		t.Skip("symlink unavailable")
	}
	h := Open(p, at(1000))
	rec(h, 1000, 60, 40)
	if h.Status() != Blocked {
		t.Fatal("symlink accepted")
	}
	if e := h.Persist(at(1001), true); !errors.Is(e, ErrBlocked) {
		t.Fatal("symlink write accepted")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Fatal("symlink target changed")
	}
}
