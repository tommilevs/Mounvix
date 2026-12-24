package iorollup

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/sysio"
)

func TestCheckpointRoundTripRestartAndThrottling(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history.json")
	h := Open(p, atMinute(1000))
	observe(h, 1000, 100)
	observe(h, 1001, 200)
	if e := h.Persist(atMinute(1001), false); e != nil {
		t.Fatal(e)
	}
	original, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if runtime.GOOS != "windows" {
		fi, e := os.Stat(p)
		if e != nil || fi.Mode().Perm() != 0600 {
			t.Fatal("checkpoint permissions")
		}
	}
	observe(h, 1002, 300)
	if e := h.Persist(atMinute(1002), false); e != nil {
		t.Fatal(e)
	}
	same, _ := os.ReadFile(p)
	if string(same) != string(original) {
		t.Fatal("ordinary write throttling failed")
	}
	if e := h.Persist(atMinute(1002), true); e != nil {
		t.Fatal(e)
	}
	saved, _ := os.ReadFile(p)
	if string(saved) == string(original) {
		t.Fatal("forced checkpoint did not save new rate")
	}
	h = Open(p, atMinute(1002))
	if h.Status() != Saved {
		t.Fatal("valid checkpoint rejected")
	}
	old := onlyDisk(t, h)[0]
	if old.Active {
		t.Fatal("raw baseline recovered across process restart")
	}
	observe(h, 1002, 300) // checkpoint's duplicate minute
	observe(h, 1003, 400)
	observe(h, 1004, 500)
	list := onlyDisk(t, h)
	if len(list) != 2 || list[0].Generation == list[1].Generation {
		t.Fatal("restart mixed series")
	}
	if _, n := countAvailable(h.Points(old.Generation, Day, atMinute(1004))); n != 2 {
		t.Fatal("old data lost")
	}
	if _, n := countAvailable(h.Points(list[1].Generation, Day, atMinute(1004))); n != 1 {
		t.Fatal("restart incorrectly bridged raw counters")
	}
}
func TestCorruptAndExternallyChangedCheckpointPreserved(t *testing.T) {
	for _, raw := range []string{"{broken", strings.Repeat("x", maxCheckpointBytes+1), "\x7b\x22version\x22:1,\x22last_minute\x22:999999999,\x22next_generation\x22:0,\x22series\x22:[]\x7d"} {
		p := filepath.Join(t.TempDir(), "history.json")
		if e := os.WriteFile(p, []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		h := Open(p, atMinute(1000))
		if h.Status() != Blocked {
			t.Fatal("corrupt accepted")
		}
		observe(h, 1000, 100)
		observe(h, 1001, 200)
		if len(h.Series()) == 0 {
			t.Fatal("volatile history unavailable")
		}
		if e := h.Persist(atMinute(1001), true); !errors.Is(e, ErrBlocked) {
			t.Fatal("blocked write not rejected")
		}
		after, _ := os.ReadFile(p)
		if string(after) != raw {
			t.Fatal("corrupt data overwritten")
		}
	}
	p := filepath.Join(t.TempDir(), "history.json")
	h := Open(p, atMinute(1000))
	observe(h, 1000, 100)
	observe(h, 1001, 200)
	if e := h.Persist(atMinute(1001), true); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte("external change"), 0600); e != nil {
		t.Fatal(e)
	}
	observe(h, 1002, 300)
	if e := h.Persist(atMinute(1002), true); !errors.Is(e, ErrBlocked) {
		t.Fatal("external change overwritten")
	}
	got, _ := os.ReadFile(p)
	if string(got) != "external change" {
		t.Fatal("external data lost")
	}
}
func TestCheckpointRejectsInvalidBucketsAndExtraFields(t *testing.T) {
	h := &History{}
	observe(h, 1000, 100)
	observe(h, 1001, 200)
	raw, e := encodeCheckpoint(h.data)
	if e != nil {
		t.Fatal(e)
	}
	var original fileData
	if e = json.Unmarshal(raw, &original); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*fileData){
		func(f *fileData) { f.Series[0].Day[0].N = 16 },
		func(f *fileData) { f.Series[0].Week[0].Seconds = 0 },
		func(f *fileData) { f.Series[0].Day = append(f.Series[0].Day, f.Series[0].Day[0]) },
		func(f *fileData) { f.Series[0].BootID = "name" },
		func(f *fileData) { f.Series[0].Generation = f.Series[1].Generation },
		func(f *fileData) { f.Series[0].Identity = "invalid" },
	} {
		var d fileData
		_ = json.Unmarshal(raw, &d)
		change(&d)
		broken, _ := json.Marshal(d)
		if _, e := decodeCheckpoint(broken, atMinute(1001)); e == nil {
			t.Fatal("bad checkpoint accepted")
		}
	}
	if _, e := decodeCheckpoint(append(raw, []byte("{}")...), atMinute(1001)); e == nil {
		t.Fatal("trailing checkpoint data accepted")
	}
}
func TestMaximumCheckpointBound(t *testing.T) {
	const last = 20000
	d := historyData{LastMinute: last}
	for i := 0; i < MaxSeries; i++ {
		d.NextGeneration++
		kind := Disk
		name := "sda"
		identity := "8:0"
		if i >= MaxSeriesPerKind {
			kind = Network
			name = "eth0"
			identity = "ifindex:2"
		}
		s := series{Descriptor: Descriptor{Generation: d.NextGeneration, Kind: kind, Name: name, Identity: identity, BootID: boot1, FirstMinute: 0, LastMinute: last}}
		for j := 0; j < DaySlots; j++ {
			slot := int64(last/DayMinutes - j)
			s.Day[index(slot, DaySlots)] = bucket{Slot: slot, N: DayMinutes, Seconds: DayMinutes * 60, In: float64(math.MaxUint64) * DayMinutes, Out: float64(math.MaxUint64) * DayMinutes}
		}
		for j := 0; j < WeekSlots; j++ {
			slot := int64(last/WeekMinutes - j)
			s.Week[index(slot, WeekSlots)] = bucket{Slot: slot, N: WeekMinutes, Seconds: WeekMinutes * 60, In: float64(math.MaxUint64) * WeekMinutes, Out: float64(math.MaxUint64) * WeekMinutes}
		}
		d.Series = append(d.Series, s)
	}
	b, e := encodeCheckpoint(d)
	if e != nil {
		t.Fatal(e)
	}
	if len(b) > maxCheckpointBytes {
		t.Fatal("checkpoint exceeded maximum")
	}
	decoded, e := decodeCheckpoint(b, atMinute(last))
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
	h := Open(p, atMinute(1000))
	h.Record(atMinute(1000), boot1, sysio.IOSnapshot{}, nil)
	if h.Status() != Blocked {
		t.Fatal("symlink checkpoint accepted")
	}
	if e := h.Persist(atMinute(1001), true); !errors.Is(e, ErrBlocked) {
		t.Fatal("symlink write accepted")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "keep" {
		t.Fatal("symlink target changed")
	}
}
