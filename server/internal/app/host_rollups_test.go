package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHostRollupsPersistRestartAndDeduplicate(t *testing.T) {
	var h hostRollups
	now := time.Unix(720000, 0)
	p := filepath.Join(t.TempDir(), "history.json")
	h.load(p, now)
	for i := 0; i < 32; i++ {
		h.record(now.Add(time.Duration(i)*time.Minute), hostFixture())
	}
	end := now.Add(31 * time.Minute)
	h.persist(p, end, true)
	b, err := os.ReadFile(p)
	if err != nil || len(b) > maxHostRollupFile {
		t.Fatalf("persist failed: %v", err)
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("history permission: %v", err)
	}
	var loaded hostRollups
	loaded.load(p, end)
	loaded.record(end, hostFixture())
	v := loaded.snapshot(end)
	if v.State != "host_rollup_saved" || v.Day.Samples != 32 || v.Week.Samples != 32 || v.Day.Observed != 3 || len(v.Day.CPULines) != 1 {
		t.Fatalf("restart/dedup: %+v", v)
	}
	loaded.record(end.Add(time.Minute), hostFixture())
	loaded.persist(p, end.Add(time.Minute), false)
	b2, _ := os.ReadFile(p)
	if string(b2) != string(b) {
		t.Fatal("ordinary persistence rewrote within same slot")
	}
	loaded.persist(p, end.Add(time.Minute), true)
	var final hostRollups
	final.load(p, end.Add(time.Minute))
	if v := final.snapshot(end.Add(time.Minute)); v.Day.Samples != 33 {
		t.Fatalf("graceful flush: %+v", v)
	}
}
func TestHostRollupsBoundedAndGapAware(t *testing.T) {
	var h hostRollups
	now := time.Unix(720000, 0)
	for i := 0; i < 8*24*60; i++ {
		h.record(now.Add(time.Duration(i)*time.Minute), hostFixture())
	}
	end := now.Add((8*24*60 - 1) * time.Minute)
	v := h.snapshot(end)
	if v.Day.Observed != 96 || v.Week.Observed != 168 || v.Day.Samples != 1440 || v.Week.Samples != 10080 {
		t.Fatalf("bounded history: day=%d/%d week=%d/%d", v.Day.Observed, v.Day.Samples, v.Week.Observed, v.Week.Samples)
	}
	var gap hostRollups
	gap.record(now, hostFixture())
	gap.record(now.Add(15*time.Minute), hostFixture())
	gap.record(now.Add(45*time.Minute), hostFixture())
	v = gap.snapshot(now.Add(45 * time.Minute))
	if v.Day.Observed != 3 || len(v.Day.CPULines) != 1 || len(v.Day.CPUPoints) != 3 {
		t.Fatalf("gap plotted incorrectly: %+v", v)
	}
}
func TestHostRollupsCorruptOrOversizePreserved(t *testing.T) {
	now := time.Unix(720000, 0)
	for _, invalid := range []string{"{bad", strings.Repeat("x", maxHostRollupFile+1), `{"version":1,"last_minute":9999999999}`} {
		p := filepath.Join(t.TempDir(), "history.json")
		if err := os.WriteFile(p, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		var h hostRollups
		h.load(p, now)
		h.record(now, hostFixture())
		h.persist(p, now, true)
		b, err := os.ReadFile(p)
		if err != nil || string(b) != invalid || h.snapshot(now).State != "host_rollup_blocked" {
			t.Fatal("invalid existing history overwritten or status lost")
		}
	}
}
