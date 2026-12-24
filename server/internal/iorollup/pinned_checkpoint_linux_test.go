//go:build linux

package iorollup

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type pinnedCheckpointFixture struct {
	data  []byte
	stamp *volumeguard.StateCheckpoint
}

func (f *pinnedCheckpointFixture) ReadCheckpoint(n string) ([]byte, *volumeguard.StateCheckpoint, error) {
	if n != pinnedCheckpointName {
		return nil, nil, ErrBlocked
	}
	if f.data == nil {
		return nil, nil, os.ErrNotExist
	}
	return bytes.Clone(f.data), f.stamp, nil
}
func (f *pinnedCheckpointFixture) CompareReplaceCheckpoint(n string, expected *volumeguard.StateCheckpoint, raw []byte) (*volumeguard.StateCheckpoint, error) {
	if n != pinnedCheckpointName || expected != f.stamp || expected == nil && f.data != nil {
		return nil, ErrBlocked
	}
	f.stamp = new(volumeguard.StateCheckpoint)
	f.data = bytes.Clone(raw)
	return f.stamp, nil
}
func TestPinnedHistoryCheckpoint(t *testing.T) {
	f := &pinnedCheckpointFixture{}
	if _, e := openPinnedHistory(f, atMinute(1000), false); !errors.Is(e, ErrBlocked) {
		t.Fatal("missing implicitly created")
	}
	p, e := openPinnedHistory(f, atMinute(1000), true)
	if e != nil {
		t.Fatal(e)
	}
	observe(p.history, 1000, 100)
	observe(p.history, 1001, 200)
	if e = p.Persist(atMinute(1001), false); e != nil {
		t.Fatal(e)
	}
	old := bytes.Clone(f.data)
	if _, e = openPinnedHistory(f, atMinute(1001), true); !errors.Is(e, ErrBlocked) {
		t.Fatal("existing create accepted")
	}
	observe(p.history, 1002, 300)
	if e = p.Persist(atMinute(1002), false); e != nil || !bytes.Equal(old, f.data) {
		t.Fatal("ordinary throttle")
	}
	if e = p.Persist(atMinute(1002), true); e != nil || bytes.Equal(old, f.data) {
		t.Fatal("forced checkpoint failed")
	}
	p, e = openPinnedHistory(f, atMinute(1002), false)
	if e != nil || p.Status() != Saved {
		t.Fatal("restart load rejected")
	}
	oldGeneration := p.generation
	for _, s := range p.Series() {
		if s.Active {
			t.Fatal("active baseline restored")
		}
	}
	observe(p.history, 1003, 400)
	observe(p.history, 1004, 500)
	if e = p.Persist(atMinute(1004), true); e != nil || p.generation <= oldGeneration {
		t.Fatal("new generation not saved")
	}
	before := bytes.Clone(f.data)
	// Same-content external identity replacement is detected by CAS receipt.
	f.stamp = new(volumeguard.StateCheckpoint)
	observe(p.history, 1005, 501)
	if e = p.Persist(atMinute(1005), true); !errors.Is(e, ErrBlocked) || !bytes.Equal(before, f.data) || p.Status() != Blocked {
		t.Fatal("external replacement overwritten")
	}
	if e = p.Persist(atMinute(1006), true); !errors.Is(e, ErrBlocked) {
		t.Fatal("blocked checkpoint retried")
	}
	f.data = []byte("{broken")
	if _, e = openPinnedHistory(f, atMinute(1006), false); !errors.Is(e, ErrBlocked) {
		t.Fatal("corrupt accepted")
	}
	if _, e = openPinnedHistory(f, atMinute(1006), true); !errors.Is(e, ErrBlocked) || string(f.data) != "{broken" {
		t.Fatal("corrupt overwritten")
	}
}
