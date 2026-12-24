//go:build linux

package volumeguard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStateNamespaceFixture(t *testing.T) {
	state := t.TempDir()
	if e := os.Chmod(state, 0700); e != nil {
		t.Fatal(e)
	}
	data, e := os.MkdirTemp("/dev/shm", "mounvix-state-fixture-")
	if e != nil {
		t.Skip("separate disposable filesystem unavailable")
	}
	defer os.RemoveAll(data)
	marker := "0123456789abcdef0123456789abcdef"
	for _, d := range []string{state, data} {
		if e = os.WriteFile(filepath.Join(d, MarkerName), []byte(marker), 0600); e != nil {
			t.Fatal(e)
		}
	}
	id := Identity{MountPoint: state, UUID: "11111111-1111-1111-1111-111111111111", Marker: marker}
	g := Identity{MountPoint: data, UUID: "22222222-2222-2222-2222-222222222222", Marker: marker}
	open := func(id Identity) (*PinnedRoot, error) {
		d, e := os.Open(id.MountPoint)
		if e != nil {
			return nil, e
		}
		p, e := PinDirectory(d, id.Marker)
		if e != nil {
			d.Close()
		}
		return p, e
	}
	a, _ := os.Stat(state)
	b, _ := os.Stat(data)
	if SameFilesystem(a, b) {
		t.Skip("separate disposable filesystem unavailable")
	}
	if bad, e := openStateNamespace(id, []Identity{g, g}, open); !errors.Is(e, ErrUnavailable) {
		if bad != nil {
			_ = bad.Close()
		}
		t.Fatal("duplicate content accepted")
	}
	s, e := openStateNamespace(id, []Identity{g}, open)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if !s.MatchesContent([]Identity{g}) || s.MatchesContent([]Identity{id}) {
		t.Fatal("wrong content identity")
	}
	if e = s.Create("receipt", []byte("only")); e != nil {
		t.Fatal(e)
	}
	if e = s.Create("receipt", []byte("other")); !errors.Is(e, os.ErrExist) {
		t.Fatal("receipt overwrite")
	}
	if b, e := s.Read("receipt"); e != nil || string(b) != "only" {
		t.Fatal("receipt changed")
	}
	stamp, e := s.CompareReplaceCheckpoint("rollup", nil, []byte("one"))
	if e != nil || stamp == nil {
		t.Fatal("checkpoint create")
	}
	if _, e = s.CompareReplaceCheckpoint("rollup", nil, []byte("bad")); !errors.Is(e, os.ErrExist) {
		t.Fatal("create overwrite")
	}
	next, e := s.CompareReplaceCheckpoint("rollup", stamp, []byte("two"))
	if e != nil || next == nil {
		t.Fatal("checkpoint replace")
	}
	if _, e = s.CompareReplaceCheckpoint("rollup", stamp, []byte("bad")); e == nil {
		t.Fatal("stale receipt accepted")
	}
	// Same bytes on a fresh inode must not substitute for expected identity.
	if e = os.WriteFile(filepath.Join(state, "new-rollup"), []byte("two"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(state, "new-rollup"), filepath.Join(state, "rollup")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompareReplaceCheckpoint("rollup", next, []byte("bad")); e == nil {
		t.Fatal("same-content replacement accepted")
	}
	checkpointData, replacement, e := s.ReadCheckpoint("rollup")
	if e != nil || string(checkpointData) != "two" {
		t.Fatal("replacement modified")
	}
	if e = os.WriteFile(filepath.Join(state, "rollup"), []byte("six"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.CompareReplaceCheckpoint("rollup", replacement, []byte("bad")); e == nil {
		t.Fatal("same-size edit accepted")
	}
	if b, e := os.ReadFile(filepath.Join(state, "rollup")); e != nil || string(b) != "six" {
		t.Fatal("external edit overwritten")
	}
	if e = s.Replace("config.json", []byte("first")); e != nil {
		t.Fatal(e)
	}
	if e = s.Replace("config.json", []byte("second")); e != nil {
		t.Fatal(e)
	}
	got, e := s.Read("config.json")
	if e != nil || string(got) != "second" {
		t.Fatalf("read %q %v", got, e)
	}
	if e = os.Symlink(filepath.Join(state, "config.json"), filepath.Join(state, "alias")); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(s.Replace("alias", []byte("bad")), ErrUnavailable) {
		t.Fatal("symlink accepted")
	}
	if e = os.Link(filepath.Join(state, "config.json"), filepath.Join(state, "hard")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Read("config.json"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("hardlink accepted")
	}
	if e = os.Remove(filepath.Join(state, "hard")); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"../outside", MarkerName, ".mounvix-trash", "/absolute"} {
		if !errors.Is(s.Replace(name, []byte("bad")), ErrUnavailable) {
			t.Fatal("unsafe name accepted")
		}
	}
	if e = os.Rename(state, state+"-old"); e != nil {
		t.Fatal(e)
	}
	defer os.Rename(state+"-old", state)
	if e = os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(state)
	if e = os.WriteFile(filepath.Join(state, MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(s.Replace("config.json", []byte("bad")), ErrUnavailable) {
		t.Fatal("replacement accepted")
	}
	if _, e = os.Stat(filepath.Join(state, "config.json")); !os.IsNotExist(e) {
		t.Fatal("fallback write")
	}
	got, e = os.ReadFile(filepath.Join(state+"-old", "config.json"))
	if e != nil || string(got) != "second" {
		t.Fatal("detached root changed")
	}
	if e = s.Verify(); !errors.Is(e, ErrUnavailable) {
		t.Fatal("sticky invalidation missing")
	}
}
