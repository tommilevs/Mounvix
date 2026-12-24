//go:build linux

package volumeguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateStartupMountTopologyBounded(t *testing.T) {
	base := "31 1 0:1 / /private rw - tmpfs tmpfs rw\n"
	unrelated := "32 1 0:2 / /private-other rw - tmpfs tmpfs rw\n"
	if e := rejectPrivateChildMounts(strings.NewReader(base+unrelated), []string{"/private"}); e != nil {
		t.Fatal(e)
	}
	for _, extra := range []string{
		"32 31 0:1 / /private/cache rw - tmpfs tmpfs rw\n",
		"32 1 0:1 / /private rw - tmpfs tmpfs rw\n",
		"32 31 0:1 / /private/sub\\040dir rw - tmpfs tmpfs rw\n",
	} {
		if e := rejectPrivateChildMounts(strings.NewReader(base+extra), []string{"/private"}); e == nil {
			t.Fatal("child or stacked private mount accepted")
		}
	}
	if e := rejectPrivateChildMounts(strings.NewReader(strings.Repeat("x", maxMountInfo+1)), []string{"/private"}); e == nil {
		t.Fatal("unbounded mountinfo accepted")
	}
}
func TestPrivateStartupStateNoFollowMetadataAndLimits(t *testing.T) {
	// Synthetic verified directory on a separate temporary filesystem. No
	// privileged mount and no actual user volumes. Hosted lifecycle separately
	// proves real ext4 UUID, marker and bind alias admission.
	dir, e := os.MkdirTemp("/dev/shm", "mounvix-private-fixture-")
	if e != nil {
		t.Skip("separate disposable tmpfs unavailable")
	}
	defer os.RemoveAll(dir)
	if e := os.WriteFile(filepath.Join(dir, MarkerName), []byte("fixture-marker"), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	guard, e := PinDirectory(f, "fixture-marker")
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	defer guard.Close()
	state := t.TempDir()
	st, e := os.Stat(state)
	if e != nil {
		t.Fatal(e)
	}
	if guard.SharesFilesystem(st) {
		t.Skip("fixture filesystems not independent")
	}
	file := filepath.Join(state, "config.json")
	if e := os.WriteFile(file, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	missing := filepath.Join(state, "future", "leaf")
	targets := []PrivateStatePath{{Path: state, Directory: true, PrivateTree: true}, {Path: file, Required: true}, {Path: missing}}
	guards := []*PinnedRoot{guard}
	if e := CheckPrivateStatePaths(guards, targets); e != nil {
		t.Fatalf("independent state preflight failed %v", e)
	}
	if _, e := os.Stat(filepath.Dir(missing)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("preflight created missing path")
	}
	if e := CheckPrivateStatePaths(guards, []PrivateStatePath{{Path: dir, Directory: true}}); e == nil {
		t.Fatal("guard device alias accepted")
	}
	alias := filepath.Join(state, "alias")
	if e := os.Symlink(filepath.Join(dir, MarkerName), alias); e != nil {
		t.Fatal(e)
	}
	if e := CheckPrivateStatePaths(guards, targets); e == nil {
		t.Fatal("private-tree symlink accepted")
	}
	if e := os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	if e := os.Link(file, alias); e != nil {
		t.Fatal(e)
	}
	if e := CheckPrivateStatePaths(guards, targets); e == nil {
		t.Fatal("private hardlink accepted")
	}
	if e := os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	if e := CheckPrivateStatePaths(guards, []PrivateStatePath{{Path: missing, Required: true}}); e == nil {
		t.Fatal("required missing config accepted")
	}
	root, e := openPrivateState(PrivateStatePath{Path: state, Directory: true}, guards)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	_, id, e := privateInfo(root, guards)
	if e != nil {
		t.Fatal(e)
	}
	limit := 0
	if e := inspectPrivateTree(root, guards, id, 0, &limit); e == nil {
		t.Fatal("private tree cap ignored")
	}
}
