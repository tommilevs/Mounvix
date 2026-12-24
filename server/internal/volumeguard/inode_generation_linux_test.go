//go:build linux

package volumeguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerationRequestABI(t *testing.T) {
	for arch, want := range map[string]uintptr{"amd64": 0x80087601, "arm64": 0x80087601, "386": 0x80047601, "arm": 0x80047601, "mips": 0x40047601, "mipsle": 0x40047601, "mips64": 0x40087601, "mips64le": 0x40087601} {
		got, ok := fsGetVersionRequest(arch)
		if !ok || got != want {
			t.Fatalf("%s ioctl 0x%x", arch, got)
		}
	}
	if _, ok := fsGetVersionRequest("unknown"); ok {
		t.Fatal("unverified architecture accepted")
	}
}
func TestDirectoryGenerationStableAndReuse(t *testing.T) {
	base := t.TempDir()
	marker := strings.Repeat("a", 32)
	if e := os.WriteFile(filepath.Join(base, MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := PinDirectory(f, marker)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	defer pin.Close()
	path := filepath.Join(base, "dir")
	if e = os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := pin.OpenDirectoryRoot("dir")
	if e != nil {
		t.Fatal(e)
	}
	before, e := pin.VerifyDirectoryStamp("dir", root)
	if e != nil {
		root.Close()
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(path, "child"), []byte("fixture"), 0600); e != nil {
		root.Close()
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(path, "child")); e != nil {
		root.Close()
		t.Fatal(e)
	}
	after, e := pin.VerifyDirectoryStamp("dir", root)
	root.Close()
	if e != nil || after != before {
		t.Fatalf("ordinary child update invalidated generation: %v", e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	observed := false
	for i := 0; i < 128; i++ {
		if e = os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
		r, e := pin.OpenDirectoryRoot("dir")
		if e != nil {
			t.Fatal(e)
		}
		stamp, e := pin.VerifyDirectoryStamp("dir", r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
		if stamp.Inode == before.Inode {
			if stamp.Generation == before.Generation {
				t.Fatal("recreated inode retained generation")
			}
			observed = true
			t.Logf("same inode reused after %d attempts, different generation", i+1)
		}
		if e = os.Remove(path); e != nil {
			t.Fatal(e)
		}
		if observed {
			break
		}
	}
	if !observed {
		t.Skip("allocator did not reuse sampled inode within 128 iterations; deterministic digest and unsupported tests separate")
	}
}
func TestGenerationUnsupportedFailsClosed(t *testing.T) {
	base, e := os.MkdirTemp("/dev/shm", "mounvix-generation-fixture-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(base)
	marker := strings.Repeat("b", 32)
	if e = os.WriteFile(filepath.Join(base, MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := PinDirectory(f, marker)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	defer pin.Close()
	root, e := pin.OpenDirectoryRoot(".")
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if _, e = pin.VerifyDirectoryStamp(".", root); e == nil {
		t.Fatal("unsupported tmpfs generation accepted")
	}
}
