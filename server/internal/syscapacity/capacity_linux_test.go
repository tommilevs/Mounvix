//go:build linux

package syscapacity

import (
	"context"
	"syscall"
	"testing"
)

func TestFDIdentityWithoutPrivilegedMounts(t *testing.T) {
	id, err := fdMountID([]byte("pos:\t0\nmnt_id:\t123\nino:\t1\n"))
	if err != nil || id != 123 {
		t.Fatal("fdinfo parse")
	}
	for _, bad := range []string{"", "mnt_id:\t0\n", "mnt_id:\tx\n", "mnt_id:\t1\nmnt_id:\t2\n"} {
		if _, err := fdMountID([]byte(bad)); err == nil {
			t.Fatal("invalid fdinfo accepted")
		}
	}
	major, minor := deviceNumbers(0x802)
	if major != 8 || minor != 2 {
		t.Fatal("device encoding")
	}
	ms, err := readMountTable()
	if err != nil {
		t.Skip("real mount table exceeds bounded profile")
	}
	for _, m := range ms {
		if m.Point != "/" {
			continue
		}
		// Only test pin metadata on the already-existing root; do not statfs any
		// unsupported/pseudo filesystem or create/mount a device.
		fd, err := pinMount(m)
		if err != nil {
			t.Fatal(err)
		}
		_ = syscall.Close(fd)
		m.ID++
		if fd, err = pinMount(m); err == nil {
			_ = syscall.Close(fd)
			t.Fatal("changed mount ID accepted")
		}
		return
	}
	t.Fatal("no current root mount")
}

func TestRealReadBounded(t *testing.T) {
	got := Read(context.Background())
	if len(got.Filesystems) > MaxFilesystems {
		t.Fatal("unbounded output")
	}
	for _, f := range got.Filesystems {
		if _, ok := fsMagic(f.FileSystem); !ok || f.TotalBytes == 0 || f.FreeBytes > f.TotalBytes || f.AvailableBytes > f.FreeBytes ||
			f.UsedBytes != f.TotalBytes-f.FreeBytes {
			t.Fatalf("invalid real row: %+v", f)
		}
	}
}
