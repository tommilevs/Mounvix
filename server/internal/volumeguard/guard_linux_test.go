package volumeguard

import (
	"bytes"
	"encoding/hex"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const validMarker = "0123456789abcdef0123456789abcdef"

func TestExactMountRejectsAbsentAmbiguousAndWrongFilesystem(t *testing.T) {
	good := "42 11 8:2 / /tmp/usb rw,relatime - ext4 /dev/sda2 rw\n"
	valid, err := exactMount(strings.NewReader(good), "/tmp/usb")
	if err != nil || valid.id != "42" || valid.source != "/dev/sda2" {
		t.Fatalf("valid mount: %v", err)
	}
	for _, input := range []string{"", strings.ReplaceAll(good, "/tmp/usb", "/tmp/other"), good + good, good + "43 42 0:7 / /tmp/usb/sub rw - tmpfs tmpfs rw\n", strings.ReplaceAll(good, "ext4", "nfs"), strings.ReplaceAll(good, " / /tmp/usb", " /subdir /tmp/usb"), strings.ReplaceAll(good, "/dev/sda2", "none"), strings.Repeat("x", maxMountInfo+1)} {
		if _, err := exactMount(strings.NewReader(input), "/tmp/usb"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("invalid mount accepted: %v", err)
		}
	}
	if _, err := exactMount(strings.NewReader(strings.ReplaceAll(good, "/tmp/usb", `/tmp/usb\040disk`)), "/tmp/usb disk"); err != nil {
		t.Fatalf("escaped mount: %v", err)
	}
}

func TestMarkerReadOnlyAndRejectsWrongType(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	p := filepath.Join(dir, MarkerName)
	if !errors.Is(verifyMarker(root, validMarker), ErrUnavailable) {
		t.Fatal("missing marker accepted")
	}
	if err = os.WriteFile(p, []byte(validMarker+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = verifyMarker(root, validMarker); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(verifyMarker(root, strings.Repeat("a", 32)), ErrUnavailable) {
		t.Fatal("wrong marker accepted")
	}
	if err = os.WriteFile(p, []byte(strings.Repeat("a", 128)), 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(verifyMarker(root, validMarker), ErrUnavailable) {
		t.Fatal("oversized marker accepted")
	}
	if err = os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "other"), []byte(validMarker), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("other", p); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(verifyMarker(root, validMarker), ErrUnavailable) {
		t.Fatal("symlink accepted")
	}
	if err = os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err = syscall.Mkfifo(p, 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(verifyMarker(root, validMarker), ErrUnavailable) {
		t.Fatal("FIFO accepted")
	}
}

func TestUnmountedDirectoryWithMatchingMarkerFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, MarkerName), []byte(validMarker), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := Open(Identity{MountPoint: dir, UUID: "12345678-1234-1234-1234-123456789abc", Marker: validMarker})
	if root != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatal("ordinary directory accepted as volume")
	}
}

func TestExt4UUIDReadOnlyParser(t *testing.T) {
	b := make([]byte, 1152)
	b[1024+0x38] = 0x53
	b[1024+0x39] = 0xef
	u, _ := hex.DecodeString("12345678123412341234123456789abc")
	copy(b[1024+0x68:1024+0x78], u)
	expected := "12345678-1234-1234-1234-123456789abc"
	if got, err := ext4UUID(bytes.NewReader(b)); err != nil || got != expected {
		t.Fatalf("UUID=%q err=%v", got, err)
	}
	for _, bad := range [][]byte{b[:1100], make([]byte, 1152)} {
		if _, err := ext4UUID(bytes.NewReader(bad)); !errors.Is(err, ErrUnavailable) {
			t.Fatal("invalid superblock accepted")
		}
	}
	// Real superblock generated inside disposable regular fixture; no loop
	// device, mount, sudo or real user disk access.
	mkfs, err := exec.LookPath("mkfs.ext4")
	if err != nil {
		t.Skip("mkfs.ext4 fixture tool absent")
	}
	p := filepath.Join(t.TempDir(), "fixture.img")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(16 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if out, err := exec.Command(mkfs, "-F", "-q", "-U", expected, p).CombinedOutput(); err != nil {
		t.Fatalf("fixture mkfs: %v %s", err, out)
	}
	f, err = os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, err := ext4UUID(f); err != nil || got != expected {
		t.Fatalf("real ext4 image UUID=%q err=%v", got, err)
	}
}

func TestMountInfoAndFDInfoIdentity(t *testing.T) {
	if !matchesDevice(unix.Mkdev(8, 2), "8:2") || matchesDevice(unix.Mkdev(8, 3), "8:2") {
		t.Fatal("device numbers not compared")
	}
	for _, bad := range []string{"", "x:2", "8:-1", "8:2:1", "08:2", "8:4294967296"} {
		if _, _, err := deviceNumbers(bad); err == nil {
			t.Fatalf("invalid device accepted %q", bad)
		}
	}
	if got, err := parseFDInfo(strings.NewReader("pos:\t0\nmnt_id:\t42\nino:\t1\n")); err != nil || got != 42 {
		t.Fatalf("fdinfo = %d, %v", got, err)
	}
	for _, bad := range []string{"", "mnt_id: 0", "mnt_id: 42\nmnt_id: 43", "mnt_id: -1", "mnt_id: 42\n" + strings.Repeat("x", 4096)} {
		if _, err := parseFDInfo(strings.NewReader(bad)); err == nil {
			t.Fatalf("invalid fdinfo accepted")
		}
	}
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if _, err = fdMountID(dir); err != nil {
		t.Fatalf("local real descriptor mnt_id: %v", err)
	}
}

func TestPinnedMarkerSwapAndSymlinkParent(t *testing.T) {
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, MarkerName), []byte(validMarker), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(base)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PinDirectory(dir, validMarker)
	if err != nil {
		dir.Close()
		t.Fatal(err)
	}
	defer p.Close()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if f, err := p.OpenFile("link/canary", os.O_CREATE|os.O_WRONLY, 0600); err == nil {
		f.Close()
		t.Fatal("symlink prefix accepted")
	}
	if err = p.Mkdir("link/newdir", 0700); err == nil {
		t.Fatal("symlink mkdir accepted")
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 0 {
		t.Fatal("outside changed")
	}
	if err = os.Rename(filepath.Join(base, MarkerName), filepath.Join(base, "old-marker")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, MarkerName), []byte(validMarker), 0600); err != nil {
		t.Fatal(err)
	}
	if err = p.VerifyMarker(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("same-value replaced marker accepted: %v", err)
	}
	if f, err := p.OpenFile("unexpected", os.O_CREATE|os.O_WRONLY, 0600); err == nil {
		f.Close()
		t.Fatal("mutation after marker replacement succeeded")
	}
	if _, err = os.Stat(filepath.Join(base, "unexpected")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("mutation after replaced marker")
	}
}
