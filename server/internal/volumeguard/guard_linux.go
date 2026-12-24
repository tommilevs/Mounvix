package volumeguard

import (
	"bufio"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxMountInfo = 256 << 10

type mountRecord struct {
	id, device, source string
}

var mountEscapes = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)

// exactMount rejects ambiguous stacked mounts, bind-mounted subdirectories,
// and network/pseudo filesystems. The current supported profile is ext4.
func exactMount(input io.Reader, mountPoint string) (mountRecord, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxMountInfo+1))
	if err != nil || len(data) > maxMountInfo {
		return mountRecord{}, ErrUnavailable
	}
	var result mountRecord
	count := 0
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return mountRecord{}, ErrUnavailable
		}
		point := mountEscapes.Replace(fields[4])
		if strings.HasPrefix(point, mountPoint+"/") {
			return mountRecord{}, ErrUnavailable
		}
		if point != mountPoint {
			continue
		}
		count++
		sep := 6
		for sep < len(fields) && fields[sep] != "-" {
			sep++
		}
		if sep+3 >= len(fields) || fields[3] != "/" || fields[sep+1] != "ext4" {
			return mountRecord{}, ErrUnavailable
		}
		src := mountEscapes.Replace(fields[sep+2])
		if !strings.HasPrefix(src, "/dev/") {
			return mountRecord{}, ErrUnavailable
		}
		result = mountRecord{id: fields[0], device: fields[2], source: src}
	}
	if scanner.Err() != nil || count != 1 {
		return mountRecord{}, ErrUnavailable
	}
	return result, nil
}

func currentMount(path string) (mountRecord, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return mountRecord{}, ErrUnavailable
	}
	defer f.Close()
	return exactMount(f, path)
}

func blockDevice(path string) (uint64, error) {
	st, err := os.Stat(path)
	if err != nil || st.Mode()&os.ModeDevice == 0 || st.Mode()&os.ModeCharDevice != 0 {
		return 0, ErrUnavailable
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, ErrUnavailable
	}
	return uint64(stat.Rdev), nil
}

// SameFilesystem reports whether an already-open object belongs to the anchored volume.
func SameFilesystem(base, info os.FileInfo) bool {
	if base == nil || info == nil {
		return false
	}
	expected, ok := base.Sys().(*syscall.Stat_t)
	actual, ok2 := info.Sys().(*syscall.Stat_t)
	return ok && ok2 && actual.Dev == expected.Dev
}

// OpenFlags prevents a replaced FIFO from blocking while checking the opened inode.
func OpenFlags(flag int) int { return flag | syscall.O_NONBLOCK | syscall.O_NOFOLLOW }

func rootDevice(root *os.Root) (uint64, error) {
	st, err := root.Stat(".")
	if err != nil || !st.IsDir() {
		return 0, ErrUnavailable
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, ErrUnavailable
	}
	return uint64(stat.Dev), nil
}

func verifyMarker(root *os.Root, expected string) error {
	before, err := root.Lstat(MarkerName)
	if err != nil || !before.Mode().IsRegular() || before.Size() > 65 {
		return ErrUnavailable
	}
	// Nonblocking prevents a replaced marker FIFO from hanging the check.
	f, err := root.OpenFile(MarkerName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrUnavailable
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65 || !os.SameFile(before, st) {
		return ErrUnavailable
	}
	b, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil || len(b) > 65 || strings.TrimSuffix(string(b), "\n") != expected {
		return ErrUnavailable
	}
	after, err := root.Lstat(MarkerName)
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(st, after) {
		return ErrUnavailable
	}
	return nil
}

// ext4UUID reads just the magic and UUID in the primary ext4 superblock.
// No filesystem walk, subprocess, mount command or write is performed.
func ext4UUID(r io.ReaderAt) (string, error) {
	var b [128]byte
	n, err := r.ReadAt(b[:], 1024)
	if err != nil || n != len(b) || b[0x38] != 0x53 || b[0x39] != 0xef {
		return "", ErrUnavailable
	}
	h := hex.EncodeToString(b[0x68:0x78])
	if h == "00000000000000000000000000000000" {
		return "", ErrUnavailable
	}
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Keenetic/Entware does not necessarily create /dev/disk/by-uuid.
// When the mapping is genuinely absent, probe the exact kernel-reported
// mounted block device read-only and verify its device number after open.
// Never fall back on a present-but-invalid or contradictory UUID symlink.
func volumeDevice(m mountRecord, uuid string) (uint64, error) {
	source, err := blockDevice(m.source)
	if err != nil {
		return 0, ErrUnavailable
	}
	mapping := filepath.Join("/dev/disk/by-uuid", uuid)
	if _, err = os.Lstat(mapping); err == nil {
		expected, err := blockDevice(mapping)
		if err != nil || expected != source {
			return 0, ErrUnavailable
		}
		return source, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, ErrUnavailable
	}
	f, err := os.OpenFile(m.source, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, ErrUnavailable
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice != 0 {
		return 0, ErrUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(st.Rdev) != source {
		return 0, ErrUnavailable
	}
	found, err := ext4UUID(f)
	if err != nil || found != uuid {
		return 0, ErrUnavailable
	}
	return source, nil
}

func openVolume(id Identity) (*os.Root, error) {
	first, err := currentMount(id.MountPoint)
	if err != nil {
		return nil, ErrUnavailable
	}
	expected, err := volumeDevice(first, id.UUID)
	if err != nil {
		return nil, ErrUnavailable
	}
	resolved, err := filepath.EvalSymlinks(id.MountPoint)
	if err != nil || resolved != id.MountPoint {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(id.MountPoint)
	if err != nil {
		return nil, ErrUnavailable
	}
	actual, err := rootDevice(root)
	if err != nil || actual != expected || verifyMarker(root, id.Marker) != nil {
		root.Close()
		return nil, ErrUnavailable
	}
	last, err := currentMount(id.MountPoint)
	if err != nil || last != first {
		root.Close()
		return nil, ErrUnavailable
	}
	return root, nil
}
