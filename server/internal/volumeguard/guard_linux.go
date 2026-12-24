package volumeguard

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxMountInfo = 256 << 10

type mountRecord struct {
	id, device, source string
}

var mountEscapes = strings.NewReplacer("\\"+"040", " ", "\\"+"011", "\t", "\\"+"012", "\n", "\\"+"134", "\\")

func mountID(s string) (uint64, error) {
	id, err := strconv.ParseUint(s, 10, 64)
	if err != nil || id == 0 || strconv.FormatUint(id, 10) != s {
		return 0, ErrUnavailable
	}
	return id, nil
}

func deviceNumbers(s string) (uint32, uint32, error) {
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, ErrUnavailable
	}
	major, e1 := strconv.ParseUint(a, 10, 32)
	minor, e2 := strconv.ParseUint(b, 10, 32)
	if e1 != nil || e2 != nil || strconv.FormatUint(major, 10) != a || strconv.FormatUint(minor, 10) != b {
		return 0, 0, ErrUnavailable
	}
	return uint32(major), uint32(minor), nil
}

func matchesDevice(raw uint64, device string) bool {
	major, minor, err := deviceNumbers(device)
	return err == nil && unix.Major(raw) == major && unix.Minor(raw) == minor
}

// mnt_id exists in fdinfo on Linux 3.15+. On older kernels, malformed,
// inaccessible or absent data is unavailable, never a device-only fallback.
func fdMountID(f *os.File) (uint64, error) {
	if f == nil {
		return 0, ErrUnavailable
	}
	info, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if err != nil {
		return 0, ErrUnavailable
	}
	defer info.Close()
	return parseFDInfo(info)
}

func parseFDInfo(r io.Reader) (uint64, error) {
	b, err := io.ReadAll(io.LimitReader(r, 4097))
	if err != nil || len(b) > 4096 {
		return 0, ErrUnavailable
	}
	var id uint64
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "mnt_id:") {
			continue
		}
		if id != 0 {
			return 0, ErrUnavailable
		}
		id, err = mountID(strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:")))
		if err != nil {
			return 0, ErrUnavailable
		}
	}
	if id == 0 {
		return 0, ErrUnavailable
	}
	return id, nil
}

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
		if !strings.HasPrefix(src, "/dev/") || filepath.Clean(src) != src {
			return mountRecord{}, ErrUnavailable
		}
		if _, err = mountID(fields[0]); err != nil {
			return mountRecord{}, ErrUnavailable
		}
		if _, _, err = deviceNumbers(fields[2]); err != nil {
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

func blockStat(st os.FileInfo) (uint64, error) {
	if st == nil || st.Mode()&os.ModeDevice == 0 || st.Mode()&os.ModeCharDevice != 0 {
		return 0, ErrUnavailable
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, ErrUnavailable
	}
	return uint64(stat.Rdev), nil
}

func blockDevice(path string) (uint64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, ErrUnavailable
	}
	return blockStat(st)
}

// SameFilesystem compares device identity of already-open objects.
func SameFilesystem(base, info os.FileInfo) bool {
	if base == nil || info == nil {
		return false
	}
	expected, ok := base.Sys().(*syscall.Stat_t)
	actual, ok2 := info.Sys().(*syscall.Stat_t)
	return ok && ok2 && actual.Dev == expected.Dev
}

// ext4UUID reads just the magic and UUID in the primary ext4 superblock.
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

// Keep the exact opened block source pinned until directory and marker
// admission is complete. Always read its raw UUID, even with udev present.
// A present contradictory UUID symlink remains an additional rejection.
func volumeDevice(m mountRecord, uuid string) (*os.File, uint64, error) {
	fd, err := unix.Open(m.source, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	sourcePin := os.NewFile(uintptr(fd), m.source)
	defer sourcePin.Close()
	// Inspect before opening for data: a substituted character device
	// must never be opened by the raw superblock probe.
	info, err := sourcePin.Stat()
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	expected, err := blockStat(info)
	if err != nil || !matchesDevice(expected, m.device) {
		return nil, 0, ErrUnavailable
	}
	f, err := reopenDescriptor(sourcePin, os.O_RDONLY, 0)
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	info, err = f.Stat()
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	source, err := blockStat(info)
	if err != nil || source != expected || !matchesDevice(source, m.device) {
		return nil, 0, ErrUnavailable
	}
	mapping := filepath.Join("/dev/disk/by-uuid", uuid)
	if _, err = os.Lstat(mapping); err == nil {
		mapped, err := blockDevice(mapping)
		if err != nil || mapped != source {
			return nil, 0, ErrUnavailable
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrUnavailable
	}
	found, err := ext4UUID(f)
	if err != nil || found != uuid {
		return nil, 0, ErrUnavailable
	}
	ok = true
	return f, source, nil
}

func openVolume(id Identity) (*PinnedRoot, error) {
	first, err := currentMount(id.MountPoint)
	if err != nil {
		return nil, ErrUnavailable
	}
	device, expected, err := volumeDevice(first, id.UUID)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer device.Close()
	resolved, err := filepath.EvalSymlinks(id.MountPoint)
	if err != nil || resolved != id.MountPoint {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(id.MountPoint)
	if err != nil {
		return nil, ErrUnavailable
	}
	dir, err := root.Open(".")
	root.Close()
	if err != nil {
		return nil, ErrUnavailable
	}
	p, err := PinDirectory(dir, id.Marker)
	if err != nil {
		dir.Close()
		return nil, ErrUnavailable
	}
	info, ok := p.base.Sys().(*syscall.Stat_t)
	expectedMount, err := mountID(first.id)
	if err != nil || !ok || uint64(info.Dev) != expected || !matchesDevice(uint64(info.Dev), first.device) || p.mountID != expectedMount {
		p.Close()
		return nil, ErrUnavailable
	}
	last, err := currentMount(id.MountPoint)
	found, uuidErr := ext4UUID(device)
	if err != nil || last != first || uuidErr != nil || found != id.UUID || p.VerifyMarker() != nil {
		p.Close()
		return nil, ErrUnavailable
	}
	return p, nil
}

// verifyMarker is retained for isolated unprivileged parser/marker tests.
func verifyMarker(root *os.Root, expected string) error {
	dir, err := root.Open(".")
	if err != nil {
		return ErrUnavailable
	}
	p, err := PinDirectory(dir, expected)
	if err != nil {
		dir.Close()
		return err
	}
	defer p.Close()
	return p.VerifyMarker()
}
