//go:build linux

package syscapacity

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// O_PATH is 0x200000 on Linux arm/arm64/mips/mipsle/amd64. It pins a
// kernel mount without opening the directory for reads. Available on kernel
// 3.6+ with FD mount IDs in fdinfo on 3.15+; unknown ID fails closed.
const linuxOPath = 0x200000

func boundedRead(p string, max int) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errors.New("proc file exceeds limit")
	}
	return b, nil
}

func readMountTable() ([]mount, error) {
	b, err := boundedRead("/proc/self/mountinfo", maxMountBytes)
	if err != nil {
		return nil, err
	}
	return parseMounts(b)
}

func fdMountID(data []byte) (uint64, error) {
	var id uint64
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "mnt_id:" {
			continue
		}
		if len(f) != 2 || id != 0 {
			return 0, errors.New("ambiguous mount ID")
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil || v == 0 {
			return 0, errors.New("invalid mount ID")
		}
		id = v
	}
	if id == 0 {
		return 0, errors.New("mount ID unavailable")
	}
	return id, nil
}

func deviceNumbers(dev uint64) (uint32, uint32) {
	// Linux major/minor encoding (gnu_dev_major/minor).
	major := uint32((dev>>8)&0xfff | (dev>>32)&0xfffff000)
	minor := uint32(dev&0xff | (dev>>12)&0xffffff00)
	return major, minor
}

func pinMount(m mount) (int, error) {
	fd, err := syscall.Open(m.Point, linuxOPath|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	valid := false
	defer func() {
		if !valid {
			_ = syscall.Close(fd)
		}
	}()
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return -1, errors.New("mount descriptor is not a directory")
	}
	maj, min := deviceNumbers(uint64(st.Dev))
	if maj != m.Major || min != m.Minor {
		return -1, errors.New("mount device changed")
	}
	b, err := boundedRead(filepath.Join("/proc/self/fdinfo", strconv.Itoa(fd)), 4096)
	if err != nil {
		return -1, err
	}
	id, err := fdMountID(b)
	if err != nil || id != m.ID {
		return -1, errors.New("mount ID changed or unavailable")
	}
	valid = true
	return fd, nil
}

func statPinned(fd int, m mount) (Filesystem, error) {
	var fs syscall.Statfs_t
	if err := syscall.Fstatfs(fd, &fs); err != nil {
		return Filesystem{}, err
	}
	magic, ok := fsMagic(m.Kind)
	if !ok || uint32(fs.Type) != magic {
		return Filesystem{}, errors.New("filesystem type mismatch")
	}
	unit := uint64(fs.Frsize)
	if unit == 0 {
		unit = uint64(fs.Bsize)
	}
	return capacity(m, unit, uint64(fs.Blocks), uint64(fs.Bfree), uint64(fs.Bavail))
}

func readPlatform(ctx context.Context) Snapshot {
	return collect(ctx, operations{read: readMountTable, pin: pinMount, stat: statPinned, close: func(fd int) { _ = syscall.Close(fd) }})
}
