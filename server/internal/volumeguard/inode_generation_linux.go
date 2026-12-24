//go:build linux

package volumeguard

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fsGetVersionRequest encodes Linux UAPI FS_IOC_GETVERSION, an _IOR of
// type 'v', number 1, sizeof(long). Generic ABI uses read bit 2 at shift
// 30, MIPS uses 13 size bits and read bit 2 at shift 29.
// See Linux include/uapi/linux/fs.h, asm-generic/ioctl.h and
// arch/mips/include/uapi/asm/ioctl.h. Unknown architectures fail closed.
func fsGetVersionRequest(arch string) (uintptr, bool) {
	switch arch {
	case "amd64", "arm64":
		return 0x80087601, true
	case "386", "arm":
		return 0x80047601, true
	case "mips", "mipsle":
		return 0x40047601, true
	case "mips64", "mips64le":
		return 0x40087601, true
	default:
		return 0, false
	}
}

// inodeGeneration is read-only, on an already pinned verified ext4 directory
// descriptor. The UAPI encodes long but ext4 returns native uint32 generation
// (not mutable i_version). Allocate 8 bytes to handle the encoded size safely
// and reject an unexpected write outside that uint32. Zero/unsupported result
// is not proof; do not substitute ctime, btime, inode alone or a path.
func inodeGeneration(f *os.File) (uint32, error) {
	if f == nil {
		return 0, ErrUnavailable
	}
	request, ok := fsGetVersionRequest(runtime.GOARCH)
	if !ok {
		return 0, ErrUnavailable
	}
	info, e := f.Stat()
	if e != nil || !info.IsDir() {
		return 0, ErrUnavailable
	}
	var fs unix.Statfs_t
	if e = unix.Fstatfs(int(f.Fd()), &fs); e != nil || uint64(fs.Type) != 0xef53 {
		return 0, ErrUnavailable
	}
	const guard = uint32(0x35fe914c)
	value := [2]uint32{0, guard}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), request, uintptr(unsafe.Pointer(&value[0])))
	runtime.KeepAlive(f)
	if errno != 0 || value[0] == 0 || value[1] != guard {
		return 0, ErrUnavailable
	}
	return value[0], nil
}
