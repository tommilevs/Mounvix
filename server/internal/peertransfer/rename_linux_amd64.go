//go:build linux && amd64

package peertransfer

// Linux UAPI asm/unistd_64.h __NR_renameat2 (syscall package has no constant).
const sysRenameat2 = 316
