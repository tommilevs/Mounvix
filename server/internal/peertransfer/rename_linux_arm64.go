//go:build linux && arm64

package peertransfer

// Linux UAPI asm-generic/unistd.h __NR_renameat2, used by arm64.
const sysRenameat2 = 276
