//go:build !linux

package volumeguard

import "os"

func (*PinnedRoot) VerifiedMountInstance() (uint64, error) { return 0, ErrUnavailable }
func (*PinnedRoot) VerifyCurrentMount(Identity) error      { return ErrUnavailable }
func SameProofMetadata(os.FileInfo, os.FileInfo) bool      { return false }
