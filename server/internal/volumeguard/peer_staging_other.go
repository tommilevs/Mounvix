//go:build !linux

package volumeguard

import "os"

func (*PinnedRoot) OpenPeerStagingRoot() (*os.Root, error)         { return nil, ErrUnavailable }
func (*PinnedRoot) VerifyPeerStagingRoot(*os.Root) (uint64, error) { return 0, ErrUnavailable }
