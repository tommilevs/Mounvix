//go:build !linux

package volumeguard

import "os"

func (*PinnedRoot) OpenDirectoryRoot(string) (*os.Root, error)           { return nil, ErrUnavailable }
func (*PinnedRoot) VerifyDirectoryRoot(string, *os.Root) (uint64, error) { return 0, ErrUnavailable }
