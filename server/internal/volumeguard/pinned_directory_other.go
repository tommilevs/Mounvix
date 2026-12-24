//go:build !linux

package volumeguard

import "os"

func (*PinnedRoot) OpenDirectoryRoot(string) (*os.Root, error)           { return nil, ErrUnavailable }
func (*PinnedRoot) VerifyDirectoryRoot(string, *os.Root) (uint64, error) { return 0, ErrUnavailable }

func (*PinnedRoot) VerifyDirectoryStamp(string, *os.Root) (DirectoryStamp, error) {
	return DirectoryStamp{}, ErrUnavailable
}
