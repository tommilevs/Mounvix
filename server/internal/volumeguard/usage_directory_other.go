//go:build !linux

package volumeguard

import "os"

func (*PinnedRoot) OpenUsageDirectory(string, os.FileInfo) (*os.File, error) {
	return nil, ErrUnavailable
}
