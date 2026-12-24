//go:build !linux

package volumeguard

import "os"

func (*PinnedRoot) OpenArchiveRoot() (*os.Root, error) { return nil, ErrUnavailable }
