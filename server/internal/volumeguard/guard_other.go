//go:build !linux

package volumeguard

import "os"

func openVolume(Identity) (*os.Root, error) { return nil, ErrUnavailable }
