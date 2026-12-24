//go:build !linux

package volumeguard

import "os"

func openVolume(Identity) (*os.Root, error) { return nil, ErrUnavailable }

func SameFilesystem(os.FileInfo, os.FileInfo) bool { return false }
func OpenFlags(flag int) int                       { return flag }
