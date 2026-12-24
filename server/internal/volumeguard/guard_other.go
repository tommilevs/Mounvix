//go:build !linux

package volumeguard

import "os"

func openVolume(Identity) (*PinnedRoot, error)                          { return nil, ErrUnavailable }
func PinDirectory(*os.File, string) (*PinnedRoot, error)                { return nil, ErrUnavailable }
func SameFilesystem(os.FileInfo, os.FileInfo) bool                      { return false }
func (*PinnedRoot) VerifyMarker() error                                 { return ErrUnavailable }
func (*PinnedRoot) Stat(string) (os.FileInfo, error)                    { return nil, ErrUnavailable }
func (*PinnedRoot) StatChild(*os.File, string) (os.FileInfo, error)     { return nil, ErrUnavailable }
func (*PinnedRoot) OpenFile(string, int, os.FileMode) (*os.File, error) { return nil, ErrUnavailable }
func (*PinnedRoot) Mkdir(string, os.FileMode) error                     { return ErrUnavailable }
func (*PinnedRoot) Remove(string) error                                 { return ErrUnavailable }
func (*PinnedRoot) Rename(string, string) error                         { return ErrUnavailable }
