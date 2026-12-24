//go:build !linux

package volumeguard

import (
	"errors"
	"os"
)

var ErrTrashStageCleanupUncertain = errors.New("trash stage cleanup uncertain")

type TrashRoot struct{}

func (*PinnedRoot) VerifyTrashAttached(Identity) error                 { return ErrUnavailable }
func OpenTrashRoot(*PinnedRoot, func() error) (*TrashRoot, error)      { return nil, ErrUnavailable }
func (*TrashRoot) Close() error                                        { return ErrUnavailable }
func (*TrashRoot) Verify() error                                       { return ErrUnavailable }
func (*TrashRoot) FreeAtLeast(uint64) error                            { return ErrUnavailable }
func (*TrashRoot) Lstat(string) (os.FileInfo, error)                   { return nil, ErrUnavailable }
func (*TrashRoot) Stat(string) (os.FileInfo, error)                    { return nil, ErrUnavailable }
func (*TrashRoot) Open(string) (*os.File, error)                       { return nil, ErrUnavailable }
func (*TrashRoot) OpenFile(string, int, os.FileMode) (*os.File, error) { return nil, ErrUnavailable }
func (*TrashRoot) Mkdir(string, os.FileMode) error                     { return ErrUnavailable }
func (*TrashRoot) Remove(string) error                                 { return ErrUnavailable }
func (*TrashRoot) Rename(string, string) error                         { return ErrUnavailable }
