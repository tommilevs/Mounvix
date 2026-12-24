//go:build !linux

package volumeguard

import (
	"errors"
	"os"
)

var ErrUploadStageCleanupUncertain = errors.New("upload stage cleanup uncertain")

type UploadRoot struct{}

func (*PinnedRoot) VerifyAttached(Identity) error                       { return ErrUnavailable }
func OpenUploadRoot(*PinnedRoot, func() error) (*UploadRoot, error)     { return nil, ErrUnavailable }
func (*UploadRoot) Close() error                                        { return ErrUnavailable }
func (*UploadRoot) Verify() error                                       { return ErrUnavailable }
func (*UploadRoot) FreeAtLeast(uint64) error                            { return ErrUnavailable }
func (*UploadRoot) Lstat(string) (os.FileInfo, error)                   { return nil, ErrUnavailable }
func (*UploadRoot) Open(string) (*os.File, error)                       { return nil, ErrUnavailable }
func (*UploadRoot) OpenFile(string, int, os.FileMode) (*os.File, error) { return nil, ErrUnavailable }
func (*UploadRoot) Mkdir(string, os.FileMode) error                     { return ErrUnavailable }
func (*UploadRoot) Remove(string) error                                 { return ErrUnavailable }
func (*UploadRoot) Rename(string, string) error                         { return ErrUnavailable }
func (*UploadRoot) Link(string, string) error                           { return ErrUnavailable }
func (*UploadRoot) LinkVerified(string, string, *os.File) error         { return ErrUnavailable }

func (*UploadRoot) ValidateDataLink(string, string, string, bool, bool) error { return ErrUnavailable }
