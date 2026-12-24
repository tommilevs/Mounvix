//go:build !linux || (!amd64 && !arm64)

package volumeguard

import (
	"errors"
	"os"
)

var ErrVersionObjectsCleanupUncertain = errors.New("version object stage cleanup uncertain")

type VersionObjectRoot struct{}

func OpenVersionObjects(*PinnedRoot, func() error) (*VersionObjectRoot, error) {
	return nil, ErrUnavailable
}
func (*VersionObjectRoot) Close() error                          { return ErrUnavailable }
func (*VersionObjectRoot) Verify() error                         { return ErrUnavailable }
func (*VersionObjectRoot) FreeAtLeast(uint64) error              { return ErrUnavailable }
func (*VersionObjectRoot) StatEntry(string) (os.FileInfo, error) { return nil, ErrUnavailable }
func (*VersionObjectRoot) Entries(int) ([]os.DirEntry, error)    { return nil, ErrUnavailable }
func (*VersionObjectRoot) SyncStage() error                      { return ErrUnavailable }
func (*VersionObjectRoot) CreateScratch(string) error            { return ErrUnavailable }
func (*VersionObjectRoot) CreateScratchFile(string, string) (*os.File, error) {
	return nil, ErrUnavailable
}
func (*VersionObjectRoot) OpenSealed(string, string) (*os.File, error) { return nil, ErrUnavailable }
func (*VersionObjectRoot) CheckComplete(string) error                  { return ErrUnavailable }
func (*VersionObjectRoot) Publish(string) error                        { return ErrUnavailable }

func OpenExistingVersionObjects(*PinnedRoot, func() error) (*VersionObjectRoot, error) {
	return nil, ErrUnavailable
}
func (*VersionObjectRoot) PublishRestore(string, string, *os.File) error { return ErrUnavailable }
func (*VersionObjectRoot) CompleteRestore(string) error                  { return ErrUnavailable }
func (*VersionObjectRoot) CheckRestoreReceipt(string) error              { return ErrUnavailable }
