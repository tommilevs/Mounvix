//go:build !linux

package streamzip

import (
	"io/fs"
	"os"
)

const platformSupported = false

func identity(*os.File, fs.FileInfo) (sourceIdentity, error) { return sourceIdentity{}, ErrUnsupported }
func openChild(*os.File, string, string, sourceIdentity, Authorize) (*os.File, fs.FileInfo, error) {
	return nil, nil, ErrUnsupported
}
