//go:build !linux || (!amd64 && !arm64)

package fileversions

import "os"

func fileStamp(os.FileInfo) (objectStamp, error) { return objectStamp{}, ErrUnavailable }
