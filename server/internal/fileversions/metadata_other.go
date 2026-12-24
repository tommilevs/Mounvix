//go:build !linux || (!amd64 && !arm64)

package fileversions

import "os"

func applyVersionMetadata(*os.File, FileMetadata) error { return ErrUnavailable }
