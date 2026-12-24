//go:build !linux || (!amd64 && !arm64)

package trash

import "os"

func platformSupported() bool                                  { return false }
func readFlags() int                                           { return os.O_RDONLY }
func getIdentity(os.FileInfo) (identity, error)                { return identity{}, ErrUnavailable }
func renameNoReplace(*os.File, string, *os.File, string) error { return ErrUnavailable }
