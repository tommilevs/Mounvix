//go:build !linux || (!amd64 && !arm64)

package peertransfer

import "os"

// Unsupported systems abort before staging. No weaker publication fallback.
func verifyDirectories(*os.File, *os.File) error               { return ErrUnavailable }
func freeBytes(*os.File) (uint64, error)                       { return 0, ErrUnavailable }
func renameNoReplace(*os.File, string, *os.File, string) error { return ErrUnavailable }
