//go:build !linux

package fileversions

import "os"

func privateState(os.FileInfo, bool) bool { return false }
func lockDirectory(*os.File) error        { return ErrUnavailable }
