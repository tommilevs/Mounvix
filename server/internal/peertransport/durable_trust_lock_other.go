//go:build !linux

package peertransport

import "os"

func lockDurableTrust(*os.Root) (*os.File, os.FileInfo, error) {
	return nil, nil, ErrDurableTrustUncertain
}
func openDurableTrustFile(*os.Root, string, bool) (*os.File, error) {
	return nil, ErrDurableTrustUncertain
}
