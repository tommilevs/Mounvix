//go:build !linux

package peertransport

import "os"

func witnessRootID(*os.Root) (WitnessRootIdentity, error) {
	return WitnessRootIdentity{}, ErrDurableTrustUncertain
}
func openFileWitness(*os.Root, string, bool) (*os.File, error) { return nil, ErrDurableTrustUncertain }
