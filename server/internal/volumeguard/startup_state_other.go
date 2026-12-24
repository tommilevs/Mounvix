//go:build !linux

package volumeguard

func CheckPrivateStatePaths([]*PinnedRoot, []PrivateStatePath) error { return ErrUnavailable }
