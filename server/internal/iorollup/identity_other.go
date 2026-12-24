//go:build !linux

package iorollup

func platformBootID() string                { return "" }
func platformNetworkIDs() map[string]string { return nil }
