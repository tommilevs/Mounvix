//go:build !linux

package sysbusy

import "context"

func readPlatform(context.Context) Snapshot { return Snapshot{} }
