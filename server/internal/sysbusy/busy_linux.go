//go:build linux

package sysbusy

import (
	"context"
	"io"
	"os"
	"time"
)

func readPlatform(ctx context.Context) Snapshot {
	start := time.Now()
	f, err := os.Open("/proc/diskstats")
	if err != nil {
		return Snapshot{}
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxDiskstatsBytes+1))
	end := time.Now()
	if err != nil || ctx.Err() != nil || end.Sub(start) > 2*time.Second {
		return Snapshot{}
	}
	// Use midpoint of bounded read window for actual elapsed sample time.
	return parseDiskstats(b, start.Add(end.Sub(start)/2))
}
