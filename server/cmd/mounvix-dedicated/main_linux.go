//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/tommilevs/Mounvix/server/internal/dedicatedrunner"
)

func run() int {
	manifest := flag.Int("manifest-fd", -1, "inherited private manifest pipe FD")
	lease := flag.Int("lease-fd", -1, "inherited supervisor Unix packet FD")
	listener := flag.Int("listener-fd", -1, "inherited loopback TCP listener FD")
	flag.Parse()
	if flag.NArg() != 0 || *manifest < 3 || *lease < 3 || *listener < 3 || *manifest == *lease || *manifest == *listener || *lease == *listener {
		return 2
	}
	// Only inherited exact descriptors; no default path, no new listener.
	m, e := dedicatedrunner.OpenManifestPipeFD(*manifest)
	if e != nil {
		return 2
	}
	l := os.NewFile(uintptr(*lease), "lease")
	s := os.NewFile(uintptr(*listener), "listener")
	if m == nil || l == nil || s == nil {
		return 2
	}
	defer m.Close()
	defer l.Close()
	defer s.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if dedicatedrunner.ServeInherited(ctx, m, l, s) != nil {
		return 1
	}
	return 0
}
func main() {
	code := run()
	if code != 0 {
		fmt.Fprintln(os.Stderr, "dedicated runner unavailable")
	}
	os.Exit(code)
}
