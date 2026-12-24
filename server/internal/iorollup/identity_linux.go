//go:build linux

package iorollup

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func readSmall(p string, max int) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if e != nil || len(b) > max {
		return "", errors.New("identity unavailable")
	}
	return strings.TrimSpace(string(b)), nil
}
func platformBootID() string {
	s, e := readSmall("/proc/sys/kernel/random/boot_id", 64)
	if e != nil || !validBoot(s) {
		return ""
	}
	return s
}
func platformNetworkIDs() map[string]string {
	const root = "/sys/class/net"
	out := map[string]string{}
	f, e := os.Open(root)
	if e != nil {
		return out
	}
	defer f.Close()
	names, e := f.Readdirnames(MaxInputCounters + 1)
	if e != nil && !errors.Is(e, io.EOF) || len(names) > MaxInputCounters {
		return out
	}
	seen := map[string]string{}
	ambiguous := map[string]bool{}
	for _, name := range names {
		if !validName(name) {
			continue
		}
		s, e := readSmall(filepath.Join(root, name, "ifindex"), 32)
		if e != nil || !validDecimal(s, 32, true) {
			continue
		}
		n, _ := strconv.ParseUint(s, 10, 32)
		id := "ifindex:" + strconv.FormatUint(n, 10)
		if old, ok := seen[id]; ok {
			delete(out, old)
			ambiguous[id] = true
		}
		seen[id] = name
		if !ambiguous[id] {
			out[name] = id
		}
	}
	return out
}
