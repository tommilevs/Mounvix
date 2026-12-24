// Read bounded Linux block and network byte counters. No I/O is generated on user files.
package sysmetrics

import (
	"bufio"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const maxIOProcBytes = 128 * 1024
const maxBlockNames = 128
const MaxIOCounters = 64

type IOCounter struct {
	Identity string
	InBytes  uint64
	OutBytes uint64
}

type IOCounterSet struct {
	Counters  map[string]IOCounter
	Available bool
	Partial   bool
}

type IOSnapshot struct {
	Disk    IOCounterSet
	Network IOCounterSet
}

func readIOFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxIOProcBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxIOProcBytes {
		return nil, errors.New("counter file exceeds limit")
	}
	return b, nil
}

func validCounterName(s string) bool {
	if len(s) == 0 || len(s) > 32 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':') {
			return false
		}
	}
	return true
}

// sysfs /block lists whole block devices, not their partitions.
// Device rows are never summed; logical and physical devices can overlap.
func wholeBlockNames(sysRoot string) (map[string]bool, error) {
	f, err := os.Open(filepath.Join(sysRoot, "block"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxBlockNames + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxBlockNames {
		return nil, errors.New("too many block devices")
	}
	result := make(map[string]bool, len(names))
	for _, n := range names {
		if validCounterName(n) && !strings.HasPrefix(n, "loop") && !strings.HasPrefix(n, "ram") && !strings.HasPrefix(n, "zram") {
			result[n] = true
		}
	}
	return result, nil
}

// Cap deterministic output even if a kernel exposes many interfaces/devices.
func limitedCounters(c map[string]IOCounter, partial bool) IOCounterSet {
	if len(c) > MaxIOCounters {
		keys := make([]string, 0, len(c))
		for k := range c {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys[MaxIOCounters:] {
			delete(c, k)
		}
		partial = true
	}
	return IOCounterSet{Counters: c, Available: true, Partial: partial}
}

func parseDiskCounters(data []byte, whole map[string]bool) IOCounterSet {
	m := make(map[string]IOCounter)
	partial := false
	scan := bufio.NewScanner(strings.NewReader(string(data)))
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) < 3 || !whole[f[2]] {
			continue
		}
		if len(f) < 10 {
			partial = true
			continue
		}
		major, e0 := strconv.ParseUint(f[0], 10, 32)
		minor, e1 := strconv.ParseUint(f[1], 10, 32)
		read, e2 := strconv.ParseUint(f[5], 10, 64)
		written, e3 := strconv.ParseUint(f[9], 10, 64)
		if e0 != nil || e1 != nil || e2 != nil || e3 != nil || read > math.MaxUint64/512 || written > math.MaxUint64/512 {
			partial = true
			continue
		}
		if _, exists := m[f[2]]; exists {
			partial = true
			delete(m, f[2])
			continue
		}
		// Linux diskstats sector counters use 512-byte accounting sectors.
		m[f[2]] = IOCounter{Identity: strconv.FormatUint(major, 10) + ":" + strconv.FormatUint(minor, 10), InBytes: read * 512, OutBytes: written * 512}
	}
	if scan.Err() != nil {
		return IOCounterSet{}
	}
	return limitedCounters(m, partial)
}

func parseNetworkCounters(data []byte) IOCounterSet {
	m := make(map[string]IOCounter)
	partial := false
	scan := bufio.NewScanner(strings.NewReader(string(data)))
	for scan.Scan() {
		line := scan.Text()
		colon := strings.LastIndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		f := strings.Fields(line[colon+1:])
		if !validCounterName(name) || len(f) < 16 {
			partial = true
			continue
		}
		rx, e0 := strconv.ParseUint(f[0], 10, 64)
		tx, e1 := strconv.ParseUint(f[8], 10, 64)
		if e0 != nil || e1 != nil {
			partial = true
			continue
		}
		if _, exists := m[name]; exists {
			partial = true
			delete(m, name)
			continue
		}
		m[name] = IOCounter{Identity: name, InBytes: rx, OutBytes: tx}
	}
	if scan.Err() != nil {
		return IOCounterSet{}
	}
	return limitedCounters(m, partial)
}

// ReadIO is independent of CPU/memory availability. Failed sources remain unavailable.
func ReadIO(procRoot, sysRoot string) IOSnapshot {
	var s IOSnapshot
	if procRoot == "" || sysRoot == "" {
		return s
	}
	if names, err := wholeBlockNames(sysRoot); err == nil {
		if data, err := readIOFile(filepath.Join(procRoot, "diskstats")); err == nil {
			s.Disk = parseDiskCounters(data, names)
		}
	}
	if data, err := readIOFile(filepath.Join(procRoot, "net", "dev")); err == nil {
		s.Network = parseNetworkCounters(data)
	}
	return s
}
