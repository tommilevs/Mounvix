// Package sysmetrics reads a bounded, read-only snapshot of Linux CPU and memory counters.
package sysmetrics

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const maxSampleInterval = 2 * time.Second

// MemorySnapshot contains byte-based physical-memory totals from /proc/meminfo.
type MemorySnapshot struct {
	TotalBytes     uint64  `json:"total_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	UsedPercent    float64 `json:"used_percent"`
}

// Snapshot is one read-only system metrics sample.
type Snapshot struct {
	SampledAt   time.Time      `json:"sampled_at"`
	CPUPercent  float64        `json:"cpu_percent"`
	LoadAverage [3]float64     `json:"load_average"`
	Memory      MemorySnapshot `json:"memory"`
}

type cpuCounters struct {
	total uint64
	idle  uint64
}

// Collect reads Linux procfs and samples aggregate CPU busy time over interval.
func Collect(ctx context.Context, procRoot string, interval time.Duration) (Snapshot, error) {
	if ctx == nil {
		return Snapshot{}, errors.New("metrics context is required")
	}
	if procRoot == "" {
		return Snapshot{}, errors.New("procfs root is required")
	}
	if interval < 0 || interval > maxSampleInterval {
		return Snapshot{}, fmt.Errorf("CPU sample interval must be between 0 and %s", maxSampleInterval)
	}
	beforeBytes, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read proc stat: %w", err)
	}
	before, err := parseCPUStat(beforeBytes)
	if err != nil {
		return Snapshot{}, fmt.Errorf("parse proc stat: %w", err)
	}
	if interval > 0 {
		timer := time.NewTimer(interval)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return Snapshot{}, fmt.Errorf("wait for CPU sample interval: %w", ctx.Err())
		case <-timer.C:
		}
	}
	afterBytes, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read second proc stat: %w", err)
	}
	after, err := parseCPUStat(afterBytes)
	if err != nil {
		return Snapshot{}, fmt.Errorf("parse second proc stat: %w", err)
	}
	cpuPercent, err := cpuUsagePercent(before, after)
	if err != nil {
		return Snapshot{}, err
	}
	memoryBytes, err := os.ReadFile(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read proc meminfo: %w", err)
	}
	memory, err := parseMemInfo(memoryBytes)
	if err != nil {
		return Snapshot{}, fmt.Errorf("parse proc meminfo: %w", err)
	}
	loadBytes, err := os.ReadFile(filepath.Join(procRoot, "loadavg"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read proc loadavg: %w", err)
	}
	load, err := parseLoadAverage(loadBytes)
	if err != nil {
		return Snapshot{}, fmt.Errorf("parse proc loadavg: %w", err)
	}
	return Snapshot{SampledAt: time.Now().UTC(), CPUPercent: cpuPercent, LoadAverage: load, Memory: memory}, nil
}

func parseCPUStat(data []byte) (cpuCounters, error) {
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuCounters{}, errors.New("aggregate CPU counters are missing")
	}
	values := make([]uint64, 0, 8)
	for _, field := range fields[1:] {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return cpuCounters{}, fmt.Errorf("invalid CPU counter: %w", err)
		}
		values = append(values, value)
		if len(values) == 8 {
			break
		}
	}
	var total uint64
	for _, value := range values {
		if math.MaxUint64-total < value {
			return cpuCounters{}, errors.New("CPU counter total overflows")
		}
		total += value
	}
	idle := values[3]
	if len(values) > 4 {
		if math.MaxUint64-idle < values[4] {
			return cpuCounters{}, errors.New("CPU idle total overflows")
		}
		idle += values[4]
	}
	return cpuCounters{total: total, idle: idle}, nil
}

func cpuUsagePercent(before, after cpuCounters) (float64, error) {
	if after.total <= before.total || after.idle < before.idle {
		return 0, errors.New("CPU counters did not advance monotonically")
	}
	totalDelta := after.total - before.total
	idleDelta := after.idle - before.idle
	if idleDelta > totalDelta {
		return 0, errors.New("CPU idle delta exceeds total delta")
	}
	return float64(totalDelta-idleDelta) * 100 / float64(totalDelta), nil
}

func parseMemInfo(data []byte) (MemorySnapshot, error) {
	var totalKB, availableKB uint64
	foundTotal, foundAvailable := false, false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		var target *uint64
		switch strings.TrimSuffix(fields[0], ":") {
		case "MemTotal":
			target = &totalKB
			foundTotal = true
		case "MemAvailable":
			target = &availableKB
			foundAvailable = true
		default:
			continue
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || len(fields) > 2 && fields[2] != "kB" {
			return MemorySnapshot{}, errors.New("invalid proc memory counter")
		}
		*target = value
	}
	if err := scanner.Err(); err != nil {
		return MemorySnapshot{}, fmt.Errorf("scan proc meminfo: %w", err)
	}
	if !foundTotal || !foundAvailable || totalKB == 0 || availableKB > totalKB {
		return MemorySnapshot{}, errors.New("proc meminfo has invalid MemTotal or MemAvailable")
	}
	const bytesPerKB = uint64(1024)
	totalBytes := totalKB * bytesPerKB
	availableBytes := availableKB * bytesPerKB
	if totalBytes/bytesPerKB != totalKB {
		return MemorySnapshot{}, errors.New("proc memory total overflows bytes")
	}
	usedBytes := totalBytes - availableBytes
	return MemorySnapshot{TotalBytes: totalBytes, AvailableBytes: availableBytes, UsedBytes: usedBytes, UsedPercent: float64(usedBytes) * 100 / float64(totalBytes)}, nil
}

func parseLoadAverage(data []byte) ([3]float64, error) {
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return [3]float64{}, errors.New("load average requires three values")
	}
	var result [3]float64
	for i := range result {
		value, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return [3]float64{}, errors.New("load average contains an invalid value")
		}
		result[i] = value
	}
	return result, nil
}
