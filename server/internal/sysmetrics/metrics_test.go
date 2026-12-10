package sysmetrics

import (
	"math"
	"testing"
)

func TestCPUPercentUsesIdleAndNonIdleDeltas(t *testing.T) {
	before, err := parseCPUStat([]byte("cpu 100 0 50 850 0 0 0 0\n"))
	if err != nil {
		t.Fatalf("parseCPUStat(before): %v", err)
	}
	after, err := parseCPUStat([]byte("cpu 150 0 70 980 0 0 0 0\n"))
	if err != nil {
		t.Fatalf("parseCPUStat(after): %v", err)
	}
	got, err := cpuUsagePercent(before, after)
	if err != nil {
		t.Fatalf("cpuUsagePercent(): %v", err)
	}
	if math.Abs(got-35) > 0.01 {
		t.Fatalf("CPU usage = %.2f%%, want 35.00%%", got)
	}
}

func TestMemInfoUsesMemAvailable(t *testing.T) {
	got, err := parseMemInfo([]byte("MemTotal:       131072 kB\nMemFree:         16384 kB\nMemAvailable:    32768 kB\n"))
	if err != nil {
		t.Fatalf("parseMemInfo(): %v", err)
	}
	if got.TotalBytes != 134217728 || got.AvailableBytes != 33554432 || got.UsedBytes != 100663296 {
		t.Fatalf("memory snapshot = %+v, want total=134217728 available=33554432 used=100663296", got)
	}
}

func TestLoadAverageReadsThreeValuesAndRejectsMalformedInput(t *testing.T) {
	got, err := parseLoadAverage([]byte("0.12 0.34 0.56 1/100 1234\n"))
	if err != nil {
		t.Fatalf("parseLoadAverage(): %v", err)
	}
	want := [3]float64{0.12, 0.34, 0.56}
	if got != want {
		t.Fatalf("load average = %v, want %v", got, want)
	}
	if _, err := parseLoadAverage([]byte("not-loadavg\n")); err == nil {
		t.Fatal("malformed load average was accepted")
	}
}

func TestCPUPercentRejectsCounterResetAndNoElapsedTicks(t *testing.T) {
	before, err := parseCPUStat([]byte("cpu 100 0 50 850 0 0 0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	reset, err := parseCPUStat([]byte("cpu 10 0 5 85 0 0 0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cpuUsagePercent(before, reset); err == nil {
		t.Fatal("counter reset produced a CPU percentage")
	}
	if _, err := cpuUsagePercent(before, before); err == nil {
		t.Fatal("zero elapsed CPU ticks produced a CPU percentage")
	}
}
