package sysmetrics

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIOCountersDiskWholeDeviceAndSectorUnits(t *testing.T) {
	data := []byte("8 0 sda 1 0 10 5 2 0 20 7 0 0 0\n8 1 sda1 1 0 10 5 2 0 20 7 0 0 0\n253 0 dm-0 1 0 5 5 2 0 4 7 0 0 0\n8 16 sdb 1 0 notnumber 5 2 0 20 7 0 0 0\n")
	v := parseDiskCounters(data, map[string]bool{"sda": true, "sdb": true, "dm-0": true})
	if !v.Available || !v.Partial || len(v.Counters) != 2 || v.Counters["sda"].InBytes != 5120 || v.Counters["sda"].OutBytes != 10240 || v.Counters["dm-0"].Identity != "253:0" {
		t.Fatalf("bad disk counters: %+v", v)
	}
}
func TestIOCountersNetworkLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("Inter-| Receive | Transmit\n face |bytes packets\n")
	for i := 0; i < MaxIOCounters+2; i++ {
		fmt.Fprintf(&b, "eth%03d: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n", i)
	}
	v := parseNetworkCounters([]byte(b.String()))
	if !v.Available || !v.Partial || len(v.Counters) != MaxIOCounters || v.Counters["eth000"].InBytes != 100 || v.Counters["eth000"].OutBytes != 200 {
		t.Fatalf("bad net counters: %+v", v)
	}
	if _, ok := v.Counters["eth065"]; ok {
		t.Fatal("bounded enumeration did not truncate")
	}
}
func TestIOCountersIndependentUnavailableSources(t *testing.T) {
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(proc, "net"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "net", "dev"), []byte("eth0: 1 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := ReadIO(proc, sys)
	if v.Disk.Available || !v.Network.Available || v.Network.Counters["eth0"].OutBytes != 2 {
		t.Fatalf("independent availability failed: %+v", v)
	}
	if err := os.WriteFile(filepath.Join(proc, "net", "dev"), make([]byte, maxIOProcBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	v = ReadIO(proc, sys)
	if v.Network.Available {
		t.Fatal("oversize proc data accepted")
	}
}
