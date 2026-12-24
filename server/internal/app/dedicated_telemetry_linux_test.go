//go:build linux

package app

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type telemetryFixture struct {
	files  map[string][]byte
	stamps map[string]*volumeguard.StateCheckpoint
}

func (f *telemetryFixture) ReadCheckpoint(n string) ([]byte, *volumeguard.StateCheckpoint, error) {
	b, ok := f.files[n]
	if !ok {
		return nil, nil, os.ErrNotExist
	}
	return b, f.stamps[n], nil
}
func (f *telemetryFixture) CompareReplaceCheckpoint(n string, expected *volumeguard.StateCheckpoint, b []byte) (*volumeguard.StateCheckpoint, error) {
	if f.stamps[n] != expected {
		return nil, ErrDedicatedState
	}
	if expected == nil && f.files[n] != nil {
		return nil, ErrDedicatedState
	}
	stamp := new(volumeguard.StateCheckpoint)
	f.files[n] = b
	f.stamps[n] = stamp
	return stamp, nil
}
func TestDedicatedTelemetryContract(t *testing.T) {
	f := &telemetryFixture{files: map[string][]byte{}, stamps: map[string]*volumeguard.StateCheckpoint{}}
	mk := func() *DedicatedTelemetry {
		return &DedicatedTelemetry{io: f, states: map[string]telemetryCheckpointState{}}
	}
	now := time.Unix(60*10000, 0)
	host := hostRollupFile{Version: 1, LastMinute: 9900}
	http := httpHistoryFile{Version: 1, LastMinute: 9900}
	d := mk()
	if e := d.InitializeHost(host, now); e != nil {
		t.Fatal(e)
	}
	if e := d.InitializeHTTP(http, now); e != nil {
		t.Fatal(e)
	}
	d = mk()
	if got, e := d.LoadHost(now); e != nil || got.LastMinute != 9900 {
		t.Fatal("host load")
	}
	if got, e := d.LoadHTTP(now); e != nil || got.LastMinute != 9900 {
		t.Fatal("http load")
	}
	host.LastMinute = 9901
	if e := d.SaveHost(host, now, false); e == nil {
		t.Fatal("write rate limit")
	}
	if e := d.SaveHost(host, now, true); e != nil {
		t.Fatal(e)
	}
	if e := d.SaveHost(host, now, true); e == nil {
		t.Fatal("stale minute accepted")
	}
	host.LastMinute = 9920
	f.stamps[dedicatedHostCheckpoint] = new(volumeguard.StateCheckpoint)
	prior := f.files[dedicatedHostCheckpoint]
	if e := d.SaveHost(host, now, false); !errors.Is(e, ErrDedicatedState) {
		t.Fatal("replacement accepted")
	}
	if string(f.files[dedicatedHostCheckpoint]) != string(prior) {
		t.Fatal("replacement overwritten")
	}
	if e := d.SaveHost(host, now, true); e == nil {
		t.Fatal("blocked checkpoint retried")
	}
	http.LastMinute = 9920
	if e := d.SaveHTTP(http, now, false); e != nil {
		t.Fatal(e)
	}
	f.files[dedicatedHTTPCheckpoint] = []byte("{\"Version\":1,\"LastMinute\":9900,\"Day\":[],\"Week\":[]}")
	d = mk()
	if _, e := d.LoadHTTP(now); e == nil {
		t.Fatal("truncated arrays accepted")
	}
	if e := d.InitializeHTTP(http, now); e == nil {
		t.Fatal("corrupt file overwritten")
	}
	var bad map[string]json.RawMessage
	_ = json.Unmarshal(prior, &bad)
	delete(bad, "last_minute")
	bad["other"] = []byte("9900")
	f.files[dedicatedHostCheckpoint], _ = json.Marshal(bad)
	if _, e := d.LoadHost(now); e == nil {
		t.Fatal("unknown/missing field accepted")
	}
}
