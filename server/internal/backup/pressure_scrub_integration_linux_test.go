//go:build linux

package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/pressure"
)

// This deliberately test-only composition uses real read-only file hashing,
// authenticated R9 checkpoints and the real R2 gate. Temporary file paths and
// injected observations are NOT authenticated mount/job scope or live metrics.
func TestOperatorScrubPressureCheckpointRestart(t *testing.T) {
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32) // fixture secret only
	content := bytes.Repeat([]byte("abcd"), 400)
	data := map[string][]byte{"fixture-file": content}
	raw := operatorManifest(t, data, key)
	root, _, open, _ := buildFixture(t, data)
	check := func(_ context.Context, target string) error {
		if target != "fixture-target" {
			return errors.New("fixture scope mismatch")
		}
		return nil
	}
	budget := ScrubBudget{MaxBytes: 512, MaxItems: 1, MaxTarHeaders: 1}
	makeSession := func() *OperatorScrubSession {
		p, err := NewOperatorScrubSession(bytes.NewReader(raw), "gen", "fixture-run", "fixture-target", key)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	now := time.Unix(100000, 0)
	cfg := pressure.DefaultConfig()
	cfg.RecoveryFor = 10 * time.Second
	cfg.MaxAge = 30 * time.Second
	makeGate := func() *pressure.Gate {
		g, err := pressure.New(cfg, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	observe := func(g *pressure.Gate, known bool) {
		now = now.Add(5 * time.Second)
		if !g.Observe(pressure.Sample{At: now,
			CPU:      pressure.Percent{Value: 30, Known: true},
			DiskBusy: pressure.Percent{Value: 20, Known: known},
			Memory:   pressure.Capacity{Available: 128 << 20, Total: 256 << 20, Known: true},
			Disk:     pressure.Capacity{Available: 2 << 30, Total: 8 << 30, Known: true},
			WAN:      pressure.HealthUnknown, VPN: pressure.HealthUnknown}) {
			t.Fatal("fixture sample rejected")
		}
	}
	recover := func(g *pressure.Gate) {
		for i := 0; i < 3; i++ {
			observe(g, true)
		}
	}
	state := t.TempDir()
	path := filepath.Join(state, "checkpoint.json")
	// Fixture-only persistence; production still needs authoritative CAS,
	// durable approval, mount identity and replay/recovery across journals.
	persist := func(c OperatorScrubCursor) {
		buf, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		tmp := path + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(buf)
		syncErr := f.Sync()
		closeErr := f.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			t.Fatal("fixture checkpoint write failed", writeErr, syncErr, closeErr)
		}
		if err = os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
		d, err := os.Open(state)
		if err != nil {
			t.Fatal(err)
		}
		syncErr, closeErr = d.Sync(), d.Close()
		if syncErr != nil || closeErr != nil {
			t.Fatal(syncErr, closeErr)
		}
	}
	load := func() OperatorScrubCursor {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		c, err := DecodeOperatorScrubCursor(f)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	g, p := makeGate(), makeSession()
	var c OperatorScrubCursor
	opens := 0
	// All calls below are single-threaded, and the actual gate owns the
	// exclusive heavy slot. No active I/O is canceled by pressure.
	runTick := func(onOpen func()) (bool, OperatorVerification) {
		l, decision := g.TryAcquire(pressure.Requirements{})
		if !decision.Allowed {
			if l != nil {
				t.Fatal("denied admission retained lease")
			}
			return false, OperatorVerification{}
		}
		defer l.Release()
		if !l.Checkpoint().Allowed {
			t.Fatal("unexpected admission revocation")
		}
		next, v, err := p.Step(ctx, c, budget, check, func(ctx context.Context, name string) (ScrubReadFile, error) {
			opens++
			if onOpen != nil {
				onOpen()
			}
			return open(ctx, name)
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		if v.LastBytesRead > budget.MaxBytes {
			t.Fatal("step read bound exceeded")
		}
		if other, d := g.TryAcquire(pressure.Requirements{}); other != nil || d.Allowed || d.Reasons&pressure.Occupied == 0 {
			t.Fatal("overlapping heavy job accepted before durable checkpoint")
		}
		persist(next) // slot must remain occupied until the bounded state commit
		c = next
		if onOpen != nil && l.Checkpoint().Allowed {
			t.Fatal("unknown pressure allowed another step")
		}
		return true, v
	}
	if ok, _ := runTick(nil); ok || opens != 0 {
		t.Fatal("unknown startup did I/O")
	}
	recover(g)
	ok, v := runTick(func() { observe(g, false) })
	if !ok || v.Complete || v.Status != VerificationUnknown || v.LastBytesRead != 512 || c.Scan.Offset != 512 || opens != 1 {
		t.Fatalf("first bounded partial tick not retained: %+v", v)
	}
	stored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := runTick(nil); ok || opens != 1 {
		t.Fatal("unknown pressure resumed I/O")
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(stored, unchanged) {
		t.Fatal("denied tick changed durable checkpoint", err)
	}

	// Simulated process restart: discard all in-memory gate/session/cursor
	// state; reopen the actual on-disk checkpoint and authenticate it.
	g, p, c = makeGate(), makeSession(), load()
	if v, err = p.Snapshot(c, key); err != nil || v.Complete || v.Status != VerificationUnknown || c.Scan.Offset != 512 {
		t.Fatal("restart lost authenticated partial progress", v, err)
	}
	forged := c
	forged.Scan.Offset++
	if _, err = p.Snapshot(forged, key); err == nil {
		t.Fatal("tampered restored cursor accepted")
	}
	if ok, _ = runTick(nil); ok || opens != 1 {
		t.Fatal("restart silently reused prior pressure observation")
	}
	recover(g)
	total := int64(512)
	for i := 0; i < 3; i++ {
		ok, v = runTick(nil)
		if !ok {
			t.Fatal("recovered pressure denied bounded tick")
		}
		total += v.LastBytesRead
		if i < 2 && (v.Complete || v.Status != VerificationUnknown) {
			t.Fatal("partial resumed cycle claimed success", v)
		}
	}
	if !v.Complete || v.Status != VerificationVerified || v.Verified != 1 || total != int64(len(content)) || opens != 4 {
		t.Fatal("resumed cycle did not verify exact remaining bytes", v, total, opens)
	}
	got, err := os.ReadFile(filepath.Join(root, "fixture-file"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatal("read-only scrub changed fixture payload", err)
	}
	if v, err = makeSession().Snapshot(load(), key); err != nil || !v.Complete || v.Status != VerificationVerified {
		t.Fatal("durable final receipt not authenticated", v, err)
	}
}
