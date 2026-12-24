//go:build linux && (amd64 || arm64)

package fileversions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func versionMeasure(t *testing.T, op string, size int64) func() {
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	return func() {
		elapsed := time.Since(start)
		runtime.ReadMemStats(&m1)
		t.Logf("%s bytes=%d wall=%s MiB/s=%.2f total_alloc_bytes=%d mallocs=%d heap_alloc_before=%d heap_alloc_after=%d", op, size, elapsed, float64(size)/(1<<20)/elapsed.Seconds(), m1.TotalAlloc-m0.TotalAlloc, m1.Mallocs-m0.Mallocs, m0.HeapAlloc, m1.HeapAlloc)
	}
}
func perfReadback(t *testing.T, name string, size int64, expected string) {
	t.Helper()
	start := time.Now()
	f, e := os.Open(name)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	n, e := io.Copy(h, f)
	ce := f.Close()
	if e != nil || ce != nil || n != size || hex.EncodeToString(h.Sum(nil)) != expected {
		t.Fatal("readback mismatch", n, e, ce)
	}
	t.Logf("readback bytes=%d wall=%s sha256=%s", n, time.Since(start), expected)
}

// Bounded independent local synthetic file copy, real digest and restored
// target readback. Explicit fake dual-volume authority, not router evidence.
func TestBoundedImmutableVersionPerf(t *testing.T) {
	const size = 8 << 20
	b := make([]byte, size)
	if _, e := rand.New(rand.NewSource(73)).Read(b); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b)
	digest := hex.EncodeToString(sum[:])
	f := newRestoreFixtureContent(t, string(b), size, func() func() { return versionMeasure(t, "snapshot", size) })
	if f.confirmed.Size != size || f.confirmed.SHA256 != digest {
		t.Fatal("index receipt mismatch")
	}
	blob := filepath.Join(f.f.dstDir, volumeguard.VersionObjectsName, f.confirmed.ObjectID, "blob")
	perfReadback(t, blob, size, digest)
	target := filepath.Join(f.f.sourceDir, f.q.Target)
	// A canceled request creates no target/private stage and preserves the
	// previous immutable receipt/object, proved again by a successful restore.
	c, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := f.r.Restore(c, f.q); e == nil {
		t.Fatal("canceled restore accepted")
	}
	if _, e := os.Stat(target); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("canceled target visible", e)
	}
	if _, e := os.Stat(filepath.Join(f.f.sourceDir, volumeguard.VersionObjectsName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("canceled stage created", e)
	}
	t.Logf("cancel_before_start=true source_receipt_retained=true target_absent=true")
	// Existing historical snapshot remains independent when original changes.
	if e := os.WriteFile(filepath.Join(f.f.sourceDir, f.confirmed.Path), []byte("newer"), 0600); e != nil {
		t.Fatal(e)
	}
	done := versionMeasure(t, "restore", size)
	v, e := f.r.Restore(context.Background(), f.q)
	done()
	if e != nil || v.Size != size || v.SHA256 != digest {
		t.Fatal(v, e)
	}
	perfReadback(t, target, size, digest)
	if a, e := os.ReadFile(filepath.Join(f.f.sourceDir, f.confirmed.Path)); e != nil || string(a) != "newer" {
		t.Fatal("original changed", e)
	}
	if _, e := os.Stat(filepath.Join(f.f.sourceDir, volumeguard.VersionObjectsName, v.ID, "receipt.json")); e != nil {
		t.Fatal("receipt missing", e)
	}
	done = versionMeasure(t, "restore_replay_verify_only", size)
	again, e := f.r.Restore(context.Background(), f.q)
	done()
	if e != nil || again != v {
		t.Fatal(again, e)
	}
	t.Logf("receipt_replay=true original_preserved=true sealed_object_retained=true")
}
