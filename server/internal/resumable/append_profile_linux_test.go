//go:build linux

package resumable

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Direct server Append path (no HTTP client or network) with the actual guard
// adapter and explicit synthetic authority. Fixed three 8MiB operations only.
func TestProfileGuardedAppendAlloc(t *testing.T) {
	const chunk = 1 << 20
	const size = 8 * chunk
	data := make([]byte, size)
	if _, e := rand.New(rand.NewSource(42)).Read(data); e != nil {
		t.Fatal(e)
	}
	full := sha256.Sum256(data)
	checks := make([][32]byte, size/chunk)
	for i := range checks {
		checks[i] = sha256.Sum256(data[i*chunk : (i+1)*chunk])
	}
	for k := 0; k < 3; k++ {
		t.Run(fmt.Sprintf("round%d", k+1), func(t *testing.T) {
			d, p, o, _, _ := guardedFixture(t)
			o.Limits.MaxFileBytes = size
			o.Limits.MaxChunkBytes = chunk
			o.Limits.MaxReservedBytes = size
			o.Limits.MaxOwnerReservedBytes = size
			h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				if e := h.Close(); e != nil {
					t.Error(e)
				}
			}()
			inner, ok := h.handler.(*HTTPHandler)
			if !ok {
				t.Fatal("unexpected handler")
			}
			s := inner.store
			st, e := s.Create("alice", "sample.bin", size, hex.EncodeToString(full[:]))
			if e != nil {
				t.Fatal(e)
			}
			runtime.GC()
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			started := time.Now()
			for i := 0; i < size/chunk; i++ {
				off := i * chunk
				got, e := s.Append("alice", st.ID, int64(off), chunk, bytes.NewReader(data[off:off+chunk]), &Checksum{"sha256", checks[i][:]})
				if e != nil || got.Offset != int64(off+chunk) {
					t.Fatal(got.Offset, e)
				}
			}
			elapsed := time.Since(started)
			runtime.ReadMemStats(&m1)
			t.Logf("append_only bytes=%d chunks=%d wall=%s MiB/s=%.2f total_alloc_bytes=%d mallocs=%d heap_alloc_before=%d heap_alloc_after=%d", size, size/chunk, elapsed, float64(size)/(1<<20)/elapsed.Seconds(), m1.TotalAlloc-m0.TotalAlloc, m1.Mallocs-m0.Mallocs, m0.HeapAlloc, m1.HeapAlloc)
			completed, e := s.finish(context.Background(), "alice", st.ID, func(State) (func(), error) { return func() {}, nil })
			if e != nil || !completed.Published || completed.SHA256 != hex.EncodeToString(full[:]) {
				t.Fatal(completed, e)
			}
			f, e := os.Open(filepath.Join(d, "sample.bin"))
			if e != nil {
				t.Fatal(e)
			}
			sum := sha256.New()
			n, e := io.Copy(sum, f)
			ce := f.Close()
			if e != nil || ce != nil || n != size || !bytes.Equal(sum.Sum(nil), full[:]) {
				t.Fatal("readback mismatch", n, e, ce)
			}
			t.Logf("readback bytes=%d sha256=%x", n, full)
		})
	}
}
