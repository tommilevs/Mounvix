//go:build linux

package resumable

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// Bounded local synthetic HTTP+guard fixture; not a router speed claim.
// Memory samples include both loopback client and server, not peak RSS.
func TestBoundedGuardedUploadPerf(t *testing.T) {
	const chunk = 1 << 20
	const size = 16 * chunk
	d, p, o, _, _ := guardedFixture(t)
	o.Limits.MaxFileBytes = size
	o.Limits.MaxChunkBytes = chunk
	o.Limits.MaxReservedBytes = size
	o.Limits.MaxOwnerReservedBytes = size
	o.HTTP.BodyTimeout = 10 * time.Second
	o.HTTP.PublishTimeout = 20 * time.Second
	h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(h)
	defer func() {
		srv.Close()
		if e := h.Close(); e != nil {
			t.Error(e)
		}
	}()
	payload := make([]byte, size)
	if _, e = rand.New(rand.NewSource(42)).Read(payload); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(payload)
	body := string(payload)
	meta := metaName("payload.bin") + ",sha256 " + base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(sum[:])))
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	started := time.Now()
	loc := req(t, srv, "POST", "/files", "alice", "", map[string]string{"Upload-Length": strconv.Itoa(size), "Upload-Metadata": meta})
	expect(t, loc, 201)
	target := loc.h.Get("Location")
	for i := 0; i < size/chunk; i++ {
		off := i * chunk
		if i == size/chunk/2 {
			// Simulated restart: completely drain handler and reopen the same pinned
			// stage under a fresh fixture authority, then resume exact offset.
			srv.Close()
			if e = h.Close(); e != nil {
				t.Fatal(e)
			}
			pin := freshUploadPin(t, d)
			o.Lease = &uploadFeatureFixture{want: volumewriter.ResumableUpload, id: uploadFixtureIdentity(d)}
			h, e = openGuardedPinned(pin, uploadFixtureIdentity(d), pin.VerifyMarker, o)
			if e != nil {
				t.Fatal(e)
			}
			srv = httptest.NewServer(h)
			state := req(t, srv, "HEAD", target, "alice", "", nil)
			expect(t, state, 200)
			if state.h.Get("Upload-Offset") != strconv.Itoa(off) {
				t.Fatal("resume lost offset")
			}
			expect(t, patchHTTP(t, srv, target, "alice", strconv.Itoa(off-chunk), "stale", nil), 409)
			t.Logf("retained_after_restart_bytes=%d stale_offset_rejected=true", off)
		}
		cs := sha256.Sum256(payload[off : off+chunk])
		resp := patchHTTP(t, srv, target, "alice", strconv.Itoa(off), body[off:off+chunk], map[string]string{"Upload-Checksum": "sha256 " + base64.StdEncoding.EncodeToString(cs[:])})
		expect(t, resp, 204)
		if resp.h.Get("Upload-Offset") != strconv.Itoa(off+chunk) {
			t.Fatal("wrong committed offset")
		}
	}
	elapsed := time.Since(started)
	runtime.ReadMemStats(&m1)
	f, e := os.Open(filepath.Join(d, "payload.bin"))
	if e != nil {
		t.Fatal(e)
	}
	out := sha256.New()
	rd := time.Now()
	n, e := io.Copy(out, f)
	ce := f.Close()
	if e != nil || ce != nil || n != size || !strings.EqualFold(hex.EncodeToString(out.Sum(nil)), hex.EncodeToString(sum[:])) {
		t.Fatal("actual readback mismatch", n, e, ce)
	}
	t.Logf("upload bytes=%d chunks=%d wall=%s MiB/s=%.2f total_alloc_bytes=%d mallocs=%d heap_alloc_before=%d heap_alloc_after=%d readback_wall=%s sha256=%x", n, size/chunk, elapsed, float64(n)/(1<<20)/elapsed.Seconds(), m1.TotalAlloc-m0.TotalAlloc, m1.Mallocs-m0.Mallocs, m0.HeapAlloc, m1.HeapAlloc, time.Since(rd), sum)
	// Additional partial upload cancellation is at most one chunk of write.
	cancel := createHTTP(t, srv, "alice", "canceled.bin", strconv.Itoa(chunk*2)).h.Get("Location")
	expect(t, patchHTTP(t, srv, cancel, "alice", "0", body[:chunk], nil), 204)
	expect(t, req(t, srv, "DELETE", cancel, "alice", "", nil), 204)
	expect(t, req(t, srv, "HEAD", cancel, "alice", "", nil), 404)
	if _, e = os.Stat(filepath.Join(d, "canceled.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(fmt.Errorf("canceled published: %w", e))
	}
	t.Logf("cancel_partial_bytes=%d public_file_absent=true private_receipt_removed=true", chunk)
}
