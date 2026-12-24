//go:build linux

package volumewriter

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// Benchmarks intentionally use small disposable synthetic fixtures. The
// FileAuthority case performs real private receipt, inode, directory and
// flock-state validation but injects the mount verifier and external fence.
// It does not measure a real guarded ext4 UUID read, real external isolation,
// router load, network, or any production writer.
func BenchmarkWriterFeatureClaimMemoryOnly(b *testing.B) {
	id := testIdentity(1)
	clock := &testClock{}
	clock.n.Store(time.Unix(100000, 0).UnixNano())
	fence := &fakeFence{proof: testProof(id, ResumableUpload, clock.now(), 1)}
	a := &fakeAuthority{acquire: func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { return fence, nil }}
	c, e := newCoordinator(&registry{entries: map[string]*entry{}}, []volumeguard.Identity{id}, a, Options{time.Second, clock.now})
	if e != nil {
		b.Fatal(e)
	}
	l, e := c.Acquire(context.Background(), id, ResumableUpload)
	if e != nil {
		b.Fatal(e)
	}
	claim, e := l.ClaimFeature(id, ResumableUpload)
	if e != nil {
		b.Fatal(e)
	}
	b.Cleanup(func() {
		if e := claim.CloseAfterDrain(nil); e != nil {
			b.Error(e)
		}
		if e := l.Release(); e != nil {
			b.Error(e)
		}
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e := claim.VerifyFeature(id, ResumableUpload); e != nil {
			b.Fatal(e)
		}
	}
	b.StopTimer()
}

func BenchmarkWriterFileAuthoritySyntheticVerify(b *testing.B) {
	dir := b.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		b.Fatal(e)
	}
	clock := &testClock{}
	clock.n.Store(time.Unix(100000, 0).UnixNano())
	id := testIdentity(1)
	m := &fixtureMount{current: testProof(id, GuestUpload, clock.now(), 1).Instance}
	ext := &fixtureIsolation{clock: clock}
	a, e := newFileAuthority(FileAuthorityConfig{true, dir, id, clock.now, time.Second}, ext, m.open)
	if e != nil {
		b.Fatal(e)
	}
	if e = a.Provision(context.Background()); e != nil {
		b.Fatal(e)
	}
	c, e := newCoordinator(&registry{entries: map[string]*entry{}}, []volumeguard.Identity{id}, a, Options{time.Second, clock.now})
	if e != nil {
		b.Fatal(e)
	}
	l, e := c.Acquire(context.Background(), id, GuestUpload)
	if e != nil {
		b.Fatal(e)
	}
	claim, e := l.ClaimFeature(id, GuestUpload)
	if e != nil {
		b.Fatal(e)
	}
	b.Cleanup(func() {
		if e := claim.CloseAfterDrain(nil); e != nil {
			b.Error(e)
		}
		if e := l.Release(); e != nil {
			b.Error(e)
		}
	})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if e := claim.VerifyFeature(id, GuestUpload); e != nil {
			b.Fatal(e)
		}
	}
	b.StopTimer()
}

// This component uses a disposable real directory FD and the Linux fdinfo,
// mount namespace and boot-ID reads only. It never mounts a volume or reads
// an ext4 block superblock. It is not a full realMountPin.Verify benchmark.
func BenchmarkWriterMountInstanceProcOnly(b *testing.B) {
	f, e := os.Open(b.TempDir())
	if e != nil {
		b.Fatal(e)
	}
	defer f.Close()
	if _, e = mountInstanceFromFD(f); e != nil {
		b.Fatal(e)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, e := mountInstanceFromFD(f); e != nil {
			b.Fatal(e)
		}
	}
	b.StopTimer()
}
