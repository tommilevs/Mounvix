//go:build linux

package guestdrop

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type reserveProbeReader struct{ reads int }

func (r *reserveProbeReader) Read([]byte) (int, error) { r.reads++; return 0, ErrUnavailable }

// The 64 MiB mandatory floor is not caller configurable downward. A target
// smaller than the floor must refuse before reading or reserving any bytes,
// while preserving the original invitation and exact durable quota state.
func TestMandatoryReserveFloorAndLowCapacityNoCharge(t *testing.T) {
	for _, requested := range []uint64{0, 1, 32 << 20, 64 << 20, 96 << 20} {
		t.Run(fmt.Sprintf("reserve_%d", requested), func(t *testing.T) {
			base := t.TempDir()
			state := filepath.Join(base, "state")
			dir := filepath.Join(base, "drop")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			policy := &fakePolicy{allow: true, directory: dir}
			opt := Options{ReserveBytes: requested, MaxConcurrent: 1}
			m, e := New(state, opt, policy)
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close()
			want := requested
			if want < 64<<20 {
				want = 64 << 20
			}
			if m.reserve != want {
				t.Fatalf("effective reserve=%d want=%d", m.reserve, want)
			}
			c := makeDrop(t, m, Limits{Bytes: 3, Files: 1}, "")
			before, e := os.ReadFile(filepath.Join(state, stateName))
			if e != nil {
				t.Fatal(e)
			}
			for _, tc := range []struct {
				free uint64
				size int64
			}{{32 << 20, 3}, {want - 1, 0}, {want + 2, 3}} {
				m.space = func(*os.File) (uint64, error) { return tc.free, nil }
				reader := &reserveProbeReader{}
				receipt, e := m.Upload(context.Background(), c.Token, "", "ordinary.bin", tc.size, reader)
				assertErr(t, e, ErrSpace)
				if receipt.Published || receipt.Bytes != 0 || reader.reads != 0 {
					t.Fatal("low reserve consumed body or published")
				}
				if r := m.links[c.ID]; r == nil || r.ChargedBytes != 0 || r.ChargedFiles != 0 || m.active != 0 || m.activeBytes != 0 || len(m.activeLinks) != 0 || len(m.slots) != 0 || m.broken {
					t.Fatal("low reserve changed token/quota/admission")
				}
				after, e := os.ReadFile(filepath.Join(state, stateName))
				if e != nil || !bytes.Equal(before, after) {
					t.Fatal("pre-reservation denial rewrote persistent state")
				}
				noExtra(t, dir, 0)
			}
			if e = m.Close(); e != nil {
				t.Fatal(e)
			}
			again, e := New(state, opt, policy)
			if e != nil {
				t.Fatal(e)
			}
			defer again.Close()
			if again.reserve != want {
				t.Fatal("restart lowered reserve")
			}
			again.space = func(*os.File) (uint64, error) { return want + 3, nil }
			receipt, e := again.Upload(context.Background(), c.Token, "", "ordinary.bin", 3, strings.NewReader("abc"))
			assertErr(t, e, nil)
			if !receipt.Published || receipt.Bytes != 3 {
				t.Fatal("original invitation lost despite denial")
			}
			assertFile(t, dir, "ordinary.bin", "abc")
			noExtra(t, dir, 1)
			if r := again.links[c.ID]; r == nil || r.ChargedBytes != 3 || r.ChargedFiles != 1 {
				t.Fatal("successful upload not charged exactly")
			}
		})
	}
}
