//go:build linux

package peertransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

type fixtureWitnessAuthority struct {
	mu                          sync.Mutex
	b                           WitnessBinding
	allowed, provisioned, after bool
}

func (a *fixtureWitnessAuthority) WithWitnessGrant(ctx context.Context, act WitnessAction, b WitnessBinding, fn func() error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil || !a.allowed || b != a.b || act == WitnessProvision && a.provisioned {
		return ErrDurableTrustUncertain
	}
	e := fn()
	if act == WitnessProvision && e == nil {
		a.provisioned = true
	}
	if a.after {
		return ErrDurableTrustUncertain
	}
	return e
}

type fixtureWitnessAnchor struct {
	mu          sync.Mutex
	b           WitnessBinding
	current     WitnessReceipt
	after, deny bool
}

func (a *fixtureWitnessAnchor) VerifyWitness(ctx context.Context, b WitnessBinding, r WitnessReceipt) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil || a.deny || b != a.b || r != a.current {
		return ErrDurableTrustUncertain
	}
	return nil
}
func (a *fixtureWitnessAnchor) AdvanceWitness(ctx context.Context, b WitnessBinding, from WitnessReceipt, to TrustStamp) (WitnessReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil || a.deny || b != a.b || from != a.current || to.Generation != from.Stamp.Generation+1 || to.Digest == ([32]byte{}) {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	id := fmt.Sprintf("receipt_%d", to.Generation)
	h := sha256.Sum256([]byte(id + WitnessReceiptSHA256(from)))
	next := WitnessReceipt{WitnessBindingSHA256(b), to, WitnessReceiptSHA256(from), id, hex.EncodeToString(h[:])}
	a.current = next
	if a.after {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	return next, nil
}
func witnessFixture(t *testing.T) (*os.Root, *os.Root, string, string, FileTrustWitnessOptions, *fixtureWitnessAuthority, *fixtureWitnessAnchor) {
	t.Helper()
	// Separate disposable filesystems are observed, not claimed independent
	// physical/rollback protection. The independent anchor is a synthetic fixture.
	regDir, e := os.MkdirTemp("/dev/shm", "mounvix-witness-registry-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(regDir) })
	witDir := t.TempDir()
	if e = os.Chmod(witDir, 0700); e != nil {
		t.Fatal(e)
	}
	reg, e := os.OpenRoot(regDir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { reg.Close() })
	wit, e := os.OpenRoot(witDir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { wit.Close() })
	o := FileTrustWitnessOptions{Enabled: true, RegistryID: "registry_a", WitnessID: "witness_a", RegistryDomain: "registry_domain", WitnessDomain: "witness_domain"}
	b, e := ObserveWitnessBinding(reg, wit, o.RegistryID, o.WitnessID, o.RegistryDomain, o.WitnessDomain)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256([]byte("disposable independent genesis"))
	genesis := WitnessReceipt{BindingSHA256: WitnessBindingSHA256(b), ID: "genesis_receipt", ProofSHA256: hex.EncodeToString(h[:])}
	auth := &fixtureWitnessAuthority{b: b, allowed: true}
	anchor := &fixtureWitnessAnchor{b: b, current: genesis}
	o.Authority = auth
	o.Anchor = anchor
	o.Provision = true
	o.Genesis = &genesis
	return reg, wit, regDir, witDir, o, auth, anchor
}
func stampAfter(n uint64) TrustStamp {
	return TrustStamp{n, sha256.Sum256([]byte(fmt.Sprintf("fixture stamp %d", n)))}
}
func TestFileWitnessExplicitProvisionCASRestart(t *testing.T) {
	reg, wit, _, dir, o, _, anchor := witnessFixture(t)
	ctx := context.Background()
	no := o
	no.Provision = false
	no.Genesis = nil
	if _, e := NewFileTrustWitness(ctx, reg, wit, no); e == nil {
		t.Fatal("missing witness initialized")
	}
	trustFiles(t, dir, 0)
	if _, e := NewFileTrustWitness(ctx, reg, reg, o); e == nil {
		t.Fatal("same root accepted")
	}
	sameDir := t.TempDir()
	if e := os.Chmod(sameDir, 0700); e != nil {
		t.Fatal(e)
	}
	same, e := os.OpenRoot(sameDir)
	if e != nil {
		t.Fatal(e)
	}
	defer same.Close()
	if _, e = NewFileTrustWitness(ctx, same, wit, o); e == nil {
		t.Fatal("same device accepted")
	}
	for _, mut := range []func(*FileTrustWitnessOptions){func(x *FileTrustWitnessOptions) { x.Enabled = false }, func(x *FileTrustWitnessOptions) { x.Anchor = nil }, func(x *FileTrustWitnessOptions) { x.Authority = nil }, func(x *FileTrustWitnessOptions) { x.RegistryDomain = x.WitnessDomain }} {
		x := o
		mut(&x)
		if _, e = NewFileTrustWitness(ctx, reg, wit, x); e == nil {
			t.Fatal("unsafe config")
		}
	}
	trustFiles(t, dir, 0)
	w, e := NewFileTrustWitness(ctx, reg, wit, o)
	if e != nil {
		t.Fatal(e)
	}
	trustFiles(t, dir, 1)
	if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
		t.Fatal("duplicate witness owner")
	}
	if e = w.Verify(ctx, TrustStamp{}); e != nil {
		t.Fatal(e)
	}
	if e = w.Advance(ctx, TrustStamp{}, stampAfter(2)); e == nil {
		t.Fatal("skipped generation")
	}
	if e = w.Advance(ctx, stampAfter(1), stampAfter(2)); e == nil {
		t.Fatal("wrong CAS from")
	}
	if e = w.Advance(ctx, TrustStamp{}, stampAfter(1)); e != nil {
		t.Fatal(e)
	}
	first := anchor.current
	if first.Stamp != stampAfter(1) || first.PreviousSHA256 != WitnessReceiptSHA256(*o.Genesis) {
		t.Fatal("bad receipt chain")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w.Advance(ctx, stampAfter(1), stampAfter(2)) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || anchor.current.PreviousSHA256 != WitnessReceiptSHA256(first) {
		t.Fatal("CAS race")
	}
	if e = w.Verify(ctx, stampAfter(1)); e == nil {
		t.Fatal("stale verified")
	}
	if e = w.Verify(ctx, stampAfter(2)); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	path := dir + "/" + witnessStateName
	before, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	w, e = NewFileTrustWitness(ctx, reg, wit, no)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	if e = w.Verify(ctx, stampAfter(2)); e != nil {
		t.Fatal(e)
	}
	after, e := os.Stat(path)
	again, _ := os.ReadFile(path)
	if e != nil || !before.ModTime().Equal(after.ModTime()) || !bytes.Equal(raw, again) {
		t.Fatal("open/verify hidden writes")
	}
}
func TestFileWitnessRollbackCorruptionPendingAndNoReset(t *testing.T) {
	for _, mode := range []string{"rollback", "corrupt", "missing", "pending", "uncertain_anchor", "uncertain_grant", "symlink", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			reg, wit, _, dir, o, auth, anchor := witnessFixture(t)
			ctx := context.Background()
			no := o
			no.Provision = false
			no.Genesis = nil
			path, pending := dir+"/"+witnessStateName, dir+"/"+witnessPendingName
			if mode == "pending" {
				if e := os.WriteFile(pending, []byte("unknown pending"), 0600); e != nil {
					t.Fatal(e)
				}
				if _, e := NewFileTrustWitness(ctx, reg, wit, o); e == nil {
					t.Fatal("pending provision")
				}
				if b, e := os.ReadFile(pending); e != nil || string(b) != "unknown pending" {
					t.Fatal("pending removed")
				}
				return
			}
			if mode == "symlink" || mode == "hardlink" {
				sentinel := dir + "/sentinel"
				if e := os.WriteFile(sentinel, []byte("unchanged"), 0600); e != nil {
					t.Fatal(e)
				}
				var e error
				if mode == "symlink" {
					e = os.Symlink("sentinel", path)
				} else {
					e = os.Link(sentinel, path)
				}
				if e != nil {
					t.Fatal(e)
				}
				if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
					t.Fatal("unsafe state")
				}
				if b, e := os.ReadFile(sentinel); e != nil || string(b) != "unchanged" {
					t.Fatal("sentinel touched")
				}
				return
			}
			w, e := NewFileTrustWitness(ctx, reg, wit, o)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "uncertain_anchor" || mode == "uncertain_grant" {
				anchor.after = mode == "uncertain_anchor"
				auth.after = mode == "uncertain_grant"
				if e = w.Advance(ctx, TrustStamp{}, stampAfter(1)); !errors.Is(e, ErrDurableTrustUncertain) {
					t.Fatal("uncertain CAS accepted")
				}
				if anchor.current.Stamp != stampAfter(1) {
					t.Fatal("fixture did not advance external anchor")
				}
				if !errors.Is(w.Close(), ErrDurableTrustUncertain) {
					t.Fatal("uncertain lock released")
				}
				p, e := os.ReadFile(pending)
				if e != nil || len(p) == 0 {
					t.Fatal("pending absent")
				}
				if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
					t.Fatal("second owner")
				}
				// Disposable fixture process exit only; never clear pending.
				if e = w.lock.Close(); e != nil {
					t.Fatal(e)
				}
				anchor.after = false
				auth.after = false
				if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
					t.Fatal("uncertain restart")
				}
				if b, e := os.ReadFile(pending); e != nil || !bytes.Equal(b, p) {
					t.Fatal("pending altered")
				}
				return
			}
			old, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if e = w.Advance(ctx, TrustStamp{}, stampAfter(1)); e != nil {
				t.Fatal(e)
			}
			if e = w.Close(); e != nil {
				t.Fatal(e)
			}
			if mode == "missing" {
				if e = os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
					t.Fatal("missing witness initialized")
				}
				if _, e = NewFileTrustWitness(ctx, reg, wit, o); e == nil {
					t.Fatal("genesis reset")
				}
				trustFiles(t, dir, 0)
				return
			}
			data := bytes.Clone(old)
			if mode == "corrupt" {
				data = append(data, ' ')
			}
			if e = os.WriteFile(path, data, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
				t.Fatal("old/corrupt witness accepted")
			}
			if b, e := os.ReadFile(path); e != nil || !bytes.Equal(b, data) {
				t.Fatal("bad witness auto repaired")
			}
		})
	}
}
func TestFileWitnessAnchorsDurableRegistryEvenBothFilesRolledBack(t *testing.T) {
	reg, wit, regDir, witDir, o, _, _ := witnessFixture(t)
	ctx := context.Background()
	// Existing disposable peer/consent helper; its unused private root stays
	// empty. The registry under test is the actual separately pinned reg root.
	_, _, trustOpt, _, _, _, remote, _ := durableFixture(t)
	w, e := NewFileTrustWitness(ctx, reg, wit, o)
	if e != nil {
		t.Fatal(e)
	}
	trustOpt.Witness = w
	wrongDir := t.TempDir()
	if e = os.Chmod(wrongDir, 0700); e != nil {
		t.Fatal(e)
	}
	wrong, e := os.OpenRoot(wrongDir)
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Close()
	if _, e = NewDurableEnrollmentRegistry(ctx, wrong, trustOpt); e == nil {
		t.Fatal("cross-root witness accepted")
	}
	trustFiles(t, wrongDir, 0)
	m, e := NewDurableEnrollmentRegistry(ctx, reg, trustOpt)
	if e != nil {
		t.Fatal(e)
	}
	_, _ = enrollDurable(t, m, remote)
	regPath, witPath := regDir+"/"+durableTrustState, witDir+"/"+witnessStateName
	oldReg, e := os.ReadFile(regPath)
	if e != nil {
		t.Fatal(e)
	}
	oldWit, e := os.ReadFile(witPath)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.RevokeID(ctx, "local_admin", remote.Peer.ID); e != nil {
		t.Fatal(e)
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	no := o
	no.Provision = false
	no.Genesis = nil
	w, e = NewFileTrustWitness(ctx, reg, wit, no)
	if e != nil {
		t.Fatal(e)
	}
	trustOpt.Witness = w
	m, e = NewDurableEnrollmentRegistry(ctx, reg, trustOpt)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := m.List(ctx, "local_admin")
	if e != nil || len(rows) != 0 {
		t.Fatal("revocation not retained")
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	// Roll back BOTH local files to independently valid prior generations.
	// The synthetic external anchor remains current and rejects the witness.
	if e = os.WriteFile(regPath, oldReg, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(witPath, oldWit, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = NewFileTrustWitness(ctx, reg, wit, no); e == nil {
		t.Fatal("joint local rollback accepted")
	}
	if b, e := os.ReadFile(regPath); e != nil || !bytes.Equal(b, oldReg) {
		t.Fatal("registry rollback modified")
	}
	if b, e := os.ReadFile(witPath); e != nil || !bytes.Equal(b, oldWit) {
		t.Fatal("witness rollback modified")
	}
}
