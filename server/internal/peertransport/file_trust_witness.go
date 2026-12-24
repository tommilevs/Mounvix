package peertransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
)

const witnessStateName = "peer-trust-witness-v1.json"
const witnessPendingName = "peer-trust-witness-v1.pending"
const maxWitnessBytes = 16 << 10

// RootIdentity is a kernel-observed pinned filesystem identity, not proof of
// an independent physical/administrative rollback domain by itself.
type WitnessRootIdentity struct{ Device, Inode uint64 }
type WitnessBinding struct {
	RegistryID, WitnessID, RegistryDomain, WitnessDomain string
	RegistryRoot, WitnessRoot                            WitnessRootIdentity
}

// WitnessBindingSHA256 is public only to allow independent anchor provisioning.
func WitnessBindingSHA256(b WitnessBinding) string {
	raw, _ := json.Marshal(b)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

type WitnessAction uint8

const (
	WitnessOpen WitnessAction = iota + 1
	WitnessProvision
	WitnessVerify
	WitnessAdvance
)

// WitnessAuthority independently verifies pinned device/authority identity,
// separation of rollback domains and current authorization. Distinct kernel
// dev numbers alone are insufficient. Provision must prove fresh explicit
// genesis authorization, not merely see an empty directory.
type WitnessAuthority interface {
	WithWitnessGrant(context.Context, WitnessAction, WitnessBinding, func() error) error
}

// WitnessReceipt is nonsecret external monotonic evidence exact to binding
// and stamp. PreviousSHA256 binds the complete preceding receipt, preventing
// an ambiguous CAS lineage. Genesis previous hash is empty.
type WitnessReceipt struct {
	BindingSHA256   string
	Stamp           TrustStamp
	PreviousSHA256  string
	ID, ProofSHA256 string
}

func WitnessReceiptSHA256(r WitnessReceipt) string {
	raw, _ := json.Marshal(r)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// WitnessAnchor MUST be independently current, durable and monotonically
// anchored outside BOTH local rollback domains. This remains an injected
// trusted primitive; a second local file/partition is not sufficient. Verify
// authenticates exact current receipt/binding. Advance atomically consumes
// exact prior receipt and returns a fresh chained receipt; uncertain outcome
// never authorizes a retry or reset. No network/default provider implemented.
type WitnessAnchor interface {
	VerifyWitness(context.Context, WitnessBinding, WitnessReceipt) error
	AdvanceWitness(context.Context, WitnessBinding, WitnessReceipt, TrustStamp) (WitnessReceipt, error)
}
type FileTrustWitnessOptions struct {
	Enabled                                              bool
	RegistryID, WitnessID, RegistryDomain, WitnessDomain string
	Authority                                            WitnessAuthority
	Anchor                                               WitnessAnchor
	// Explicit provisioning only. Default open requires an existing valid
	// record. Genesis must already be independently provisioned/verified.
	Provision bool
	Genesis   *WitnessReceipt
}
type fileWitnessPayload struct {
	Version int
	Binding WitnessBinding
	Receipt WitnessReceipt
}
type fileWitnessEnvelope struct {
	Payload fileWitnessPayload
	SHA256  string
}
type witnessIntent struct {
	Version int
	Binding WitnessBinding
	From    *WitnessReceipt
	To      TrustStamp
}
type FileTrustWitness struct {
	mu                sync.Mutex
	registry, root    *os.Root
	lock              *os.File
	identity          os.FileInfo
	binding           WitnessBinding
	authority         WitnessAuthority
	anchor            WitnessAnchor
	receipt           WitnessReceipt
	closed, uncertain bool
}

func validWitnessReceipt(r WitnessReceipt, b WitnessBinding) bool {
	if r.BindingSHA256 != WitnessBindingSHA256(b) || !validActor(r.ID) || !validDigest(r.ProofSHA256) {
		return false
	}
	if r.Stamp.Generation == 0 {
		return r.Stamp == (TrustStamp{}) && r.PreviousSHA256 == ""
	}
	return r.Stamp.Digest != ([32]byte{}) && validDigest(r.PreviousSHA256)
}
func sameWitnessReceipt(a, b WitnessReceipt) bool { return a == b }

// ObserveWitnessBinding only reports exact local kernel roots and proposed
// independent domain labels; it is NOT verification of independence. The
// external authority must attest them before provisioning or opening.
func ObserveWitnessBinding(registryRoot, witnessRoot *os.Root, registryID, witnessID, registryDomain, witnessDomain string) (WitnessBinding, error) {
	if registryRoot == nil || witnessRoot == nil || !validActor(registryID) || !validActor(witnessID) || !validActor(registryDomain) || !validActor(witnessDomain) || registryID == witnessID || registryDomain == witnessDomain {
		return WitnessBinding{}, ErrDurableTrustUncertain
	}
	rid, e := witnessRootID(registryRoot)
	if e != nil {
		return WitnessBinding{}, e
	}
	wid, e := witnessRootID(witnessRoot)
	if e != nil || rid.Device == wid.Device || rid == wid {
		return WitnessBinding{}, ErrDurableTrustUncertain
	}
	return WitnessBinding{registryID, witnessID, registryDomain, witnessDomain, rid, wid}, nil
}
func NewFileTrustWitness(ctx context.Context, registryRoot, witnessRoot *os.Root, o FileTrustWitnessOptions) (*FileTrustWitness, error) {
	if ctx == nil || ctx.Err() != nil || !o.Enabled || o.Authority == nil || o.Anchor == nil || o.Provision != (o.Genesis != nil) {
		return nil, ErrDurableTrustUncertain
	}
	b, e := ObserveWitnessBinding(registryRoot, witnessRoot, o.RegistryID, o.WitnessID, o.RegistryDomain, o.WitnessDomain)
	if e != nil {
		return nil, e
	}
	lock, fi, e := lockDurableTrust(witnessRoot)
	if e != nil {
		return nil, e
	}
	w := &FileTrustWitness{registry: registryRoot, root: witnessRoot, lock: lock, identity: fi, binding: b, authority: o.Authority, anchor: o.Anchor}
	if !w.rootsOK() {
		_ = lock.Close()
		return nil, ErrDurableTrustUncertain
	}
	if !o.Provision {
		e = w.granted(ctx, WitnessOpen, func() error {
			r, e := w.read()
			if e != nil || w.anchor.VerifyWitness(ctx, b, r) != nil {
				return ErrDurableTrustUncertain
			}
			w.receipt = r
			return nil
		})
	} else {
		genesis := *o.Genesis
		if !validWitnessReceipt(genesis, b) || genesis.Stamp != (TrustStamp{}) {
			_ = lock.Close()
			return nil, ErrDurableTrustUncertain
		}
		var pending os.FileInfo
		e = w.granted(ctx, WitnessProvision, func() error {
			if !w.absent(witnessStateName) || !w.absent(witnessPendingName) || w.anchor.VerifyWitness(ctx, b, genesis) != nil {
				return ErrDurableTrustUncertain
			}
			f, e := w.newIntent(witnessIntent{1, b, nil, genesis.Stamp})
			if e != nil {
				return e
			}
			pending, e = w.writeReceipt(f, genesis)
			return e
		})
		// No visible state on a denied/duplicate/uncertain grant. Pending file
		// remains as a hard refusal on reopen; no implicit genesis repair.
		if e == nil {
			e = w.publish(pending, genesis, ctx)
		}
	}
	if e != nil {
		_ = lock.Close()
		return nil, ErrDurableTrustUncertain
	}
	return w, nil
}
func (w *FileTrustWitness) rootsOK() bool {
	if w == nil || w.registry == nil || w.root == nil || w.lock == nil {
		return false
	}
	rid, e := witnessRootID(w.registry)
	if e != nil || rid != w.binding.RegistryRoot {
		return false
	}
	wid, e := witnessRootID(w.root)
	if e != nil || wid != w.binding.WitnessRoot || rid.Device == wid.Device {
		return false
	}
	f, e := w.root.Stat(".")
	if e != nil || !os.SameFile(f, w.identity) {
		return false
	}
	l, e := w.lock.Stat()
	return e == nil && os.SameFile(f, l)
}
func (w *FileTrustWitness) absent(name string) bool {
	_, e := w.root.Lstat(name)
	return errors.Is(e, os.ErrNotExist)
}
func (w *FileTrustWitness) granted(ctx context.Context, act WitnessAction, fn func() error) error {
	if ctx == nil || ctx.Err() != nil || !w.rootsOK() {
		return ErrDurableTrustUncertain
	}
	calls := 0
	var result error
	e := w.authority.WithWitnessGrant(ctx, act, w.binding, func() error {
		calls++
		if calls != 1 || ctx.Err() != nil || !w.rootsOK() {
			return ErrDurableTrustUncertain
		}
		result = fn()
		return result
	})
	if calls != 1 || e != nil || result != nil {
		return ErrDurableTrustUncertain
	}
	return nil
}
func (w *FileTrustWitness) read() (WitnessReceipt, error) {
	if !w.rootsOK() || !w.absent(witnessPendingName) {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	f, e := openFileWitness(w.root, witnessStateName, false)
	if e != nil {
		return WitnessReceipt{}, e
	}
	fi, e := f.Stat()
	if e != nil || fi.Size() < 1 || fi.Size() > maxWitnessBytes {
		_ = f.Close()
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxWitnessBytes+1))
	ce := f.Close()
	if e != nil || ce != nil || int64(len(raw)) != fi.Size() || len(raw) > maxWitnessBytes {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	var env fileWitnessEnvelope
	if e = json.Unmarshal(raw, &env); e != nil || env.Payload.Version != 1 || env.Payload.Binding != w.binding || !validWitnessReceipt(env.Payload.Receipt, w.binding) {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	canonical, e := json.Marshal(env)
	if e != nil || !bytes.Equal(canonical, raw) {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	p, e := json.Marshal(env.Payload)
	if e != nil {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	h := sha256.Sum256(p)
	if env.SHA256 != hex.EncodeToString(h[:]) {
		return WitnessReceipt{}, ErrDurableTrustUncertain
	}
	return env.Payload.Receipt, nil
}
func (w *FileTrustWitness) verifyCurrent(ctx context.Context) error {
	r, e := w.read()
	if e != nil || !sameWitnessReceipt(r, w.receipt) || w.anchor.VerifyWitness(ctx, w.binding, r) != nil {
		return ErrDurableTrustUncertain
	}
	return nil
}

// Create and sync a planned transition BEFORE external CAS. No deletion after
// errors. The pending file remains the refusal barrier on any crash.
func (w *FileTrustWitness) newIntent(v witnessIntent) (*os.File, error) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > maxWitnessBytes || !w.rootsOK() {
		return nil, ErrDurableTrustUncertain
	}
	f, e := openFileWitness(w.root, witnessPendingName, true)
	if e != nil {
		return nil, e
	}
	n, e := f.Write(raw)
	if e != nil || n != len(raw) || f.Sync() != nil || w.lock.Sync() != nil {
		_ = f.Close()
		return nil, ErrDurableTrustUncertain
	}
	return f, nil
}

// Rewrite only the already-owned exclusive pending handle with the verified
// receipt. Partial contents remain pending and never auto-recovered.
func (w *FileTrustWitness) writeReceipt(f *os.File, r WitnessReceipt) (os.FileInfo, error) {
	if f == nil || !validWitnessReceipt(r, w.binding) {
		if f != nil {
			_ = f.Close()
		}
		return nil, ErrDurableTrustUncertain
	}
	payload := fileWitnessPayload{1, w.binding, r}
	p, e := json.Marshal(payload)
	if e != nil {
		_ = f.Close()
		return nil, ErrDurableTrustUncertain
	}
	h := sha256.Sum256(p)
	raw, e := json.Marshal(fileWitnessEnvelope{payload, hex.EncodeToString(h[:])})
	if e != nil || len(raw) > maxWitnessBytes || f.Truncate(0) != nil {
		_ = f.Close()
		return nil, ErrDurableTrustUncertain
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		_ = f.Close()
		return nil, ErrDurableTrustUncertain
	}
	n, e := f.Write(raw)
	if e != nil || n != len(raw) || f.Sync() != nil {
		_ = f.Close()
		return nil, ErrDurableTrustUncertain
	}
	fi, e := f.Stat()
	if e != nil {
		_ = f.Close()
		return nil, ErrDurableTrustUncertain
	}
	if f.Close() != nil {
		return nil, ErrDurableTrustUncertain
	}
	return fi, nil
}
func (w *FileTrustWitness) publish(info os.FileInfo, r WitnessReceipt, ctx context.Context) error {
	if info == nil || !w.rootsOK() {
		return ErrDurableTrustUncertain
	}
	current, e := w.root.Lstat(witnessPendingName)
	if e != nil || !current.Mode().IsRegular() || !os.SameFile(info, current) || w.root.Rename(witnessPendingName, witnessStateName) != nil || w.lock.Sync() != nil {
		return ErrDurableTrustUncertain
	}
	final, e := w.root.Lstat(witnessStateName)
	if e != nil || !os.SameFile(info, final) {
		return ErrDurableTrustUncertain
	}
	got, e := w.read()
	if e != nil || !sameWitnessReceipt(got, r) || w.anchor.VerifyWitness(ctx, w.binding, r) != nil {
		return ErrDurableTrustUncertain
	}
	w.receipt = r
	return nil
}

// Verify satisfies TrustWitness. An expected stale caller stamp is simply
// denied; actual file/anchor/binding uncertainty quarantines this witness.
func (w *FileTrustWitness) Verify(ctx context.Context, stamp TrustStamp) error {
	if w == nil || ctx == nil || ctx.Err() != nil {
		return ErrDurableTrustUncertain
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.uncertain || stamp != w.receipt.Stamp {
		return ErrDurableTrustUncertain
	}
	if e := w.granted(ctx, WitnessVerify, func() error { return w.verifyCurrent(ctx) }); e != nil {
		w.uncertain = true
		return e
	}
	return nil
}
func (w *FileTrustWitness) Advance(ctx context.Context, from, to TrustStamp) error {
	if w == nil || ctx == nil || ctx.Err() != nil {
		return ErrDurableTrustUncertain
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed || w.uncertain || from != w.receipt.Stamp || from.Generation == ^uint64(0) || to.Generation != from.Generation+1 || to.Digest == ([32]byte{}) {
		return ErrDurableTrustUncertain
	}
	var next WitnessReceipt
	var pending os.FileInfo
	e := w.granted(ctx, WitnessAdvance, func() error {
		if w.verifyCurrent(ctx) != nil {
			return ErrDurableTrustUncertain
		}
		prev := w.receipt
		f, e := w.newIntent(witnessIntent{1, w.binding, &prev, to})
		if e != nil {
			return e
		}
		// No retry if anchor may have advanced; preserve pending intent.
		next, e = w.anchor.AdvanceWitness(ctx, w.binding, prev, to)
		if e != nil || !validWitnessReceipt(next, w.binding) || next.Stamp != to || next.PreviousSHA256 != WitnessReceiptSHA256(prev) || next.ID == prev.ID || next.ProofSHA256 == prev.ProofSHA256 || w.anchor.VerifyWitness(ctx, w.binding, next) != nil {
			_ = f.Close()
			return ErrDurableTrustUncertain
		}
		pending, e = w.writeReceipt(f, next)
		return e
	})
	if e != nil {
		w.uncertain = true
		return e
	}
	if e = w.publish(pending, next, ctx); e != nil {
		w.uncertain = true
		return e
	}
	return nil
}
func (w *FileTrustWitness) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.uncertain {
		return ErrDurableTrustUncertain
	}
	if w.closed {
		return nil
	}
	w.closed = true
	if w.lock.Close() != nil {
		w.uncertain = true
		return ErrDurableTrustUncertain
	}
	return nil
}

// VerifyRegistryRoot prevents reusing this witness for a different registry
// root even if another directory is on the same filesystem and at genesis.
func (w *FileTrustWitness) VerifyRegistryRoot(root *os.Root) error {
	if w == nil || root == nil {
		return ErrDurableTrustUncertain
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	id, e := witnessRootID(root)
	if e != nil || w.closed || w.uncertain || id != w.binding.RegistryRoot || !w.rootsOK() {
		return ErrDurableTrustUncertain
	}
	return nil
}
