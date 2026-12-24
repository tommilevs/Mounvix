package peertransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"sort"
	"time"
)

const durableTrustState = "peer-trust-v1.json"
const durableTrustPending = "peer-trust-v1.pending"
const maxDurableTrustBytes = 64 << 10

var ErrDurableTrustUncertain = errors.New("peer trust state uncertain; operator reconciliation required")

// TrustStamp is an independently anchored generation and canonical payload
// digest. Genesis is the all-zero stamp. A checksum alone cannot detect replay
// of an older valid file.
type TrustStamp struct {
	Generation uint64
	Digest     [32]byte
}

// TrustWitness MUST be a separate durable monotonic authority not rolled back
// with this directory. Advance is exact compare-and-swap, never a best-effort
// overwrite, and Verify rejects missing or mismatched state. No default
// witness or local-file-only fallback is provided.
type TrustWitness interface {
	Verify(context.Context, TrustStamp) error
	Advance(context.Context, TrustStamp, TrustStamp) error
}

// RegistryBoundTrustWitness optionally enforces the actual pinned registry
// root in addition to the generic externally scoped witness contract.
// FileTrustWitness always implements this check.
type RegistryBoundTrustWitness interface {
	TrustWitness
	VerifyRegistryRoot(*os.Root) error
}

func witnessMatchesRegistry(w TrustWitness, root *os.Root) bool {
	if bound, ok := w.(RegistryBoundTrustWitness); ok {
		return bound.VerifyRegistryRoot(root) == nil
	}
	return true
}

type DurableConsentReceipt struct {
	ID, Digest string // public nonsecret receipt ID and SHA256 proof digest
	AcceptedAt time.Time
}
type DurableTrustRecord struct {
	Record                                          EnrollmentRecord
	LocalCertificateSHA256, RemoteCertificateSHA256 string
	Receipt                                         DurableConsentReceipt
}
type trustPayload struct {
	Version    int
	Generation uint64
	Records    []DurableTrustRecord
}
type trustEnvelope struct {
	Payload trustPayload
	SHA256  string
}
type durableTrustStore struct {
	root     *os.Root
	lock     *os.File
	identity os.FileInfo
	witness  TrustWitness
	local    Enrollment
	prefixes []netip.Prefix
	limit    int
	stamp    TrustStamp
	records  []DurableTrustRecord
}

func certDigest(e Enrollment) string {
	h := sha256.Sum256(e.CertificateDER)
	return hex.EncodeToString(h[:])
}
func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != "0000000000000000000000000000000000000000000000000000000000000000"
}
func validDurableReceipt(r DurableConsentReceipt) bool {
	return validActor(r.ID) && validDigest(r.Digest) && !r.AcceptedAt.IsZero()
}
func sameReceipt(a, b DurableConsentReceipt) bool {
	return a.ID == b.ID && a.Digest == b.Digest && a.AcceptedAt.Equal(b.AcceptedAt)
}
func sameRecord(a, b EnrollmentRecord) bool {
	return a.Local == b.Local && a.Remote == b.Remote && a.ExpiresAt.Equal(b.ExpiresAt)
}
func (s *durableTrustStore) validRecords(records []DurableTrustRecord) bool {
	if records == nil || len(records) > s.limit || len(records) > 32 {
		return false
	}
	for i, r := range records {
		p := r.Record
		if p.Local != s.local.Peer || r.LocalCertificateSHA256 != certDigest(s.local) || !validDigest(r.RemoteCertificateSHA256) || !validActor(p.Remote.ID) || p.Remote.ID == p.Local.ID || p.Remote.Fingerprint == p.Local.Fingerprint || p.Remote.Fingerprint == ([32]byte{}) || !validLAN(p.Local.Endpoint, p.Remote.Endpoint, s.prefixes) || !validDurableReceipt(r.Receipt) || !p.ExpiresAt.After(r.Receipt.AcceptedAt) || p.ExpiresAt.Sub(r.Receipt.AcceptedAt) > maxEnrollmentTTL+5*time.Minute {
			return false
		}
		if i > 0 && records[i-1].Record.Remote.ID >= p.Remote.ID {
			return false
		}
		for _, prev := range records[:i] {
			if collides(prev.Record.Remote, p.Remote) || prev.Receipt.ID == r.Receipt.ID || prev.Receipt.Digest == r.Receipt.Digest {
				return false
			}
		}
	}
	return true
}
func (s *durableTrustStore) rootOK() bool {
	if s == nil || s.root == nil || s.lock == nil {
		return false
	}
	a, e := s.root.Stat(".")
	if e != nil || !a.IsDir() || a.Mode().Perm() != 0700 || !os.SameFile(a, s.identity) {
		return false
	}
	b, e := s.lock.Stat()
	return e == nil && os.SameFile(a, b)
}
func (s *durableTrustStore) read() (TrustStamp, []DurableTrustRecord, error) {
	bad := func() (TrustStamp, []DurableTrustRecord, error) { return TrustStamp{}, nil, ErrDurableTrustUncertain }
	if !s.rootOK() {
		return bad()
	}
	if _, e := s.root.Lstat(durableTrustPending); !errors.Is(e, os.ErrNotExist) {
		return bad()
	}
	if _, e := s.root.Lstat(durableTrustState); errors.Is(e, os.ErrNotExist) {
		return TrustStamp{}, []DurableTrustRecord{}, nil
	} else if e != nil {
		return bad()
	}
	f, e := openDurableTrustFile(s.root, durableTrustState, false)
	if e != nil {
		return bad()
	}
	fi, e := f.Stat()
	if e != nil || fi.Size() < 1 || fi.Size() > maxDurableTrustBytes {
		_ = f.Close()
		return bad()
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxDurableTrustBytes+1))
	ce := f.Close()
	if e != nil || ce != nil || int64(len(raw)) != fi.Size() || len(raw) > maxDurableTrustBytes {
		return bad()
	}
	var env trustEnvelope
	if e = json.Unmarshal(raw, &env); e != nil || env.Payload.Version != 1 || env.Payload.Generation == 0 || !s.validRecords(env.Payload.Records) {
		return bad()
	}
	// Canonical bytes reject duplicate/unknown fields, noncanonical numbers,
	// partial/trailing content and alternate encodings.
	canonical, e := json.Marshal(env)
	if e != nil || !bytes.Equal(canonical, raw) {
		return bad()
	}
	payload, e := json.Marshal(env.Payload)
	if e != nil {
		return bad()
	}
	digest := sha256.Sum256(payload)
	if env.SHA256 != hex.EncodeToString(digest[:]) {
		return bad()
	}
	return TrustStamp{env.Payload.Generation, digest}, env.Payload.Records, nil
}
func (s *durableTrustStore) check(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || !witnessMatchesRegistry(s.witness, s.root) {
		return ErrDurableTrustUncertain
	}
	stamp, _, e := s.read()
	if e != nil || stamp != s.stamp || s.witness.Verify(ctx, stamp) != nil {
		return ErrDurableTrustUncertain
	}
	return nil
}
func (s *durableTrustStore) save(ctx context.Context, records []DurableTrustRecord) error {
	if s.check(ctx) != nil || s.stamp.Generation == ^uint64(0) {
		return ErrDurableTrustUncertain
	}
	records = append([]DurableTrustRecord{}, records...)
	sort.Slice(records, func(i, j int) bool { return records[i].Record.Remote.ID < records[j].Record.Remote.ID })
	if !s.validRecords(records) {
		return ErrDurableTrustUncertain
	}
	payload := trustPayload{1, s.stamp.Generation + 1, records}
	raw, e := json.Marshal(payload)
	if e != nil {
		return ErrDurableTrustUncertain
	}
	digest := sha256.Sum256(raw)
	next := TrustStamp{payload.Generation, digest}
	data, e := json.Marshal(trustEnvelope{payload, hex.EncodeToString(digest[:])})
	if e != nil || len(data) > maxDurableTrustBytes {
		return ErrDurableTrustUncertain
	}
	f, e := openDurableTrustFile(s.root, durableTrustPending, true)
	if e != nil {
		return ErrDurableTrustUncertain
	}
	// Never remove pending state after any uncertain write/witness/rename.
	n, e := f.Write(data)
	if e != nil || n != len(data) || f.Sync() != nil {
		_ = f.Close()
		return ErrDurableTrustUncertain
	}
	info, e := f.Stat()
	if e != nil {
		_ = f.Close()
		return ErrDurableTrustUncertain
	}
	if f.Close() != nil || s.lock.Sync() != nil || !s.rootOK() {
		return ErrDurableTrustUncertain
	}
	current, e := s.root.Lstat(durableTrustPending)
	if e != nil || !os.SameFile(info, current) {
		return ErrDurableTrustUncertain
	}
	if ctx.Err() != nil || s.witness.Advance(ctx, s.stamp, next) != nil {
		return ErrDurableTrustUncertain
	}
	// Witness has advanced. Any interruption here rejects old state or pending
	// entry on reopen. Never automatically roll back the external witness.
	current, e = s.root.Lstat(durableTrustPending)
	if e != nil || !os.SameFile(info, current) || !s.rootOK() || s.root.Rename(durableTrustPending, durableTrustState) != nil || s.lock.Sync() != nil {
		return ErrDurableTrustUncertain
	}
	final, e := s.root.Lstat(durableTrustState)
	if e != nil || !os.SameFile(info, final) {
		return ErrDurableTrustUncertain
	}
	actual, _, e := s.read()
	if e != nil || actual != next || s.witness.Verify(ctx, next) != nil {
		return ErrDurableTrustUncertain
	}
	s.stamp = next
	s.records = records
	return nil
}
