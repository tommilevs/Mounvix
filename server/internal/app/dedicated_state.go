package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const dedicatedConfigFile = "config.json"
const maxDedicatedAuditReceipt = 4096
const maxDedicatedAuditBytes = 8 * 1024

var ErrDedicatedState = errors.New("dedicated state unavailable")
var ErrAuditConflict = errors.New("audit receipt conflict")

type dedicatedStateIO interface {
	Verify() error
	MatchesContent([]volumeguard.Identity) bool
	Read(string) ([]byte, error)
	Replace(string, []byte) error
	Create(string, []byte) error
}

// DedicatedState is opt-in and does not initialize App, legacy Store, or the
// runtime namespace. One trusted provisioner owns this adapter for its
// lifetime and must guarantee exclusivity of the underlying state volume.
// Remaining ambient stores prevent guarded startup admission today.
type DedicatedState struct {
	mu          sync.Mutex
	io          dedicatedStateIO
	authClaimed bool
}

func NewDedicatedState(ns *volumeguard.StateNamespace) (*DedicatedState, error) {
	if ns == nil || ns.Verify() != nil {
		return nil, ErrDedicatedState
	}
	return &DedicatedState{io: ns}, nil
}

func (s *DedicatedState) validConfig(c Config) bool {
	if len(c.Roots) == 0 || len(c.Roots) > 32 || c.Feeds.Enabled || strings.TrimSpace(c.RcloneSourceRoot) != "" || strings.TrimSpace(c.DataDir) == "" {
		return false
	}
	ids := make([]volumeguard.Identity, 0, len(c.Roots))
	names := map[string]bool{}
	uuids := map[string]bool{}
	for _, r := range c.Roots {
		if r.Name == "" || names[r.Name] || r.VolumeGuard == nil || r.VolumeGuard.Validate() != nil || r.Path != r.VolumeGuard.MountPoint || uuids[r.VolumeGuard.UUID] {
			return false
		}
		names[r.Name] = true
		uuids[r.VolumeGuard.UUID] = true
		ids = append(ids, *r.VolumeGuard)
	}
	return s.io.MatchesContent(ids)
}

// LoadConfig performs no bootstrap and uses the existing JSON schema/defaults.
// It does not activate or evaluate ambient state paths.
func (s *DedicatedState) LoadConfig() (Config, error) {
	if s == nil || s.io == nil {
		return Config{}, ErrDedicatedState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e := s.io.Read(dedicatedConfigFile)
	if e != nil {
		return Config{}, ErrDedicatedState
	}
	c := DefaultConfig()
	if e = json.Unmarshal(b, &c); e != nil {
		return Config{}, ErrDedicatedState
	}
	if c.Port == 0 {
		c.Port = 48100
	}
	if c.Lang == "" {
		c.Lang = "ru"
	}
	if !s.validConfig(c) {
		return Config{}, ErrDedicatedState
	}
	return c, nil
}

// SaveConfig explicitly initializes/replaces the dedicated config only.
// It is not a migration from any arbitrary ambient path.
func (s *DedicatedState) SaveConfig(c Config) error {
	if s == nil || s.io == nil {
		return ErrDedicatedState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.validConfig(c) {
		return ErrDedicatedState
	}
	b, e := json.MarshalIndent(c, "", "  ")
	if e != nil || len(b) > 1<<20 {
		return ErrDedicatedState
	}
	if e = s.io.Replace(dedicatedConfigFile, b); e != nil {
		return ErrDedicatedState
	}
	return nil
}

func auditReceiptName(slot uint32) (string, error) {
	if slot == 0 || slot > maxDedicatedAuditReceipt {
		return "", ErrDedicatedState
	}
	return fmt.Sprintf("audit-%04d.jsonl", slot), nil
}

func auditReceiptBytes(e AuditEntry) ([]byte, error) {
	if e.At.IsZero() || e.Act == "" || len(e.Act) > 128 || len(e.User) > 256 || len(e.Info) > 4096 {
		return nil, ErrDedicatedState
	}
	if e.Act == "share_revoke" {
		e.Info = "link revoked"
	}
	b, err := json.Marshal(e)
	if err != nil || len(b) >= maxDedicatedAuditBytes {
		return nil, ErrDedicatedState
	}
	return append(b, '\n'), nil
}

// AppendAuditReceipt is bounded append-only storage, one immutable legacy
// AuditEntry JSONL record per caller-assigned slot. Persist the caller's
// sequence/time before retry; byte-identical retry is idempotent and any
// disagreement is a conflict. Slots are capped at 4096 per dedicated namespace;
// exhaustion requires an explicitly provisioned new private namespace. There
// is no automatic rollover/deletion, complete-history claim, or live audit
// tail migration. The caller must not include credentials in event fields.
func (s *DedicatedState) AppendAuditReceipt(slot uint32, entry AuditEntry) error {
	if s == nil || s.io == nil {
		return ErrDedicatedState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, e := auditReceiptName(slot)
	if e != nil {
		return e
	}
	b, e := auditReceiptBytes(entry)
	if e != nil {
		return e
	}
	e = s.io.Create(name, b)
	if e == nil {
		return nil
	}
	if !errors.Is(e, os.ErrExist) {
		return ErrDedicatedState
	}
	prior, e := s.io.Read(name)
	if e != nil {
		return ErrDedicatedState
	}
	if !bytes.Equal(prior, b) {
		return ErrAuditConflict
	}
	return nil
}

func (s *DedicatedState) ReadAuditReceipt(slot uint32) (AuditEntry, error) {
	if s == nil || s.io == nil {
		return AuditEntry{}, ErrDedicatedState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name, e := auditReceiptName(slot)
	if e != nil {
		return AuditEntry{}, e
	}
	b, e := s.io.Read(name)
	if e != nil || len(b) > maxDedicatedAuditBytes {
		return AuditEntry{}, ErrDedicatedState
	}
	var result AuditEntry
	if e = json.Unmarshal(b, &result); e != nil {
		return AuditEntry{}, ErrDedicatedState
	}
	canonical, e := auditReceiptBytes(result)
	if e != nil || !bytes.Equal(b, canonical) {
		return AuditEntry{}, ErrDedicatedState
	}
	return result, nil
}
