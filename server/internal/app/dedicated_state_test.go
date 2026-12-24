package app

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// In-memory adapter test seam only, not a production authority.
type receiptFixture struct {
	files map[string][]byte
	ids   []volumeguard.Identity
	fail  bool
}

func (f *receiptFixture) Verify() error {
	if f.fail {
		return ErrDedicatedState
	}
	return nil
}
func (f *receiptFixture) MatchesContent(ids []volumeguard.Identity) bool {
	return !f.fail && reflect.DeepEqual(f.ids, ids)
}
func (f *receiptFixture) Read(name string) ([]byte, error) {
	if f.fail {
		return nil, ErrDedicatedState
	}
	b, ok := f.files[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return bytes.Clone(b), nil
}
func (f *receiptFixture) Replace(name string, b []byte) error {
	if f.fail {
		return ErrDedicatedState
	}
	f.files[name] = bytes.Clone(b)
	return nil
}
func (f *receiptFixture) Create(name string, b []byte) error {
	if f.fail {
		return ErrDedicatedState
	}
	if _, ok := f.files[name]; ok {
		return os.ErrExist
	}
	return f.Replace(name, b)
}

func TestDedicatedStateContract(t *testing.T) {
	id := volumeguard.Identity{MountPoint: "/content", UUID: "11111111-1111-1111-1111-111111111111", Marker: "0123456789abcdef0123456789abcdef"}
	f := &receiptFixture{files: map[string][]byte{}, ids: []volumeguard.Identity{id}}
	s := &DedicatedState{io: f}
	if _, e := s.LoadConfig(); !errors.Is(e, ErrDedicatedState) || len(f.files) != 0 {
		t.Fatal("load bootstrapped")
	}
	c := DefaultConfig()
	c.Roots = []Root{{Name: "content", Path: id.MountPoint, VolumeGuard: &id}}
	c.Feeds.Enabled = false
	c.DataDir = "/private"
	c.Port = 48101
	c.AIModel = "example"
	c.Lang = "en"
	c.PublicScheme = "https"
	c.PublicBasePath = "/m"
	if e := s.SaveConfig(c); e != nil {
		t.Fatal(e)
	}
	got, e := s.LoadConfig()
	if e != nil || !reflect.DeepEqual(c, got) {
		t.Fatalf("schema mismatch %v", e)
	}
	old := bytes.Clone(f.files[dedicatedConfigFile])
	c.Roots[0].VolumeGuard = &volumeguard.Identity{MountPoint: id.MountPoint, UUID: "22222222-2222-2222-2222-222222222222", Marker: id.Marker}
	if !errors.Is(s.SaveConfig(c), ErrDedicatedState) || !bytes.Equal(old, f.files[dedicatedConfigFile]) {
		t.Fatal("unbound configuration accepted")
	}
	a := AuditEntry{At: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), User: "fixture", Act: "share_revoke", Info: "redacted example"}
	if e = s.AppendAuditReceipt(1, a); e != nil {
		t.Fatal(e)
	}
	if e = s.AppendAuditReceipt(1, a); e != nil {
		t.Fatal(e)
	}
	b, e := s.ReadAuditReceipt(1)
	if e != nil || b.Info != "link revoked" {
		t.Fatal("redaction or read failed")
	}
	a.Act = "changed"
	if !errors.Is(s.AppendAuditReceipt(1, a), ErrAuditConflict) {
		t.Fatal("overwrite accepted")
	}
	if !errors.Is(s.AppendAuditReceipt(maxDedicatedAuditReceipt+1, a), ErrDedicatedState) {
		t.Fatal("unbounded slot")
	}
	if !errors.Is(s.AppendAuditReceipt(0, a), ErrDedicatedState) {
		t.Fatal("zero slot")
	}
	f.files["audit-0002.jsonl"] = []byte("{}\n")
	if _, e = s.ReadAuditReceipt(2); !errors.Is(e, ErrDedicatedState) {
		t.Fatal("corrupt receipt accepted")
	}
	f.fail = true
	if _, e = s.LoadConfig(); !errors.Is(e, ErrDedicatedState) {
		t.Fatal("unavailable state accepted")
	}
}
