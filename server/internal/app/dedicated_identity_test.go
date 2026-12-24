package app

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

func TestDedicatedIdentityContract(t *testing.T) {
	id := volumeguard.Identity{MountPoint: "/content", UUID: "11111111-1111-1111-1111-111111111111", Marker: "0123456789abcdef0123456789abcdef"}
	f := &receiptFixture{files: map[string][]byte{}, ids: []volumeguard.Identity{id}}
	state := &DedicatedState{io: f}
	c := DefaultConfig()
	c.Roots = []Root{{Name: "content", Path: id.MountPoint, VolumeGuard: &id}}
	c.Feeds.Enabled = false
	c.DataDir = "/private"
	if e := state.SaveConfig(c); e != nil {
		t.Fatal(e)
	}
	if _, e := NewDedicatedIdentityStore(state); e == nil {
		t.Fatal("missing users bootstrap")
	}
	h, _ := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	admin := User{Name: "admin", Role: "admin", PassHash: string(h)}
	reader := User{Name: "reader", Role: "user", PassHash: string(h), ACL: map[string]string{"content": "rw"}}
	users := []User{admin, reader}
	token := strings.Repeat("a", 32)
	now := time.Now()
	share1 := share.Share{Token: token, Root: "content", Path: "file.txt", CreatedBy: "reader", CreatedAt: now, ExpiresAt: now.Add(time.Hour), PasswordHash: string(h), AllowUpload: true}
	write := func(name string, v any) {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		f.files[name] = b
	}
	write("users.json", users)
	write("shares.json", []share.Share{share1, share1})
	if _, e := NewDedicatedIdentityStore(state); e == nil {
		t.Fatal("duplicate share accepted")
	}
	write("shares.json", []share.Share{share1})
	s, e := NewDedicatedIdentityStore(state)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewDedicatedIdentityStore(state); e == nil {
		t.Fatal("duplicate adapter")
	}
	at, e := s.Login("admin", "fixture-password", true)
	if e != nil {
		t.Fatal(e)
	}
	rt, e := s.Login("reader", "fixture-password", false)
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.Authorize(rt, "content", true)
	if e != nil || p.Name != "reader" {
		t.Fatal("auth failed")
	}
	p.ACL["content"] = ""
	if _, e = s.Authorize(rt, "content", true); e != nil {
		t.Fatal("mutable principal escaped")
	}
	if _, e = s.AuthorizeShare(token, "bad", false); e == nil {
		t.Fatal("bad share password")
	}
	if v, e := s.AuthorizeShare(token, "fixture-password", true); e != nil || v.Token != "" || v.PasswordHash != "" {
		t.Fatal("share auth or redaction failed")
	}
	if e = s.SaveUser(at, reader, false); e == nil {
		t.Fatal("collision accepted")
	}
	reader.ACL = map[string]string{"content": "r"}
	if e = s.SaveUser(at, reader, true); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Authorize(rt, "content", false); e == nil {
		t.Fatal("stale session survived ACL change")
	}
	if _, e = s.AuthorizeShare(token, "fixture-password", true); e == nil {
		t.Fatal("stale share write permission")
	}
	rt, e = s.Login("reader", "fixture-password", false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Authorize(rt, "content", true); e == nil {
		t.Fatal("read-only ACL bypass")
	}
	if e = s.RevokeShare(rt, token); e != nil {
		t.Fatal(e)
	}
	if _, e = s.AuthorizeShare(token, "fixture-password", false); e == nil {
		t.Fatal("revoked share survived")
	}
	s.RevokeSession(rt)
	if _, e = s.Authorize(rt, "content", false); e == nil {
		t.Fatal("session revocation failed")
	}
	// Restart uses the same durable files but a new ephemeral session map.
	restarted, e := NewDedicatedIdentityStore(&DedicatedState{io: f})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = restarted.Authorize(at, "content", false); e == nil {
		t.Fatal("session persisted across restart")
	}
	if _, e = restarted.AuthorizeShare(token, "fixture-password", false); e == nil {
		t.Fatal("share revocation not persisted")
	}
	rt, e = restarted.Login("reader", "fixture-password", false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = restarted.Authorize(rt, "content", true); e == nil {
		t.Fatal("ACL change not persisted")
	}
	f.files["users.json"] = []byte("null")
	if _, e = restarted.Authorize(rt, "content", false); e == nil {
		t.Fatal("corrupt users accepted")
	}
	f.fail = true
	if _, e = restarted.Login("reader", "fixture-password", false); e == nil {
		t.Fatal("unavailable namespace accepted")
	}
}
