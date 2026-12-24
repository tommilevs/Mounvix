package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func operatorManifest(t *testing.T, data map[string][]byte, key []byte) []byte {
	t.Helper()
	env := AuthenticatedManifest{Generation: "gen", Manifest: ScrubManifest{Version: 1}}
	for n, b := range data {
		env.Manifest.Entries = append(env.Manifest.Entries, scrubEntry(n, ScrubFileKind, b))
	}
	mac, e := manifestMAC(env, key)
	if e != nil {
		t.Fatal(e)
	}
	env.MAC = mac
	raw, e := json.Marshal(env)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}
func assertOperatorRedacted(t *testing.T, v OperatorVerification) {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"secret-file", "secret-target", "secret-source", "secret-reason", "sha256", "hash_state", "cursor", "token", "receipt"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("public report leaked %s", s)
		}
	}
	if v.Verified+v.Disagreement+v.Unknown != v.Examined || v.Examined+v.Pending != v.Expected {
		t.Fatalf("inconsistent counts %+v", v)
	}
}
func TestOperatorManifestOnlyExpected(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	raw := operatorManifest(t, map[string][]byte{"secret-file": []byte("a")}, key)
	v, e := AuthenticatedManifestReport(bytes.NewReader(raw), "gen", key)
	if e != nil || !v.ManifestAuthenticated || v.Status != VerificationUnknown || v.Pending != 1 || v.Complete {
		t.Fatalf("manifest overclaimed %+v %v", v, e)
	}
	assertOperatorRedacted(t, v)
	v, e = AuthenticatedManifestReport(bytes.NewReader(raw), "gen", bytes.Repeat([]byte{3}, 32))
	if e == nil || v.ManifestAuthenticated || v.Status != VerificationUnknown {
		t.Fatal("untrusted manifest reported")
	}
}
func TestOperatorScrubCompleteResumeAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	data := map[string][]byte{"secret-file": bytes.Repeat([]byte("abcd"), 333)}
	raw := operatorManifest(t, data, key)
	_, _, open, _ := buildFixture(t, data)
	p, e := NewOperatorScrubSession(bytes.NewReader(raw), "gen", "run-1", "secret-target", key)
	if e != nil {
		t.Fatal(e)
	}
	check := func(_ context.Context, id string) error {
		if id != "secret-target" {
			return errors.New("wrong target")
		}
		return nil
	}
	b := ScrubBudget{MaxBytes: 512, MaxItems: 1, MaxTarHeaders: 1}
	var c OperatorScrubCursor
	for i := 0; i < 5; i++ {
		next, v, e := p.Step(context.Background(), c, b, check, open, key)
		if e != nil {
			t.Fatal(e)
		}
		assertOperatorRedacted(t, v)
		if v.LastBytesRead > b.MaxBytes {
			t.Fatal("budget exceeded")
		}
		if i < 2 && (v.Complete || v.Status != VerificationUnknown) {
			t.Fatal("partial cycle reported verified")
		}
		if v.Complete {
			if v.Status != VerificationVerified || v.Verified != 1 {
				t.Fatal("valid cycle not verified")
			}
			forged := next
			forged.Verified = 0
			forged.Unknown = 1
			if _, e := p.Snapshot(forged, key); e == nil {
				t.Fatal("tampered checkpoint accepted")
			}
			other, _ := NewOperatorScrubSession(bytes.NewReader(raw), "gen", "run-2", "secret-target", key)
			if _, e := other.Snapshot(next, key); e == nil {
				t.Fatal("old run replay accepted")
			}
			return
		}
		serialized, _ := json.Marshal(next)
		c, e = DecodeOperatorScrubCursor(bytes.NewReader(serialized))
		if e != nil {
			t.Fatal(e)
		}
	}
	t.Fatal("cycle never completed")
}
func TestOperatorScrubDisagreementUnknownAndFailedRoot(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	data := map[string][]byte{"secret-file-a": []byte("aaaa"), "secret-file-b": []byte("bbbb"), "secret-file-c": []byte("cccc")}
	raw := operatorManifest(t, data, key)
	s, _, open, _ := buildFixture(t, data)
	if e := os.WriteFile(filepath.Join(s, "secret-file-a"), []byte("xxxx"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(s, "secret-file-b")); e != nil {
		t.Fatal(e)
	}
	p, e := NewOperatorScrubSession(bytes.NewReader(raw), "gen", "run", "secret-target", key)
	if e != nil {
		t.Fatal(e)
	}
	wrapped := func(ctx context.Context, n string) (ScrubReadFile, error) {
		if n == "secret-file-c" {
			return nil, errors.New("secret-reason")
		}
		return open(ctx, n)
	}
	_, v, e := p.Step(context.Background(), OperatorScrubCursor{}, DefaultScrubBudget(), func(context.Context, string) error { return nil }, wrapped, key)
	if e != nil || !v.Complete || v.Status != VerificationDisagreement || v.Disagreement != 2 || v.Unknown != 1 || v.Verified != 0 {
		t.Fatalf("bad classification %+v %v", v, e)
	}
	assertOperatorRedacted(t, v)
	calls := 0
	check := func(context.Context, string) error {
		calls++
		if calls > 1 {
			return errors.New("secret-reason")
		}
		return nil
	}
	c, v, e := p.Step(context.Background(), OperatorScrubCursor{}, DefaultScrubBudget(), check, wrapped, key)
	if e == nil || v.Complete || v.Examined != 0 || v.Status != VerificationUnknown {
		t.Fatal("failed root certified")
	}
	assertOperatorRedacted(t, v)
	v, e = p.Snapshot(c, key)
	if e != nil || v.Examined != 0 {
		t.Fatal("failed root advanced checkpoint")
	}
	// Unknown-only completed cycle must not become verified.
	p, _ = NewOperatorScrubSession(bytes.NewReader(raw), "gen", "unknown-run", "secret-target", key)
	_, v, e = p.Step(context.Background(), OperatorScrubCursor{}, DefaultScrubBudget(), func(context.Context, string) error { return nil }, func(context.Context, string) (ScrubReadFile, error) { return nil, errors.New("secret-reason") }, key)
	if e != nil || !v.Complete || v.Status != VerificationUnknown || v.Unknown != 3 {
		t.Fatal("unknown-only scan falsely verified")
	}
	assertOperatorRedacted(t, v)
}
func TestOperatorRestoreProjectionCompleteAndFailure(t *testing.T) {
	p, a, s, _, key := restoreFixture(t, map[string][]byte{"secret-file": []byte("aaaa")}, "")
	var c RestoreRehearsalCursor
	for i := 0; i < 5; i++ {
		r, e := p.Step(context.Background(), c, DefaultLocalBackupBudget(), a, key)
		if e != nil {
			t.Fatal(e)
		}
		v, e := p.RestoreOperatorSnapshot(r.Cursor, key)
		if e != nil {
			t.Fatal(e)
		}
		assertOperatorRedacted(t, v)
		if v.Complete {
			if v.Status != VerificationVerified || v.Verified != 1 {
				t.Fatal("bad completion projection")
			}
			tampered := r.Cursor
			tampered.FinalChecked = 0
			if _, e := p.RestoreOperatorSnapshot(tampered, key); e == nil {
				t.Fatal("forged completion accepted")
			}
			break
		}
		if v.Status != VerificationUnknown {
			t.Fatal("incomplete restore reported verified")
		}
		c = r.Cursor
	}
	// Fresh source disagreement in a separate disposable fixture.
	p, a, s, _, key = restoreFixture(t, map[string][]byte{"secret-file": []byte("aaaa")}, "")
	if e := os.WriteFile(filepath.Join(s, "secret-file"), []byte("bbbb"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := p.Step(context.Background(), RestoreRehearsalCursor{}, DefaultLocalBackupBudget(), a, key)
	if e == nil {
		t.Fatal("corrupt source accepted")
	}
	v, e := p.RestoreOperatorObservation(r, key)
	if e != nil || v.Status != VerificationDisagreement || v.Complete || v.Disagreement != 1 {
		t.Fatalf("bad disagreement %+v %v", v, e)
	}
	assertOperatorRedacted(t, v)
	v, e = p.RestoreOperatorSnapshot(r.Cursor, key)
	if e != nil || v.Status != VerificationUnknown {
		t.Fatal("transient failure should not be authenticated history")
	}
}
