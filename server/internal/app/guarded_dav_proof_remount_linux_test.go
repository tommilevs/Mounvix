//go:build linux

package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/davproof"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func TestGuardedDAVProofSharedPrivateRootEntries(t *testing.T) {
	dir := proofFixtureDir(t)
	for _, name := range []string{".mounvix-upload-staging", ".mounvix-trash", ".mounvix-peer-staging", volumeguard.VersionObjectsName} {
		if !volumeguard.ReservedRootEntry(name) {
			t.Fatal("private name not reserved")
		}
		if e := os.Mkdir(filepath.Join(dir, name), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(dir, name, "hidden"), []byte("synthetic"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(filepath.Join(dir, ".ordinary"), []byte("visible"), 0600); e != nil {
		t.Fatal(e)
	}
	key := testProofKey(t)
	a := fixtureProofAdapter(t, dir, key)
	r := signedProofRequest("", "1", 41)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 207 || !strings.Contains(w.Body.String(), ".ordinary") {
		t.Fatalf("root proof failed %d", w.Code)
	}
	checkProofWire(t, key, r, w, proofFixtureURI, "1", "207", "complete")
	for i, name := range []string{".mounvix-upload-staging", ".mounvix-trash", ".mounvix-peer-staging", volumeguard.VersionObjectsName} {
		if strings.Contains(w.Body.String(), name) {
			t.Fatal("private stage leaked")
		}
		forbidden := httptest.NewRecorder()
		a.ServeHTTP(forbidden, signedProofRequest(name, "0", byte(42+i)))
		if forbidden.Code != 400 || forbidden.Header().Get(davproof.ProofHeader) != "" {
			t.Fatal("private stage signed")
		}
	}
}

func TestGuardedDAVProofRestoredMtimeStillChanged(t *testing.T) {
	dir := proofFixtureDir(t)
	a := fixtureProofAdapter(t, dir, testProofKey(t))
	original := a.open
	calls := 0
	name := filepath.Join(dir, "a+b")
	old, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	a.open = func(r *http.Request) (proofVolume, error) {
		calls++
		if calls == 2 {
			if e := os.WriteFile(name, []byte("changed"), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chtimes(name, old.ModTime(), old.ModTime()); e != nil {
				t.Fatal(e)
			}
			now, e := os.Stat(name)
			if e != nil || now.Size() != old.Size() || !now.ModTime().Equal(old.ModTime()) {
				t.Fatal("fixture size or mtime mismatch")
			}
		}
		return original(r)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, signedProofRequest("a%2Bb", "0", 44))
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("changed ctime signed")
	}
}

type differentProofMount struct{ proofVolume }

func (p differentProofMount) VerifiedMountInstance() (uint64, error) {
	id, e := p.proofVolume.VerifiedMountInstance()
	return id + 1, e
}
func TestGuardedDAVProofMountInstanceMismatchAtAnyReopen(t *testing.T) {
	for _, at := range []int{2, 3} {
		t.Run(string(rune('0'+at)), func(t *testing.T) {
			a := fixtureProofAdapter(t, proofFixtureDir(t), testProofKey(t))
			original := a.open
			calls := 0
			a.open = func(r *http.Request) (proofVolume, error) {
				calls++
				p, e := original(r)
				if e == nil && calls == at {
					return differentProofMount{p}, nil
				}
				return p, e
			}
			w := httptest.NewRecorder()
			a.ServeHTTP(w, signedProofRequest("", "1", 45))
			if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
				t.Fatal("different mount instance signed")
			}
		})
	}
}
