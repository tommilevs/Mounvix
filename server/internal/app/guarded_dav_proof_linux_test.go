//go:build linux

package app

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/davproof"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const proofFixtureRoot = "fixture-root"
const proofFixtureURI = "https://trusted.invalid/external/share/"

func testProofKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
func signedProofRequest(name, depth string, nonce byte) *http.Request {
	r := httptest.NewRequest("PROPFIND", "/dav/share/"+name, strings.NewReader(proofPropfindBody))
	r.Header.Set("Depth", depth)
	r.Header.Set(davproof.NonceHeader, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{nonce}, 32)))
	// These are intentionally hostile; the proof must bind only configured
	// external URI and canonical internal path, never forwarded request headers.
	r.Host = "attacker.invalid"
	r.Header.Set("X-Forwarded-Host", "attacker.invalid")
	r.Header.Set("X-Forwarded-Proto", "http")
	r.Header.Set("X-Forwarded-Prefix", "/bad")
	return r
}
func fixtureProofAdapter(t *testing.T, dir string, key *rsa.PrivateKey) *guardedDAVProofAdapter {
	t.Helper()
	signer, err := davproof.New(proofFixtureRoot, proofFixtureURI, key, func() time.Time { return time.Unix(1800000000, 0) }, 32)
	if err != nil {
		t.Fatal(err)
	}
	return &guardedDAVProofAdapter{rootName: "share", rootID: proofFixtureRoot, canonicalRootURI: proofFixtureURI,
		signer: signer, authorized: func(*http.Request) bool { return true },
		open: func(*http.Request) (proofVolume, error) {
			f, err := os.Open(dir)
			if err != nil {
				return nil, err
			}
			p, err := volumeguard.PinDirectory(f, "test-marker")
			if err != nil {
				f.Close()
				return nil, err
			}
			return p, nil
		}}
}
func proofFixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, value := range map[string]string{volumeguard.MarkerName: "test-marker", "a+b": "fixture", "empty.txt": ""} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}
func checkProofWire(t *testing.T, key *rsa.PrivateKey, r *http.Request, w *httptest.ResponseRecorder, uri, depth, status, mode string) {
	t.Helper()
	p := strings.Split(w.Header().Get(davproof.ProofHeader), ";")
	if len(p) != 5 || p[0] != "v1" || p[3] != mode {
		t.Fatalf("invalid proof mode/status %d", w.Code)
	}
	hash := sha256.Sum256(w.Body.Bytes())
	fields := []string{"Mounvix-DAV-proof-v1", "PROPFIND", proofFixtureRoot, uri, depth, status,
		hex.EncodeToString(hash[:]), r.Header.Get(davproof.NonceHeader), p[1], p[2], mode}
	var b bytes.Buffer
	for _, field := range fields {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(field)))
		b.Write(n[:])
		b.WriteString(field)
	}
	digest := sha256.Sum256(b.Bytes())
	sig, err := base64.RawURLEncoding.DecodeString(p[4])
	if err != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig) != nil {
		t.Fatal("wire signature mismatch")
	}
}

func TestGuardedDAVProofPinnedPositiveAndExplicitMissing(t *testing.T) {
	k := testProofKey(t)
	a := fixtureProofAdapter(t, proofFixtureDir(t), k)
	for i, tc := range []struct {
		name, depth, uri, mode, status string
		code                           int
	}{
		{"", "1", proofFixtureURI, "complete", "207", 207},
		{"a%2Bb", "0", proofFixtureURI + "a%2Bb", "present", "207", 207},
		{"not-there", "0", proofFixtureURI + "not-there", "missing", "404", 404},
	} {
		r := signedProofRequest(tc.name, tc.depth, byte(i+1))
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("unexpected status %d: %s", w.Code, w.Body.String())
		}
		checkProofWire(t, k, r, w, tc.uri, tc.depth, tc.status, tc.mode)
		if tc.code == 207 {
			var payload struct {
				XMLName   xml.Name
				Responses []proofXMLResponse `xml:"DAV: response"`
			}
			if err := xml.Unmarshal(w.Body.Bytes(), &payload); err != nil || payload.XMLName.Space != "DAV:" {
				t.Fatal("invalid DAV XML", err)
			}
			count := 1
			if tc.depth == "1" {
				count = 3
			}
			if len(payload.Responses) != count || strings.Contains(w.Body.String(), volumeguard.MarkerName) || strings.Contains(w.Body.String(), "attacker") {
				t.Fatal("wrong listing/marker/host")
			}
		}
	}
}

func TestGuardedDAVProofRefusesIncompleteUnsafeOrReplayed(t *testing.T) {
	dir := proofFixtureDir(t)
	a := fixtureProofAdapter(t, dir, testProofKey(t))
	r := signedProofRequest("a%2Bb", "0", 1)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 207 {
		t.Fatal("fixture setup")
	}
	for i, tc := range []struct{ name, depth string }{
		{"a%2Bb", "0"}, {"missing/child", "0"}, {volumeguard.MarkerName, "0"}, {"a%2fb", "0"}, {"a+b", "0"},
		{"a%252Fb", "0"}, {"a%2Bb", "1"}, {"", "2"}, {"not-there", "1"},
	} {
		nonce := byte(i + 1)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, signedProofRequest(tc.name, tc.depth, nonce))
		if w.Header().Get(davproof.ProofHeader) != "" || w.Code == 207 {
			t.Fatalf("unverified proof accepted %s", tc.name)
		}
	}
	// Existing guarded listings may hide links/permission errors. Signed
	// completeness must fail instead, except for the exact root marker.
	if err := os.Symlink("a+b", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	a.ServeHTTP(w, signedProofRequest("", "1", 20))
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("partial listing signed")
	}
	if err := os.Remove(filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	// Exact marker changes between opens must deny even a complete first read.
	original := a.open
	calls := 0
	a.open = func(r *http.Request) (proofVolume, error) {
		calls++
		if calls == 2 {
			if err := os.WriteFile(filepath.Join(dir, volumeguard.MarkerName), []byte("wrong-marker"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return original(r)
	}
	w = httptest.NewRecorder()
	a.ServeHTTP(w, signedProofRequest("", "1", 21))
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("changed marker signed")
	}
}

func TestGuardedDAVProofRechecksMetadataAndAuthorization(t *testing.T) {
	dir := proofFixtureDir(t)
	a := fixtureProofAdapter(t, dir, testProofKey(t))
	original := a.open
	calls := 0
	a.open = func(r *http.Request) (proofVolume, error) {
		calls++
		if calls == 2 {
			if err := os.WriteFile(filepath.Join(dir, "a+b"), []byte("different length"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return original(r)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, signedProofRequest("", "1", 1))
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("changed listing signed")
	}
	a.open = original
	authCalls := 0
	a.authorized = func(*http.Request) bool { authCalls++; return authCalls == 1 }
	w = httptest.NewRecorder()
	a.ServeHTTP(w, signedProofRequest("", "1", 2))
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("revoked authorization signed")
	}
	a.authorized = func(*http.Request) bool { return false }
	w = httptest.NewRecorder()
	a.ServeHTTP(w, signedProofRequest("", "1", 3))
	if w.Code != 403 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("unauthorized proof")
	}
}

func TestGuardedDAVProofActualAppUnmountedAndACL(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	if err := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := newAdmittedGuardedFixtureApp(t, cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	h, err := a.newGuardedDAVProofHandler("share", proofFixtureRoot, proofFixtureURI, testProofKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddUser("proof-reader", "fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user, pass string
		code       int
	}{{"admin", "wrong", 403}, {"proof-reader", "fixture-only-password", 403}, {"admin", testAdminPassword, 503}} {
		r := signedProofRequest("", "1", 1)
		r.SetBasicAuth(tc.user, tc.pass)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code || w.Header().Get(davproof.ProofHeader) != "" {
			t.Fatalf("actual app auth/guard %d", w.Code)
		}
	}
}

func TestGuardedRealMountDAVProof(t *testing.T) {
	requireHostedMountFixture(t)
	cfg, p, volume := guardedFixtureConfig(t)
	uuid := mountFixtureUUID(t)
	cfg.Roots[0].VolumeGuard.UUID = uuid
	loop := newMountFixtureLoop(t, uuid)
	if st, err := os.Stat("/dev/disk/by-uuid"); err == nil && st.IsDir() {
		mountFixture(t, []string{"--bind", t.TempDir()}, "/dev/disk/by-uuid")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	unmount := mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", loop}, volume)
	if err := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volume, "file"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	seedTestAdmin(t, cfg.DataDir)
	a, err := newAdmittedGuardedFixtureApp(t, cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	key := testProofKey(t)
	h, err := a.newGuardedDAVProofHandler("share", proofFixtureRoot, proofFixtureURI, key)
	if err != nil {
		t.Fatal(err)
	}
	r := signedProofRequest("file", "0", 1)
	r.SetBasicAuth("admin", testAdminPassword)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 207 {
		t.Fatalf("mounted proof %d", w.Code)
	}
	checkProofWire(t, key, r, w, proofFixtureURI+"file", "0", "207", "present")
	// In-flight same-filesystem reattachment must not be certified even
	// with unchanged UUID, marker, file inode/ctime and bytes. A new request
	// after reattachment is allowed. Only the fixture-owned loop is mounted.
	adapter := h.(*guardedDAVProofAdapter)
	originalOpen := adapter.open
	calls := 0
	adapter.open = func(req *http.Request) (proofVolume, error) {
		calls++
		if calls == 2 {
			unmount(true)
			unmount = mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", loop}, volume)
		}
		return originalOpen(req)
	}
	r = signedProofRequest("file", "0", 71)
	r.SetBasicAuth("admin", testAdminPassword)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("in-flight same-filesystem remount signed")
	}
	adapter.open = originalOpen
	if err := os.Mkdir(filepath.Join(volume, ".mounvix-upload-staging"), 0700); err != nil {
		t.Fatal(err)
	}
	r = signedProofRequest("", "1", 72)
	r.SetBasicAuth("admin", testAdminPassword)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 207 || strings.Contains(w.Body.String(), ".mounvix-upload-staging") {
		t.Fatalf("new mount or reserved-stage proof failed %d", w.Code)
	}
	checkProofWire(t, key, r, w, proofFixtureURI, "1", "207", "complete")
	unmount(false)
	r = signedProofRequest("file", "0", 2)
	r.SetBasicAuth("admin", testAdminPassword)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get(davproof.ProofHeader) != "" {
		t.Fatal("unmounted proof accepted")
	}
}
