package davproof

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureRoot = "fixture-root-1"
const fixtureBase = "https://fixture.invalid/dav/"
const fixturePath = "https://fixture.invalid/dav/a%2Bb"
const fixtureTime int64 = 1800000000

var keyOnce sync.Once
var fixtureKey *rsa.PrivateKey
var fixtureKeyError error

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() { fixtureKey, fixtureKeyError = rsa.GenerateKey(rand.Reader, 2048) })
	if fixtureKeyError != nil {
		t.Fatal(fixtureKeyError)
	}
	return fixtureKey
}
func nonce(n byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
func req(n byte, depth int) RequestEvidence {
	return RequestEvidence{"PROPFIND", fixturePath, fixtureRoot, nonce(n), depth, true, true, true}
}
func result(status int, kind Observation) ResponseEvidence {
	return ResponseEvidence{fixturePath, fixtureRoot, true, true, status, kind, []byte("fixture")}
}
func newTest(t *testing.T, now *atomic.Int64, cap int) *Signer {
	t.Helper()
	now.Store(fixtureTime)
	s, err := New(fixtureRoot, fixtureBase, testKey(t), func() time.Time { return time.Unix(now.Load(), 0) }, cap)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func begin(t *testing.T, s *Signer, r RequestEvidence) *Challenge {
	t.Helper()
	c, err := s.Begin(r)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func unavailable(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected generic unavailable, got %v", err)
	}
}

func TestJVMContractGoldenAndSignature(t *testing.T) {
	var now atomic.Int64
	s := newTest(t, &now, 8)
	c := begin(t, s, req(1, 0))
	header, err := s.Sign(c, result(207, Present))
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(header, ";")
	if len(p) != 5 || strings.Join(p[:4], ";") != "v1;1800000000;1800000030;present" {
		t.Fatal("wire format")
	}
	hash := sha256.Sum256([]byte("fixture"))
	data := payload(fixtureRoot, fixturePath, 0, 207, hex.EncodeToString(hash[:]), nonce(1), fixtureTime, fixtureTime+30, "present")
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != "861065a94b6b85af88dfd4f96f8af06a6e0f38025522d669073300c0b55412cc" {
		t.Fatal("JVM fixture wire mismatch")
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(p[4])
	if err != nil || rsa.VerifyPKCS1v15(&testKey(t).PublicKey, crypto.SHA256, digest[:], sig) != nil {
		t.Fatal("signature mismatch")
	}
	altered := sha256.Sum256(payload(fixtureRoot, fixturePath, 0, 404, hex.EncodeToString(hash[:]), nonce(1), fixtureTime, fixtureTime+30, "missing"))
	if rsa.VerifyPKCS1v15(&testKey(t).PublicKey, crypto.SHA256, altered[:], sig) == nil {
		t.Fatal("tampered status accepted")
	}
}

func TestSignRequiresExactAuthenticatedAndAuthorizedScope(t *testing.T) {
	var now atomic.Int64
	s := newTest(t, &now, 32)
	bad := []RequestEvidence{}
	for _, change := range []func(*RequestEvidence){
		func(r *RequestEvidence) { r.Authenticated = false },
		func(r *RequestEvidence) { r.Authorized = false },
		func(r *RequestEvidence) { r.RootVerified = false },
		func(r *RequestEvidence) { r.RootID = "other" },
		func(r *RequestEvidence) { r.Method = "GET" },
		func(r *RequestEvidence) { r.Depth = 2 },
		func(r *RequestEvidence) { r.Nonce += "=" },
		func(r *RequestEvidence) { r.Nonce = "invalid" },
	} {
		r := req(1, 0)
		change(&r)
		bad = append(bad, r)
	}
	for _, uri := range []string{"http://fixture.invalid/dav/a", "https://foreign.invalid/dav/a",
		"https://fixture.invalid/dav2/a", "https://fixture.invalid/dav/a%2fb",
		"https://fixture.invalid/dav/a%252F", "https://fixture.invalid/dav/a/../b",
		"https://fixture.invalid/dav/%61", "https://fixture.invalid/dav/a?x=1",
		"https://fixture.invalid/dav/a#", "https://fixture.invalid/dav/a+b",
		"https://fixture.invalid/dav/a%00", "https://fixture.invalid/dav/a%FF"} {
		r := req(2, 0)
		r.CanonicalURI = uri
		bad = append(bad, r)
	}
	for _, r := range bad {
		_, err := s.Begin(r)
		unavailable(t, err)
	}
	begin(t, s, req(1, 0))
}

func TestOnlyExplicitVerifiedSemanticsAndBoundBody(t *testing.T) {
	var now atomic.Int64
	s := newTest(t, &now, 32)
	for i, tc := range []struct {
		depth, status int
		kind          Observation
		want          string
	}{
		{0, 207, Present, "present"}, {1, 207, Complete, "complete"}, {0, 404, Missing, "missing"},
		{0, 404, Unknown, ""}, {1, 207, Present, ""}, {0, 500, Missing, ""},
		{0, 403, Missing, ""}, {1, 404, Missing, ""}, {0, 207, Complete, ""},
	} {
		c := begin(t, s, req(byte(i+1), tc.depth))
		proof, err := s.Sign(c, result(tc.status, tc.kind))
		if tc.want == "" {
			unavailable(t, err)
		} else if err != nil || strings.Split(proof, ";")[3] != tc.want {
			t.Fatal("unexpected proof")
		}
	}
	for i, change := range []func(*ResponseEvidence){
		func(r *ResponseEvidence) { r.RootVerified = false },
		func(r *ResponseEvidence) { r.PathVerified = false },
		func(r *ResponseEvidence) { r.RootID = "wrong" },
		func(r *ResponseEvidence) { r.CanonicalURI = fixtureBase + "other" },
		func(r *ResponseEvidence) { r.Body = make([]byte, maxBody+1) },
	} {
		c := begin(t, s, req(byte(i+20), 0))
		r := result(207, Present)
		change(&r)
		_, err := s.Sign(c, r)
		unavailable(t, err)
		_, err = s.Sign(c, result(207, Present))
		unavailable(t, err)
	}
	r := req(30, 0)
	r.CanonicalURI = fixtureBase
	c := begin(t, s, r)
	out := result(404, Missing)
	out.CanonicalURI = fixtureBase
	_, err := s.Sign(c, out)
	unavailable(t, err)
}

func TestReplayCapExpiryClockAndForeignChallenge(t *testing.T) {
	var now, otherNow atomic.Int64
	s := newTest(t, &now, 1)
	other := newTest(t, &otherNow, 2)
	a := begin(t, s, req(1, 0))
	_, err := s.Begin(req(1, 0))
	unavailable(t, err)
	_, err = s.Begin(req(2, 0))
	unavailable(t, err)
	_, err = other.Sign(a, result(207, Present))
	unavailable(t, err)
	copyA := *a
	_, err = s.Sign(&copyA, result(207, Present))
	unavailable(t, err)
	if _, err = s.Sign(a, result(207, Present)); err != nil {
		t.Fatal(err)
	}
	_, err = s.Sign(a, result(207, Present))
	unavailable(t, err)
	_, err = s.Begin(req(2, 0))
	unavailable(t, err)
	now.Store(fixtureTime - 1)
	_, err = s.Begin(req(3, 0))
	unavailable(t, err)
	now.Store(fixtureTime + 30)
	b := begin(t, s, req(2, 0))
	now.Store(fixtureTime + 60)
	_, err = s.Sign(b, result(207, Present))
	unavailable(t, err)
}

func TestConcurrentChallengeConsumption(t *testing.T) {
	var now atomic.Int64
	s := newTest(t, &now, 8)
	c := begin(t, s, req(1, 0))
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Sign(c, result(207, Present)); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("challenge consumption not atomic")
	}
}
