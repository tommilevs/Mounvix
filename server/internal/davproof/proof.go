// Package davproof is an opt-in signing foundation, not a WebDAV route.
// The caller must independently verify authentication, authorization, exact
// storage identity and path semantics. Never sign a generic HTTP status code.
package davproof

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	NonceHeader = "X-Mounvix-DAV-Nonce"
	ProofHeader = "X-Mounvix-DAV-Proof"
	maxBody     = 4 << 20
	ttl         = 30 // seconds; Android accepts signed lifetimes <=60 seconds
	maxEpoch    = 4102444800
)

var ErrUnavailable = errors.New("DAV proof unavailable")

// RequestEvidence must come from an authenticated, authorized server-side
// request context and storage-identity check, not arbitrary request headers.
// CanonicalURI is the exact client-visible HTTPS URI as configured out of band;
// a reverse proxy unable to prove this exact URI must not sign.
type RequestEvidence struct {
	Method, CanonicalURI, RootID, Nonce     string
	Depth                                   int
	Authenticated, Authorized, RootVerified bool
}

type Observation uint8

const (
	Unknown Observation = iota
	Present
	Complete
	Missing
)

// ResponseEvidence describes the actual response bytes about to be sent.
// RootVerified and PathVerified require fresh verified storage/path observations
// for this request. Complete requires an exhaustive authoritative Depth:1
// listing, no omissions, partial errors or provider pagination. Missing means
// specific verified path absence, not auth/proxy/unmounted/I/O failure.
type ResponseEvidence struct {
	CanonicalURI, RootID       string
	RootVerified, PathVerified bool
	Status                     int
	Observed                   Observation
	Body                       []byte
}

// Challenge is opaque, tied to this signer instance and consumed at most once.
type Challenge struct {
	owner   *Signer
	req     RequestEvidence
	expires int64
	used    bool
}

// Signer is scoped to one pinned root and RSA signing key. Replay state is
// bounded and process-local; expired entries may be removed, but still-live
// reservations are never evicted. Clients independently reject stale/nonces.
type Signer struct {
	mu              sync.Mutex
	rootID, rootURI string
	key             crypto.Signer
	public          *rsa.PublicKey
	now             func() time.Time
	cap             int
	lastClock       int64
	live            map[string]*Challenge
}

// New accepts a caller-owned signing key; no key generation, persistence or
// network in this package. The key must support local PKCS#1 v1.5 SHA-256 signing.
func New(rootID, canonicalRootURI string, key crypto.Signer, clock func() time.Time, cap int) (*Signer, error) {
	if !validID(rootID) || !canonicalURI(canonicalRootURI) || !strings.HasSuffix(canonicalRootURI, "/") ||
		key == nil || cap < 1 || cap > 16384 {
		return nil, ErrUnavailable
	}
	public, ok := key.Public().(*rsa.PublicKey)
	if !ok || public == nil || public.N == nil || public.N.BitLen() < 2048 || public.N.BitLen() > 4096 ||
		public.E < 65537 || uint64(public.E) > 0xffffffff || public.E%2 == 0 {
		return nil, ErrUnavailable
	}
	if clock == nil {
		clock = time.Now
	}
	return &Signer{rootID: rootID, rootURI: canonicalRootURI, key: key, public: public, now: clock,
		cap: cap, lastClock: -1, live: make(map[string]*Challenge)}, nil
}

func (s *Signer) current() (int64, bool) {
	now := s.now().Unix()
	if now < 0 || now > maxEpoch-ttl || now < s.lastClock {
		return 0, false
	}
	s.lastClock = now
	for nonce, c := range s.live {
		if c.expires <= now {
			delete(s.live, nonce)
		}
	}
	return now, true
}

func (s *Signer) Begin(r RequestEvidence) (*Challenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, ok := s.current()
	if !ok || !r.Authenticated || !r.Authorized || !r.RootVerified || r.Method != "PROPFIND" ||
		r.RootID != s.rootID || r.Depth < 0 || r.Depth > 1 || !s.scoped(r.CanonicalURI) ||
		!validNonce(r.Nonce) || len(s.live) >= s.cap || s.live[r.Nonce] != nil {
		return nil, ErrUnavailable
	}
	c := &Challenge{owner: s, req: r, expires: now + ttl}
	s.live[r.Nonce] = c
	return c, nil
}

func (s *Signer) Sign(c *Challenge, result ResponseEvidence) (string, error) {
	if c == nil || c.owner != s {
		return "", ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, ok := s.current()
	if !ok || c.used || c.expires <= now || s.live[c.req.Nonce] != c {
		return "", ErrUnavailable
	}
	// Consume on any attempt, including bad evidence; no retry with altered
	// semantics and no reuse of a nonce while its proof could still be valid.
	c.used = true
	if !result.RootVerified || !result.PathVerified || result.RootID != s.rootID ||
		result.CanonicalURI != c.req.CanonicalURI || len(result.Body) > maxBody {
		return "", ErrUnavailable
	}
	mode := ""
	switch {
	case c.req.Depth == 0 && result.Status == 207 && result.Observed == Present:
		mode = "present"
	case c.req.Depth == 1 && result.Status == 207 && result.Observed == Complete:
		mode = "complete"
	case c.req.Depth == 0 && result.Status == 404 && result.Observed == Missing &&
		c.req.CanonicalURI != s.rootURI && c.req.CanonicalURI != strings.TrimSuffix(s.rootURI, "/"):
		mode = "missing"
	default:
		return "", ErrUnavailable
	}
	hash := sha256.Sum256(result.Body)
	bodyHash := hex.EncodeToString(hash[:])
	data := payload(s.rootID, c.req.CanonicalURI, c.req.Depth, result.Status, bodyHash, c.req.Nonce, now, c.expires, mode)
	digest := sha256.Sum256(data)
	signature, err := s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil || len(signature) != s.public.Size() ||
		rsa.VerifyPKCS1v15(s.public, crypto.SHA256, digest[:], signature) != nil {
		return "", ErrUnavailable
	}
	after, ok := s.current()
	if !ok || after >= c.expires {
		return "", ErrUnavailable
	}
	return strings.Join([]string{"v1", strconv.FormatInt(now, 10), strconv.FormatInt(c.expires, 10),
		mode, base64.RawURLEncoding.EncodeToString(signature)}, ";"), nil
}

// Exact binary contract shared with SignedDavProofVerifier on Android:
// 32-bit big-endian UTF-8 byte length followed by each field's exact bytes,
// ASCII decimal numbers (no leading zeros), ordered domain/method/root/URI/
// depth/status/hash/nonce/issued/expires/mode.
func payload(root, uri string, depth, status int, hash, nonce string, issued, expires int64, mode string) []byte {
	fields := []string{"Mounvix-DAV-proof-v1", "PROPFIND", root, uri, strconv.Itoa(depth), strconv.Itoa(status),
		hash, nonce, strconv.FormatInt(issued, 10), strconv.FormatInt(expires, 10), mode}
	var b bytes.Buffer
	for _, field := range fields {
		var count [4]byte
		binary.BigEndian.PutUint32(count[:], uint32(len(field)))
		b.Write(count[:])
		b.WriteString(field)
	}
	return b.Bytes()
}

func validNonce(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == s
}

func validID(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) == "" || len(s) > 2048 {
		return false
	}
	// Kotlin uses UTF-16 code-unit count, including surrogate pairs.
	n := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
		n++
		if r > 0xffff {
			n++
		}
	}
	return n <= 512
}

func (s *Signer) scoped(uri string) bool {
	return canonicalURI(uri) && (uri == strings.TrimSuffix(s.rootURI, "/") ||
		strings.HasPrefix(uri, s.rootURI))
}

// Reject ambiguity instead of normalizing client-visible URIs. Canonical
// paths encode every byte outside RFC3986 unreserved ASCII with uppercase hex,
// including literal plus and percent, reject decoded dot segments, slashes,
// controls and nested escape-looking strings. Root scope is segment-prefix.
func canonicalURI(raw string) bool {
	if len(raw) < 9 || len(raw) > 8192 || !strings.HasPrefix(raw, "https://") ||
		strings.ContainsAny(raw, "?#\\") {
		return false
	}
	for i := range raw {
		if raw[i] < 0x21 || raw[i] > 0x7e {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" || u.Path == "" ||
		u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
	}
	path := u.EscapedPath()
	if raw != "https://"+u.Host+path || !strings.HasPrefix(path, "/") || strings.Contains(path, "//") {
		return false
	}
	for _, segment := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/"), "/") {
		if segment == "" && path == "/" {
			continue
		}
		decoded, err := url.PathUnescape(segment)
		if err != nil || !utf8.ValidString(decoded) || decoded == "" || decoded == "." || decoded == ".." ||
			strings.ContainsAny(decoded, "/\\") {
			return false
		}
		for _, r := range decoded {
			if unicode.IsControl(r) {
				return false
			}
		}
		for i := 0; i+2 < len(decoded); i++ {
			if decoded[i] == '%' && isHex(decoded[i+1]) && isHex(decoded[i+2]) {
				return false
			}
		}
		if encodeSegment(decoded) != segment {
			return false
		}
	}
	return true
}

func isHex(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func encodeSegment(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", rune(c)) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
