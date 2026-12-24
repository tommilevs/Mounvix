package app

import (
	"bytes"
	"context"
	"crypto"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/davproof"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const proofPropfindBody = "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>"
const proofDirLimit = 512

// This constructor is intentionally NOT registered in the production router.
// The opt-in policy must provision a root-specific signing key and canonical
// external HTTPS root URI. The URI is never inferred from Host/X-Forwarded-*.
// It snapshots the guarded identity; a config change requires a new adapter.
func (a *App) newGuardedDAVProofHandler(rootName, rootID, canonicalRootURI string, key crypto.Signer) (http.Handler, error) {
	root, ok := a.findRoot(rootName)
	if !ok || root.VolumeGuard == nil || !proofLeaf(rootName) || root.VolumeGuard.Validate() != nil || root.Path != root.VolumeGuard.MountPoint {
		return nil, davproof.ErrUnavailable
	}
	id := *root.VolumeGuard
	signer, err := davproof.New(rootID, canonicalRootURI, key, nil, 4096)
	if err != nil {
		return nil, err
	}
	// Auth/ACL and exact current root config are checked both before and after
	// constructing the bounded response. No legacy generic DAV status is signed.
	open := func(r *http.Request) (proofVolume, error) {
		current, ok := a.findRoot(rootName)
		if !ok || current.VolumeGuard == nil || *current.VolumeGuard != id || current.Path != root.Path ||
			current.ReadOnly != root.ReadOnly {
			return nil, davproof.ErrUnavailable
		}
		pinned, err := volumeguard.Open(id)
		if err != nil {
			return nil, davproof.ErrUnavailable
		}
		if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, pinned) || pinned.VerifyMarker() != nil {
			pinned.Close()
			return nil, davproof.ErrUnavailable
		}
		return pinned, nil
	}
	authorized := func(r *http.Request) bool {
		u, ok := a.basicUser(r)
		return ok && a.userPerm(u, rootName) != ""
	}
	return &guardedDAVProofAdapter{rootName: rootName, rootID: rootID, canonicalRootURI: canonicalRootURI,
		signer: signer, open: open, authorized: authorized}, nil
}

// Narrow private test seam. Production supplies only volumeguard.Open above,
// never ambient paths or a fake volume implementation.
type proofVolume interface {
	VerifyMarker() error
	VerifiedMountInstance() (uint64, error)
	Stat(string) (os.FileInfo, error)
	StatChild(*os.File, string) (os.FileInfo, error)
	OpenFile(string, int, os.FileMode) (*os.File, error)
	Close() error
}
type guardedDAVProofAdapter struct {
	rootName, rootID, canonicalRootURI string
	signer                             *davproof.Signer
	open                               func(*http.Request) (proofVolume, error)
	authorized                         func(*http.Request) bool
}

func (a *guardedDAVProofAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Use this handler only for explicit signed read-only requests. Errors
	// carry no proof. Do not silently downgrade an invalid proof request.
	w.Header().Del(davproof.ProofHeader)
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int) { http.Error(w, "guarded DAV proof unavailable", code) }
	if a.signer == nil || a.authorized == nil || a.open == nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	if r.Method != "PROPFIND" {
		fail(http.StatusMethodNotAllowed)
		return
	}
	if !a.authorized(r) {
		fail(http.StatusForbidden)
		return
	}
	rel, canonical, ok := proofRequestURI(r, a.rootName, a.canonicalRootURI)
	depths, nonces := r.Header.Values("Depth"), r.Header.Values(davproof.NonceHeader)
	if !ok || len(depths) != 1 || (depths[0] != "0" && depths[0] != "1") || len(nonces) != 1 ||
		r.ContentLength > int64(len(proofPropfindBody)) || r.Body == nil {
		fail(http.StatusBadRequest)
		return
	}
	depth, _ := strconv.Atoi(depths[0])
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(proofPropfindBody))+1))
	r.Body.Close()
	if err != nil || string(body) != proofPropfindBody {
		fail(http.StatusBadRequest)
		return
	}
	if r.Context().Err() != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	before, err := a.open(r)
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	defer before.Close()
	if before.VerifyMarker() != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	beforeMount, err := before.VerifiedMountInstance()
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	rootInfo, err := before.Stat("")
	if err != nil || !rootInfo.IsDir() {
		fail(http.StatusServiceUnavailable)
		return
	}
	challenge, err := a.signer.Begin(davproof.RequestEvidence{Method: r.Method, CanonicalURI: canonical,
		RootID: a.rootID, Nonce: nonces[0], Depth: depth, Authenticated: true, Authorized: true, RootVerified: true})
	if err != nil {
		fail(http.StatusBadRequest)
		return
	}
	first, err := proofSnapshot(r.Context(), before, rel, depth)
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	status, observed, response, err := proofResponse(a.canonicalRootURI, rel, depth, first)
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	// Reopen the current configured volume independently; a pinned but
	// detached old descriptor is insufficient. Verify exact same storage
	// inode and both markers, then independently read the bounded path set.
	if !a.authorized(r) || before.VerifyMarker() != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	after, err := a.open(r)
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	defer after.Close()
	afterMount, err := after.VerifiedMountInstance()
	if err != nil || beforeMount != afterMount {
		fail(http.StatusServiceUnavailable)
		return
	}
	currentRoot, err := after.Stat("")
	if err != nil || !sameProofInfo(rootInfo, currentRoot) || after.VerifyMarker() != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	second, err := proofSnapshot(r.Context(), after, rel, depth)
	if err != nil || !sameProofSnapshot(first, second) || before.VerifyMarker() != nil ||
		after.VerifyMarker() != nil || r.Context().Err() != nil || !a.authorized(r) {
		fail(http.StatusServiceUnavailable)
		return
	}
	// Verify the configured mount a final time after the second bounded scan.
	// A same-volume remount is a different mount instance even with identical
	// UUID, inode, marker and ctime. Retained descriptors cannot prove liveness.
	final, err := a.open(r)
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	defer final.Close()
	finalMount, err := final.VerifiedMountInstance()
	finalRoot, statErr := final.Stat("")
	if err != nil || statErr != nil || finalMount != beforeMount || !sameProofInfo(rootInfo, finalRoot) || before.VerifyMarker() != nil || after.VerifyMarker() != nil || final.VerifyMarker() != nil || r.Context().Err() != nil || !a.authorized(r) {
		fail(http.StatusServiceUnavailable)
		return
	}
	proof, err := a.signer.Sign(challenge, davproof.ResponseEvidence{CanonicalURI: canonical, RootID: a.rootID,
		RootVerified: true, PathVerified: true, Status: status, Observed: observed, Body: response})
	if err != nil {
		fail(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set(davproof.ProofHeader, proof)
	if status == http.StatusMultiStatus {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	}
	if status == http.StatusNotFound {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	}
	w.WriteHeader(status)
	_, _ = w.Write(response)
}

type proofEntry struct {
	name string
	info os.FileInfo
}
type proofPathSnapshot struct {
	entries       []proofEntry
	missingParent os.FileInfo
}

// Explicit depth-0 absence ONLY from a verified existing parent descriptor and
// an exact child ENOENT. A missing ancestor, hidden marker, permission/link,
// mount or I/O error cannot yield a signed 404. Depth-1 never silently skips
// an entry that failed stat; only exact service-private root entries are omitted.
func proofSnapshot(ctx context.Context, v proofVolume, rel string, depth int) (proofPathSnapshot, error) {
	var out proofPathSnapshot
	if ctx.Err() != nil || v.VerifyMarker() != nil {
		return out, davproof.ErrUnavailable
	}
	self, err := v.Stat(rel)
	if err != nil {
		if depth != 0 || rel == "" || !errors.Is(err, os.ErrNotExist) {
			return out, davproof.ErrUnavailable
		}
		parent, leaf := path.Split(rel)
		parent = strings.TrimSuffix(parent, "/")
		dir, err := v.OpenFile(parent, os.O_RDONLY, 0)
		if err != nil {
			return out, davproof.ErrUnavailable
		}
		defer dir.Close()
		info, err := dir.Stat()
		if err != nil || !info.IsDir() {
			return out, davproof.ErrUnavailable
		}
		_, err = v.StatChild(dir, leaf)
		if !errors.Is(err, os.ErrNotExist) {
			return out, davproof.ErrUnavailable
		}
		bound, err := v.Stat(parent)
		if err != nil || !sameProofInfo(info, bound) || v.VerifyMarker() != nil {
			return out, davproof.ErrUnavailable
		}
		out.missingParent = info
		return out, nil
	}
	if self == nil || (!self.IsDir() && !self.Mode().IsRegular()) {
		return out, davproof.ErrUnavailable
	}
	out.entries = append(out.entries, proofEntry{rel, self})
	if depth == 0 {
		return out, nil
	}
	if !self.IsDir() {
		return proofPathSnapshot{}, davproof.ErrUnavailable
	}
	dir, err := v.OpenFile(rel, os.O_RDONLY, 0)
	if err != nil {
		return proofPathSnapshot{}, davproof.ErrUnavailable
	}
	defer dir.Close()
	dirInfo, err := dir.Stat()
	if err != nil || !sameProofInfo(self, dirInfo) {
		return proofPathSnapshot{}, davproof.ErrUnavailable
	}
	scanned := 0
	for {
		if ctx.Err() != nil {
			return proofPathSnapshot{}, davproof.ErrUnavailable
		}
		names, readErr := dir.Readdirnames(64)
		for _, name := range names {
			scanned++
			if scanned > proofDirLimit+5 {
				return proofPathSnapshot{}, davproof.ErrUnavailable
			}
			if volumeguard.ReservedRootEntry(name) && rel == "" {
				continue
			}
			if !proofLeaf(name) || len(out.entries) >= proofDirLimit+1 {
				return proofPathSnapshot{}, davproof.ErrUnavailable
			}
			info, err := v.StatChild(dir, name)
			if err != nil || info == nil || (!info.IsDir() && !info.Mode().IsRegular()) {
				return proofPathSnapshot{}, davproof.ErrUnavailable
			}
			child := name
			if rel != "" {
				child = rel + "/" + name
			}
			out.entries = append(out.entries, proofEntry{child, info})
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil || len(names) == 0 {
			return proofPathSnapshot{}, davproof.ErrUnavailable
		}
	}
	final, err := dir.Stat()
	if err != nil || !sameProofInfo(dirInfo, final) || v.VerifyMarker() != nil {
		return proofPathSnapshot{}, davproof.ErrUnavailable
	}
	sort.Slice(out.entries[1:], func(i, j int) bool { return out.entries[i+1].name < out.entries[j+1].name })
	for i := 2; i < len(out.entries); i++ {
		if out.entries[i].name == out.entries[i-1].name {
			return proofPathSnapshot{}, davproof.ErrUnavailable
		}
	}
	return out, nil
}

func sameProofInfo(a, b os.FileInfo) bool {
	return volumeguard.SameProofMetadata(a, b)
}
func sameProofSnapshot(a, b proofPathSnapshot) bool {
	if a.missingParent != nil || b.missingParent != nil {
		return a.missingParent != nil && b.missingParent != nil && sameProofInfo(a.missingParent, b.missingParent)
	}
	if len(a.entries) != len(b.entries) {
		return false
	}
	for i, v := range a.entries {
		if v.name != b.entries[i].name || !sameProofInfo(v.info, b.entries[i].info) {
			return false
		}
	}
	return true
}

func proofLeaf(s string) bool {
	if s == "" || s == "." || s == ".." || volumeguard.ReservedRootEntry(s) || !utf8.ValidString(s) || strings.ContainsAny(s, "/\\") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && proofHex(s[i+1]) && proofHex(s[i+2]) {
			return false
		}
	}
	return true
}
func proofHex(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}
func proofEncode(s string) string {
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
func proofEncodedPath(rel string) string {
	if rel == "" {
		return ""
	}
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = proofEncode(p)
	}
	return strings.Join(parts, "/")
}
func proofRequestURI(r *http.Request, rootName, base string) (string, string, bool) {
	if r.URL == nil || r.URL.IsAbs() || r.URL.Host != "" || r.URL.RawQuery != "" || r.URL.Fragment != "" || r.URL.ForceQuery {
		return "", "", false
	}
	prefix := "/dav/" + rootName + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return "", "", false
	}
	raw := strings.TrimPrefix(r.URL.Path, prefix)
	trailing := strings.HasSuffix(raw, "/")
	rel := strings.TrimSuffix(raw, "/")
	if len(rel) > 4096 {
		return "", "", false
	}
	if rel != "" {
		for _, part := range strings.Split(rel, "/") {
			if !proofLeaf(part) {
				return "", "", false
			}
		}
	}
	if raw != "" && rel == "" {
		return "", "", false
	}
	encoded := proofEncodedPath(rel)
	if trailing {
		encoded += "/"
	}
	expected := "/dav/" + proofEncode(rootName) + "/" + encoded
	if r.URL.EscapedPath() != expected || r.RequestURI != expected {
		return "", "", false
	}
	return rel, base + encoded, true
}

type proofXMLResponse struct {
	XMLName  xml.Name         `xml:"DAV: response"`
	Href     string           `xml:"DAV: href"`
	Propstat proofXMLPropstat `xml:"DAV: propstat"`
}
type proofXMLPropstat struct {
	Prop   proofXMLProp `xml:"DAV: prop"`
	Status string       `xml:"DAV: status"`
}
type proofXMLProp struct {
	Resource proofXMLResource `xml:"DAV: resourcetype"`
	Size     *int64           `xml:"DAV: getcontentlength,omitempty"`
	Modified string           `xml:"DAV: getlastmodified"`
}
type proofXMLResource struct {
	Collection *struct{} `xml:"DAV: collection,omitempty"`
}

func proofResponse(base, rel string, depth int, s proofPathSnapshot) (int, davproof.Observation, []byte, error) {
	if s.missingParent != nil && depth == 0 {
		return http.StatusNotFound, davproof.Missing, []byte("not found\n"), nil
	}
	if len(s.entries) == 0 {
		return 0, davproof.Unknown, nil, davproof.ErrUnavailable
	}
	b := &guardedPropfindBuffer{header: make(http.Header)}
	enc := xml.NewEncoder(b)
	root := xml.StartElement{Name: xml.Name{Space: "DAV:", Local: "multistatus"}}
	if enc.EncodeToken(root) != nil {
		return 0, davproof.Unknown, nil, davproof.ErrUnavailable
	}
	for _, e := range s.entries {
		href := base + proofEncodedPath(e.name)
		prop := proofXMLProp{Modified: e.info.ModTime().UTC().Format(http.TimeFormat)}
		if e.info.IsDir() {
			prop.Resource.Collection = &struct{}{}
			if !strings.HasSuffix(href, "/") {
				href += "/"
			}
		} else {
			size := e.info.Size()
			if size < 0 {
				return 0, davproof.Unknown, nil, davproof.ErrUnavailable
			}
			prop.Size = &size
		}
		if enc.Encode(proofXMLResponse{Href: href, Propstat: proofXMLPropstat{Prop: prop, Status: "HTTP/1.1 200 OK"}}) != nil {
			return 0, davproof.Unknown, nil, davproof.ErrUnavailable
		}
	}
	if enc.EncodeToken(root.End()) != nil || enc.Flush() != nil || b.overflow {
		return 0, davproof.Unknown, nil, davproof.ErrUnavailable
	}
	mode := davproof.Present
	if depth == 1 {
		mode = davproof.Complete
	}
	return http.StatusMultiStatus, mode, bytes.Clone(b.body.Bytes()), nil
}
