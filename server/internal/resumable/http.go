package resumable

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const TusVersion = "1.0.0"
const MaxHTTPMetadata = 1024
const mediaType = "application/offset+octet-stream"

var (
	ErrUnauthenticated = errors.New("upload authentication required")
	ErrForbidden       = errors.New("upload access forbidden")
	ErrUnavailable     = errors.New("upload storage unavailable")
)

// Operation is independent of the raw request method: authorization must use
// this effective operation even when tus method override was supplied.
type Operation string

const (
	OpCreate  Operation = "create"
	OpHead    Operation = "head"
	OpPatch   Operation = "patch"
	OpPublish Operation = "publish"
	OpCancel  Operation = "cancel"
)

// Access contains only the scope needed for caller ACL evaluation. Implement
// authorization against the verified volume and exact destination leaf. It is
// not an invitation to use a raw request path or an ambient filesystem path.
type Access struct {
	Operation   Operation
	Owner       string
	ID          string
	Name        string
	Length      int64
	Offset      int64
	ChunkLength int64
}

type HTTPOptions struct {
	// BasePath is a canonical, origin-relative route, without a trailing slash.
	BasePath       string
	BodyTimeout    time.Duration
	PublishTimeout time.Duration
	Owner          func(*http.Request) (string, error)
	Authorize      func(*http.Request, Access) error
	// PublishGrant must establish the current exact principal/ACL after content
	// hashing and return a nonnil release function. Guarded stores require it;
	// it is held across publication/receipt and must not consult stale snapshots.
	PublishGrant func(*http.Request, Access) (func(), error)
	// Optional trusted local scope while PublishGrant is held; not HTTP input.
	CompletionScope func(*http.Request, Access) (CompletionScope, error)
}

// HTTPHandler is an opt-in protocol adapter, not production router wiring.
// Require a verified exclusive Store and authentication/authorization callbacks.
// Production must enforce request/header timeouts, origin/CSRF policy on the
// effective method, storage guard, disk reserve and staging path isolation.
//
// Supports core tus 1.0 plus creation (known length, empty POST), expiration and
// checksum (sha1/sha256 header, no trailers). DELETE is an explicit cancellation
// of unpublished transfers only, not the tus termination extension. Published
// receipts cannot be deleted here. HEAD never finalizes a pending publication;
// an explicit zero-byte PATCH at final offset, reauthorized for OpPublish, is
// the reconciliation operation. PATCH requires a known bounded Content-Length.
type HTTPHandler struct {
	store *Store
	opts  HTTPOptions
}

func NewHTTPHandler(store *Store, opts HTTPOptions) (*HTTPHandler, error) {
	if opts.CompletionScope != nil && opts.PublishGrant == nil {
		return nil, ErrInvalid
	}
	if store != nil {
		if _, ok := store.root.(interface {
			LinkVerified(string, string, *os.File) error
		}); ok && opts.PublishGrant == nil {
			return nil, ErrInvalid
		}
	}
	b := opts.BasePath
	if store == nil || opts.Owner == nil || opts.Authorize == nil || len(b) < 2 || len(b) > 256 ||
		!strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") || path.Clean(b) != b ||
		strings.ContainsAny(b, "?#%\\\x00\r\n ") || strings.Contains(b, "//") ||
		opts.BodyTimeout <= 0 || opts.BodyTimeout > 5*time.Minute ||
		opts.PublishTimeout <= 0 || opts.PublishTimeout > 30*time.Minute {
		return nil, ErrInvalid
	}
	return &HTTPHandler{store: store, opts: opts}, nil
}

func single(h http.Header, key string) (string, bool, error) {
	vals := h.Values(key)
	if len(vals) == 0 {
		return "", false, nil
	}
	if len(vals) != 1 || len(vals[0]) > MaxHTTPMetadata {
		return "", true, ErrInvalid
	}
	return vals[0], true, nil
}
func uintHeader(h http.Header, key string) (int64, error) {
	v, ok, e := single(h, key)
	if e != nil || !ok || len(v) == 0 || len(v) > 19 {
		return 0, ErrInvalid
	}
	for i := range v {
		if v[i] < '0' || v[i] > '9' {
			return 0, ErrInvalid
		}
	}
	n, e := strconv.ParseInt(v, 10, 64)
	if e != nil || n < 0 {
		return 0, ErrInvalid
	}
	return n, nil
}
func validMetadataHeader(v string) bool {
	if len(v) > MaxHTTPMetadata {
		return false
	}
	for i := range v {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}
func cleanText(v string, max int) bool {
	if len(v) > max || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func creationMetadata(h http.Header) (name, digest, raw string, err error) {
	raw, ok, e := single(h, "Upload-Metadata")
	if e != nil || !validMetadataHeader(raw) || (ok && raw == "") {
		return "", "", "", ErrInvalid
	}
	if ok {
		seen := map[string]bool{}
		for _, item := range strings.Split(raw, ",") {
			key, value, hasValue := strings.Cut(strings.TrimSpace(item), " ")
			if key == "" || seen[key] || strings.ContainsAny(value, " \t") {
				return "", "", "", ErrInvalid
			}
			seen[key] = true
			if !hasValue {
				value = ""
			}
			b, e := base64.StdEncoding.Strict().DecodeString(value)
			if e != nil {
				return "", "", "", ErrInvalid
			}
			v := string(b)
			// Metadata persists only these non-secret, bounded fields. Unknown keys
			// are rejected rather than silently echoed or storing arbitrary secrets.
			switch key {
			case "filename":
				if !validName(v) || !cleanText(v, 255) {
					return "", "", "", ErrInvalid
				}
				name = v
			case "filetype":
				if !cleanText(v, 128) {
					return "", "", "", ErrInvalid
				}
			case "sha256":
				if v == "" || !validDigest(v) {
					return "", "", "", ErrInvalid
				}
				digest = v
			default:
				return "", "", "", ErrInvalid
			}
		}
	}
	if name == "" {
		// Metadata is optional in tus; use an opaque safe destination if no name
		// is supplied. The caller ACL still evaluates this exact leaf.
		var id [16]byte
		if _, e = rand.Read(id[:]); e != nil {
			return "", "", "", e
		}
		name = "upload-" + hex.EncodeToString(id[:])
	}
	return name, digest, raw, nil
}
func checksumHeader(h http.Header) (*Checksum, error) {
	v, ok, e := single(h, "Upload-Checksum")
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, nil
	}
	alg, value, has := strings.Cut(v, " ")
	if !has || strings.ContainsAny(value, " \t") || len(v) > 128 {
		return nil, ErrInvalid
	}
	expected := 0
	switch alg {
	case "sha1":
		expected = 20
	case "sha256":
		expected = 32
	default:
		return nil, ErrInvalid
	}
	sum, e := base64.StdEncoding.Strict().DecodeString(value)
	if e != nil || len(sum) != expected {
		return nil, ErrInvalid
	}
	return &Checksum{Algorithm: alg, Sum: sum}, nil
}

func emptyChecksumMatches(c *Checksum) bool {
	switch c.Algorithm {
	case "sha1":
		v := sha1.Sum(nil)
		return subtle.ConstantTimeCompare(v[:], c.Sum) == 1
	case "sha256":
		v := sha256.Sum256(nil)
		return subtle.ConstantTimeCompare(v[:], c.Sum) == 1
	default:
		return false
	}
}

func fixedError(w http.ResponseWriter, code int) {
	// Never return filesystem/path/metadata/credential or callback error text.
	var msg string
	switch code {
	case http.StatusBadRequest:
		msg = "invalid upload request"
	case http.StatusUnauthorized:
		msg = "authentication required"
	case http.StatusForbidden:
		msg = "upload access forbidden"
	case http.StatusNotFound:
		msg = "upload not found"
	case http.StatusGone:
		msg = "upload expired"
	case http.StatusConflict:
		msg = "upload conflict"
	case http.StatusPreconditionFailed:
		msg = "unsupported tus version"
	case http.StatusRequestEntityTooLarge:
		msg = "upload limit exceeded"
	case http.StatusLengthRequired:
		msg = "content length required"
	case http.StatusUnsupportedMediaType:
		msg = "unsupported upload media type"
	case http.StatusInsufficientStorage:
		msg = "upload quota unavailable"
	case 460:
		msg = "upload checksum mismatch"
	case http.StatusServiceUnavailable:
		msg = "upload temporarily unavailable"
	case http.StatusRequestTimeout:
		msg = "upload request timed out"
	case http.StatusMethodNotAllowed:
		msg = "method not allowed"
	default:
		msg = "upload failed"
	}
	http.Error(w, msg, code)
}
func writeStoreError(w http.ResponseWriter, r *http.Request, e error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(e, ErrInvalid), errors.Is(e, io.ErrUnexpectedEOF):
		code = http.StatusBadRequest
	case errors.Is(e, ErrUnauthenticated):
		code = http.StatusUnauthorized
	case errors.Is(e, ErrForbidden):
		code = http.StatusForbidden
	case errors.Is(e, ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(e, ErrExpired):
		code = http.StatusGone
	case errors.Is(e, ErrOffset), errors.Is(e, ErrCollision), errors.Is(e, ErrIncomplete):
		code = http.StatusConflict
	case errors.Is(e, ErrChecksum):
		code = 460
	case errors.Is(e, ErrQuota):
		code = http.StatusInsufficientStorage
	case errors.Is(e, ErrBusy), errors.Is(e, ErrCorrupt), errors.Is(e, ErrUnavailable):
		code = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "1")
	case errors.Is(e, context.Canceled), errors.Is(e, context.DeadlineExceeded):
		code = http.StatusRequestTimeout
	default:
		var ne net.Error
		var me *http.MaxBytesError
		if errors.As(e, &ne) && ne.Timeout() {
			code = http.StatusRequestTimeout
		}
		if errors.As(e, &me) {
			code = http.StatusRequestEntityTooLarge
		}
	}
	if code == http.StatusRequestTimeout && r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	fixedError(w, code)
}
func (h *HTTPHandler) gate(w http.ResponseWriter, r *http.Request, a Access) bool {
	if e := h.opts.Authorize(r, a); e != nil {
		writeStoreError(w, r, e)
		return false
	}
	return true
}
func access(st State, op Operation, chunk int64) Access {
	return Access{Operation: op, Owner: st.Owner, ID: st.ID, Name: st.Name, Length: st.Length, Offset: st.Offset, ChunkLength: chunk}
}
func expires(w http.ResponseWriter, st State) {
	w.Header().Set("Upload-Expires", st.Expires.UTC().Format(http.TimeFormat))
}
func headHeaders(w http.ResponseWriter, st State) {
	w.Header().Set("Upload-Offset", strconv.FormatInt(st.Offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(st.Length, 10))
	if st.Metadata != "" {
		w.Header().Set("Upload-Metadata", st.Metadata)
	}
	expires(w, st)
}
func (h *HTTPHandler) finish(w http.ResponseWriter, r *http.Request, st State) (State, bool) {
	if !h.gate(w, r, access(st, OpPublish, 0)) {
		return State{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.opts.PublishTimeout)
	defer cancel()
	var scope func(State) (CompletionScope, error)
	if h.opts.CompletionScope != nil {
		scope = func(current State) (CompletionScope, error) {
			return h.opts.CompletionScope(r, access(current, OpPublish, 0))
		}
	}
	st, e := h.store.finishWithCompletion(ctx, st.Owner, st.ID, func(current State) (func(), error) {
		a := access(current, OpPublish, 0)
		if h.opts.PublishGrant != nil {
			return h.opts.PublishGrant(r, a)
		}
		// Legacy standalone fixture only; no stable guarded grant is inferred.
		if err := h.opts.Authorize(r, a); err != nil {
			return nil, err
		}
		return func() {}, nil
	}, scope)
	if e != nil {
		writeStoreError(w, r, e)
		return State{}, false
	}
	return st, true
}

func (h *HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Tus-Resumable", TusVersion)
	// Refuse ambiguous escaped path segments and query parameters; Location is
	// generated from the trusted configured base, never Host/Forwarded headers.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" {
		fixedError(w, http.StatusNotFound)
		return
	}
	base := h.opts.BasePath
	id := ""
	isBase := r.URL.Path == base
	if !isBase {
		if !strings.HasPrefix(r.URL.Path, base+"/") {
			fixedError(w, http.StatusNotFound)
			return
		}
		id = strings.TrimPrefix(r.URL.Path, base+"/")
		if !validID(id) {
			fixedError(w, http.StatusNotFound)
			return
		}
	}
	method := r.Method
	override, has, e := single(r.Header, "X-HTTP-Method-Override")
	if e != nil || (has && override == "") {
		fixedError(w, http.StatusBadRequest)
		return
	}
	if has {
		method = override
	}
	if method == http.MethodOptions {
		w.Header().Set("Tus-Version", TusVersion)
		w.Header().Set("Tus-Extension", "creation,expiration,checksum")
		w.Header().Set("Tus-Checksum-Algorithm", "sha1,sha256")
		w.Header().Set("Tus-Max-Size", strconv.FormatInt(h.store.limits.MaxFileBytes, 10))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	v, ok, e := single(r.Header, "Tus-Resumable")
	if e != nil || !ok || v != TusVersion {
		w.Header().Set("Tus-Version", TusVersion)
		fixedError(w, http.StatusPreconditionFailed)
		return
	}
	// Unsupported extensions and checksum trailers are never silently accepted.
	for _, k := range []string{"Upload-Defer-Length", "Upload-Concat", "Trailer"} {
		if len(r.Header.Values(k)) > 0 {
			fixedError(w, http.StatusBadRequest)
			return
		}
	}
	if len(r.Trailer) > 0 {
		fixedError(w, http.StatusBadRequest)
		return
	}
	if isBase && method != http.MethodPost {
		w.Header().Set("Allow", "OPTIONS, POST")
		fixedError(w, http.StatusMethodNotAllowed)
		return
	}
	if !isBase && method != http.MethodHead && method != http.MethodPatch && method != http.MethodDelete {
		w.Header().Set("Allow", "OPTIONS, HEAD, PATCH, DELETE")
		fixedError(w, http.StatusMethodNotAllowed)
		return
	}
	owner, e := h.opts.Owner(r)
	if e != nil {
		writeStoreError(w, r, e)
		return
	}
	if !validOwner(owner) {
		fixedError(w, http.StatusUnauthorized)
		return
	}
	if method != http.MethodPatch && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		fixedError(w, http.StatusBadRequest)
		return
	}
	if method == http.MethodPost {
		if len(r.Header.Values("Upload-Offset")) > 0 || len(r.Header.Values("Upload-Checksum")) > 0 {
			fixedError(w, http.StatusBadRequest)
			return
		}
		length, e := uintHeader(r.Header, "Upload-Length")
		if e != nil {
			fixedError(w, http.StatusBadRequest)
			return
		}
		if length > h.store.limits.MaxFileBytes {
			fixedError(w, http.StatusRequestEntityTooLarge)
			return
		}
		name, digest, metadata, e := creationMetadata(r.Header)
		if e != nil {
			writeStoreError(w, r, e)
			return
		}
		if !h.gate(w, r, Access{Operation: OpCreate, Owner: owner, Name: name, Length: length}) {
			return
		}
		st, e := h.store.create(owner, name, length, digest, metadata)
		if e != nil {
			writeStoreError(w, r, e)
			return
		}
		w.Header().Set("Location", base+"/"+st.ID)
		expires(w, st)
		if st.Length == 0 {
			if _, ok = h.finish(w, r, st); !ok {
				return
			}
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	// Owner-bound lookup is performed before the exact ACL callback: it is
	// needed to know the destination scope. No metadata is returned before ACL.
	st, e := h.store.peek(owner, id)
	if e != nil {
		writeStoreError(w, r, e)
		return
	}
	switch method {
	case http.MethodHead:
		if !h.gate(w, r, access(st, OpHead, 0)) {
			return
		}
		headHeaders(w, st)
		if st.Offset == st.Length && !st.Published {
			// HEAD never publishes a file; provide explicit retry state. Do not return
			// 200/204: standard clients must not interpret this as completed upload.
			w.Header().Set("Mounvix-Upload-State", "publication-pending")
			w.Header().Set("Mounvix-Upload-Recovery", "zero-byte-patch")
			w.Header().Set("Retry-After", "1")
			fixedError(w, http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		if !h.gate(w, r, access(st, OpCancel, 0)) {
			return
		}
		if e = h.store.Cancel(owner, id); e != nil {
			writeStoreError(w, r, e)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPatch:
		h.patch(w, r, st)
	}
}
func (h *HTTPHandler) patch(w http.ResponseWriter, r *http.Request, st State) {
	// Verify all required headers and exact scope before accepting body bytes.
	ct, ok, e := single(r.Header, "Content-Type")
	parsed, params, me := mime.ParseMediaType(ct)
	if e != nil || !ok || me != nil || parsed != mediaType || len(params) != 0 {
		fixedError(w, http.StatusUnsupportedMediaType)
		return
	}
	if len(r.Header.Values("Upload-Length")) > 0 || len(r.Header.Values("Upload-Metadata")) > 0 {
		fixedError(w, http.StatusBadRequest)
		return
	}
	offset, e := uintHeader(r.Header, "Upload-Offset")
	if e != nil {
		fixedError(w, http.StatusBadRequest)
		return
	}
	length := r.ContentLength
	if length < 0 || len(r.TransferEncoding) > 0 {
		fixedError(w, http.StatusLengthRequired)
		return
	}
	if length > h.store.limits.MaxChunkBytes {
		fixedError(w, http.StatusRequestEntityTooLarge)
		return
	}
	check, e := checksumHeader(r.Header)
	if e != nil {
		writeStoreError(w, r, e)
		return
	}
	if !h.gate(w, r, access(st, OpPatch, length)) {
		return
	}
	expires(w, st)
	if offset != st.Offset {
		fixedError(w, http.StatusConflict)
		return
	}
	if length > st.Length-st.Offset {
		fixedError(w, http.StatusRequestEntityTooLarge)
		return
	}
	if st.Published {
		// Idempotent zero-byte final retry. Validate an optional checksum even here.
		if length != 0 {
			fixedError(w, http.StatusConflict)
			return
		}
		if check != nil && !emptyChecksumMatches(check) {
			fixedError(w, 460)
			return
		}
		w.Header().Set("Upload-Offset", strconv.FormatInt(st.Offset, 10))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if length > 0 {
		control := http.NewResponseController(w)
		// Fail closed on wrappers that cannot enforce a real socket deadline.
		if e = control.SetReadDeadline(time.Now().Add(h.opts.BodyTimeout)); e != nil {
			writeStoreError(w, r, ErrUnavailable)
			return
		}
		defer control.SetReadDeadline(time.Time{})
	}
	body := r.Body
	if body == nil {
		body = http.NoBody
	}
	limited := http.MaxBytesReader(w, body, length)
	st, e = h.store.Append(st.Owner, st.ID, offset, length, limited, check)
	if e != nil {
		writeStoreError(w, r, e)
		return
	}
	if st.Offset == st.Length && !st.Published {
		var ok bool
		st, ok = h.finish(w, r, st)
		if !ok {
			return
		}
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(st.Offset, 10))
	expires(w, st)
	w.WriteHeader(http.StatusNoContent)
}
