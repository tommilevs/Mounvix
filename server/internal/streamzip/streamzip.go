// Package streamzip writes bounded ZIP STORE archives directly to an io.Writer.
// It does not compress, create temporary files, or buffer payloads in memory.
// It requires a pinned os.Root belonging to an already-authorized volume.
package streamzip

import (
	"archive/zip"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

var (
	ErrInvalid     = errors.New("invalid archive selection or limits")
	ErrDenied      = errors.New("archive entry access denied")
	ErrUnsafe      = errors.New("unsafe archive entry or filesystem boundary")
	ErrLimit       = errors.New("archive limit exceeded")
	ErrChanged     = errors.New("archive source changed during export")
	ErrSource      = errors.New("archive source unavailable")
	ErrUnsupported = errors.New("safe archive traversal unsupported on this platform")
)

const entryMetadataCharge = 512
const copyBufferSize = 32 << 10
const guardedCopyCheckInterval = 1 << 20
const readDirBatch = 32

// Limits cap both retained central-directory/name metadata and source work.
// MaxMetadataBytes is a conservative logical budget, not an exact Go heap-size
// promise. MaxPayloadBytes counts only regular file content, not ZIP overhead.
type Limits struct {
	MaxSelections, MaxEntries, MaxDepth, MaxNameBytes int
	MaxMetadataBytes, MaxPayloadBytes                 uint64
}

func DefaultLimits() Limits {
	return Limits{MaxSelections: 128, MaxEntries: 2048, MaxDepth: 32, MaxNameBytes: 1024,
		MaxMetadataBytes: 4 << 20, MaxPayloadBytes: 64 << 30}
}
func (l Limits) valid() bool {
	return l.MaxSelections > 0 && l.MaxSelections <= 256 && l.MaxEntries > 0 && l.MaxEntries <= 8192 &&
		l.MaxDepth > 0 && l.MaxDepth <= 64 && l.MaxNameBytes > 0 && l.MaxNameBytes <= 4096 &&
		l.MaxMetadataBytes >= entryMetadataCharge && l.MaxMetadataBytes <= 16<<20 &&
		l.MaxPayloadBytes > 0 && l.MaxPayloadBytes <= 1<<50
}

// Authorize is called for the root and every traversed path, including
// implicit parents and each recursive directory entry, before opening it for
// readable I/O. It receives pinned inode metadata. The caller must implement
// ACL, protected-data/marker (including aliases), and any additional volume
// policies; rejection aborts the whole export rather than silently skipping.
type Authorize func(relative string, info fs.FileInfo) error

// Checks are required for an externally guarded stream. DuringCopy is
// invoked before reading and at bounded byte intervals and file completion.
// BeforeFinalize must succeed before the central directory is emitted.
// A failed check never finalizes the ZIP.
type Checks struct {
	DuringCopy     func() error
	BeforeFinalize func() error
}

type Result struct {
	Entries       int
	PayloadBytes  uint64
	MetadataBytes uint64
}

// safePart rejects ambiguous path components including portable Windows drive,
// separator, device and trailing dot/space aliases. Unicode names are retained.
func safePart(s string) bool {
	if s == "" || s == "." || s == ".." || !utf8.ValidString(s) || strings.ContainsAny(s, "\x00/\\:<>\"|?*") ||
		strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	stem, _, _ := strings.Cut(strings.ToUpper(s), ".")
	if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$" {
		return false
	}
	switch stem {
	case "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "LPT\u00b2", "LPT\u00b3":
		return false
	}
	return true
}
func validPath(p string, l Limits) bool {
	if len(p) == 0 || len(p) > l.MaxNameBytes || strings.Count(p, "/")+1 > l.MaxDepth {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if !safePart(part) {
			return false
		}
	}
	return true
}
func selectionsOK(paths []string, l Limits) error {
	if len(paths) == 0 || len(paths) > l.MaxSelections {
		return ErrInvalid
	}
	// "." means contents of the root and is allowed only as the sole selection.
	if len(paths) == 1 && paths[0] == "." {
		return nil
	}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if !validPath(p, l) {
			return ErrInvalid
		}
		lower := strings.ToLower(p)
		if seen[lower] {
			return ErrInvalid
		}
		seen[lower] = true
	}
	for p := range seen {
		for i := strings.LastIndexByte(p, '/'); i >= 0; i = strings.LastIndexByte(p, '/') {
			p = p[:i]
			if seen[p] {
				return ErrInvalid
			}
		}
	}
	return nil
}

// ValidateSelections checks limits and names without opening any source.
func ValidateSelections(paths []string, limits Limits) error {
	if !limits.valid() {
		return ErrInvalid
	}
	return selectionsOK(paths, limits)
}

type sourceIdentity struct{ device, mount uint64 }
type alias struct {
	spelling      string
	dir, explicit bool
}
type exporter struct {
	ctx     context.Context
	rootID  sourceIdentity
	allow   Authorize
	limits  Limits
	zw      *zip.Writer
	buffer  []byte
	result  Result
	aliases map[string]alias
	checks  *Checks
}

func (e *exporter) checked(relative string, info fs.FileInfo) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	if e.allow(relative, info) != nil {
		return ErrDenied
	}
	return nil
}
func (e *exporter) charge(n uint64) error {
	if n > e.limits.MaxMetadataBytes-e.result.MetadataBytes {
		return ErrLimit
	}
	e.result.MetadataBytes += n
	return nil
}

// Track implicit ancestors as well as explicit entries, conservatively
// accounting for lowercased keys and original names to reject case aliases.
func (e *exporter) register(name string, dir bool) error {
	if !validPath(name, e.limits) {
		return ErrLimit
	}
	if e.result.Entries >= e.limits.MaxEntries {
		return ErrLimit
	}
	parts := strings.Split(name, "/")
	p := ""
	for i, part := range parts {
		if i > 0 {
			p += "/"
		}
		p += part
		key := strings.ToLower(p)
		last := i == len(parts)-1
		isDir := !last || dir
		if old, ok := e.aliases[key]; ok {
			if old.spelling != p || old.dir != isDir || (last && old.explicit) {
				return ErrUnsafe
			}
			if last {
				old.explicit = true
				e.aliases[key] = old
			}
		} else {
			if err := e.charge(uint64(128 + len(p) + len(key))); err != nil {
				return err
			}
			e.aliases[key] = alias{spelling: p, dir: isDir, explicit: last}
		}
	}
	// Includes a conservative allowance for zip.FileHeader, UTF-8 name,
	// writer directory bookkeeping, standard timestamp and ZIP64 extras.
	if err := e.charge(uint64(entryMetadataCharge + 2*(len(name)+1))); err != nil {
		return err
	}
	e.result.Entries++
	return nil
}
func (e *exporter) walk(name string, f *os.File, info fs.FileInfo) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return ErrUnsafe
	}
	if name != "." {
		if err := e.register(name, info.IsDir()); err != nil {
			return err
		}
		if !info.IsDir() {
			if info.Size() < 0 || uint64(info.Size()) > e.limits.MaxPayloadBytes-e.result.PayloadBytes {
				return ErrLimit
			}
		}
		header := &zip.FileHeader{Name: name, Method: zip.Store, Modified: info.ModTime()}
		mode := info.Mode().Perm()
		if info.IsDir() {
			header.Name += "/"
			mode |= fs.ModeDir
		}
		header.SetMode(mode)
		out, err := e.zw.CreateHeader(header)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			if err = e.copyExact(out, f, info); err != nil {
				return err
			}
			e.result.PayloadBytes += uint64(info.Size())
			return nil
		}
	}
	for {
		if err := e.ctx.Err(); err != nil {
			return err
		}
		entries, readErr := f.ReadDir(readDirBatch)
		for _, entry := range entries {
			part := entry.Name()
			if !safePart(part) {
				return ErrUnsafe
			}
			child := part
			if name != "." {
				child = name + "/" + part
			}
			if !validPath(child, e.limits) || e.result.Entries >= e.limits.MaxEntries {
				return ErrLimit
			}
			cf, ci, err := openChild(f, part, child, e.rootID, e.checked)
			if err != nil {
				return err
			}
			err = e.walk(child, cf, ci)
			closeErr := cf.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return ErrSource
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil || len(entries) == 0 {
			return ErrSource
		}
	}
}
func (e *exporter) copyExact(out io.Writer, f *os.File, before fs.FileInfo) error {
	remaining := before.Size()
	nextCheck := int64(0)
	for remaining > 0 {
		if e.checks != nil && before.Size()-remaining >= nextCheck {
			if err := e.checks.DuringCopy(); err != nil {
				return err
			}
			nextCheck = before.Size() - remaining + guardedCopyCheckInterval
		}
		if err := e.ctx.Err(); err != nil {
			return err
		}
		count := int64(len(e.buffer))
		if remaining < count {
			count = remaining
		}
		n, err := f.Read(e.buffer[:int(count)])
		if n > 0 {
			wrote, werr := out.Write(e.buffer[:n])
			if werr != nil {
				return werr
			}
			if wrote != n {
				return io.ErrShortWrite
			}
			remaining -= int64(n)
		}
		if err != nil && !(err == io.EOF && remaining == 0) {
			return ErrChanged
		}
		if n == 0 && remaining > 0 {
			return ErrChanged
		}
	}
	if err := e.ctx.Err(); err != nil {
		return err
	}
	// Confirm there isn't extra data after the original size, and re-check the
	// pinned inode. This is a conservative consistency check, not a filesystem
	// snapshot (same-size in-place edits may evade it).
	n, err := f.Read(e.buffer[:1])
	if n != 0 || err != io.EOF {
		return ErrChanged
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) || after.Size() != before.Size() ||
		!after.ModTime().Equal(before.ModTime()) {
		return ErrChanged
	}
	if e.checks != nil {
		if !volumeguard.SameProofMetadata(before, after) {
			return ErrChanged
		}
		if err := e.checks.DuringCopy(); err != nil {
			return err
		}
	}
	return nil
}

func (e *exporter) selected(root *os.File, name string, rootInfo fs.FileInfo) error {
	if name == "." {
		return e.walk(name, root, rootInfo)
	}
	parts := strings.Split(name, "/")
	parent := root
	prefix := ""
	for i, part := range parts {
		if i > 0 {
			prefix += "/"
		}
		prefix += part
		child, info, err := openChild(parent, part, prefix, e.rootID, e.checked)
		if parent != root {
			parent.Close()
		}
		if err != nil {
			return err
		}
		if i == len(parts)-1 {
			err = e.walk(name, child, info)
			closeErr := child.Close()
			if err != nil {
				return err
			}
			if closeErr != nil {
				return ErrSource
			}
			return nil
		}
		if !info.IsDir() {
			child.Close()
			return ErrUnsafe
		}
		parent = child
	}
	return ErrInvalid
}

// Stream writes selected relative paths from a single pinned, authorized root.
// On success it closes/finalizes the ZIP (never closes out or root). On failure
// it deliberately does NOT finalize a partial ZIP. An HTTP caller must abort
// an already-started response instead of representing partial content as a
// successful archive or appending an HTTP error document. Source state may
// change during streaming; no filesystem snapshot or semantic consistency is
// claimed. No device/symlink is traversed, including same-device nested mounts.
func Stream(ctx context.Context, out io.Writer, root *os.Root, paths []string, limits Limits, authorize Authorize) (Result, error) {
	return stream(ctx, out, root, paths, limits, authorize, nil)
}

// StreamChecked preserves the core streaming contract while strengthening
// metadata verification with ctime and caller-supplied guarded checks.
func StreamChecked(ctx context.Context, out io.Writer, root *os.Root, paths []string, limits Limits, authorize Authorize, checks Checks) (Result, error) {
	if checks.DuringCopy == nil || checks.BeforeFinalize == nil {
		return Result{}, ErrInvalid
	}
	return stream(ctx, out, root, paths, limits, authorize, &checks)
}
func stream(ctx context.Context, out io.Writer, root *os.Root, paths []string, limits Limits, authorize Authorize, checks *Checks) (Result, error) {
	if ctx == nil || out == nil || root == nil || authorize == nil || !limits.valid() {
		return Result{}, ErrInvalid
	}
	if err := selectionsOK(paths, limits); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if !platformSupported {
		return Result{}, ErrUnsupported
	}
	rootFile, err := root.Open(".")
	if err != nil {
		return Result{}, ErrSource
	}
	defer rootFile.Close()
	info, err := rootFile.Stat()
	if err != nil || !info.IsDir() {
		return Result{}, ErrUnsafe
	}
	id, err := identity(rootFile, info)
	if err != nil {
		return Result{}, err
	}
	e := &exporter{ctx: ctx, rootID: id, allow: authorize, limits: limits, zw: zip.NewWriter(out), buffer: make([]byte, copyBufferSize), aliases: make(map[string]alias), checks: checks}
	if err = e.checked(".", info); err != nil {
		return Result{}, err
	}
	for _, p := range paths {
		if err = e.selected(rootFile, p, info); err != nil {
			return e.result, err
		}
	}
	if err = ctx.Err(); err != nil {
		return e.result, err
	}
	if checks != nil {
		if err = checks.BeforeFinalize(); err != nil {
			return e.result, err
		}
		if err = ctx.Err(); err != nil {
			return e.result, err
		}
	}
	if err = e.zw.Close(); err != nil {
		return e.result, err
	}
	return e.result, nil
}
