//go:build linux

package volumeguard

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxStateValue = 1 << 20
const stateTempPrefix = ".mounvix-state-tmp-"

// StateNamespace pins a dedicated, preprovisioned private state volume.
// This is a descriptor I/O capability, NOT proof of exclusion of external
// processes or a replacement for startup namespace authority. The provisioner
// must exclusively control the volume, mount namespace and its contents for
// the entire lifetime. It must not be used by ambient-path stores.
type StateNamespace struct {
	mu       sync.Mutex
	identity Identity
	root     *PinnedRoot
	guards   []Identity
	open     func(Identity) (*PinnedRoot, error)
	invalid  bool
}

func OpenStateNamespace(id Identity, content []Identity) (*StateNamespace, error) {
	return openStateNamespace(id, content, Open)
}

func openStateNamespace(id Identity, content []Identity, open func(Identity) (*PinnedRoot, error)) (*StateNamespace, error) {
	if id.Validate() != nil || len(content) == 0 || len(content) > 32 {
		return nil, ErrUnavailable
	}
	seenUUID := make(map[string]bool, len(content))
	seenMount := make(map[string]bool, len(content))
	for _, g := range content {
		if seenUUID[g.UUID] || seenMount[g.MountPoint] {
			return nil, ErrUnavailable
		}
		seenUUID[g.UUID] = true
		seenMount[g.MountPoint] = true
		if g.Validate() != nil || g.UUID == id.UUID || g.MountPoint == id.MountPoint {
			return nil, ErrUnavailable
		}
	}
	p, e := open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	s := &StateNamespace{identity: id, root: p, guards: append([]Identity(nil), content...), open: open}
	if e = s.verifyLocked(); e != nil {
		_ = p.Close()
		return nil, e
	}
	return s, nil
}

func stateOwner(info os.FileInfo, dir bool) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return info.IsDir() && info.Mode() == os.ModeDir|0700
	}
	return info.Mode() == 0600 && st.Nlink == 1
}

func (s *StateNamespace) verifyLocked() error {
	if s.invalid || s.root == nil {
		return ErrUnavailable
	}
	if e := s.checkLocked(); e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	return nil
}

func (s *StateNamespace) checkLocked() error {
	p := s.root
	if p.VerifyMarker() != nil {
		return ErrUnavailable
	}
	info, e := p.dir.Stat()
	if e != nil || !stateOwner(info, true) || !p.sameMount(p.dir, info) {
		return ErrUnavailable
	}
	if e = privateMountTopology([]string{s.identity.MountPoint}); e != nil {
		return ErrUnavailable
	}
	fresh, e := s.open(s.identity)
	if e != nil {
		return ErrUnavailable
	}
	defer fresh.Close()
	if fresh.mountID != p.mountID || !os.SameFile(info, fresh.base) || !os.SameFile(p.markerInfo, fresh.markerInfo) {
		return ErrUnavailable
	}
	for _, id := range s.guards {
		g, e := s.open(id)
		if e != nil {
			return ErrUnavailable
		}
		shared := g.SharesFilesystem(info)
		ce := g.Close()
		if shared || ce != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func (s *StateNamespace) Verify() error {
	if s == nil {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyLocked()
}

func (s *StateNamespace) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.invalid = true
	if s.root == nil {
		return nil
	}
	e := s.root.Close()
	s.root = nil
	return e
}

func safeStateName(name string) bool {
	return len(name) > 0 && len(name) <= 128 && safeLeaf(name) && !strings.HasPrefix(name, ".")
}

func (s *StateNamespace) inspectLocked(name string) (*os.File, os.FileInfo, error) {
	f, e := openPathAt(s.root.dir, name)
	if e != nil {
		return nil, nil, e
	}
	info, e := f.Stat()
	if e != nil || !stateOwner(info, false) || !s.root.sameMount(f, info) || os.SameFile(info, s.root.markerInfo) {
		_ = f.Close()
		return nil, nil, ErrUnavailable
	}
	return f, info, nil
}

// Read reads one flat private file (at most 1 MiB); no fds escape the capability.
// It refuses changed content and replacement during the operation.
func (s *StateNamespace) Read(name string) ([]byte, error) {
	b, _, e := s.ReadCheckpoint(name)
	return b, e
}

// StateCheckpoint is an opaque in-process observation of a specific inode,
// ctime, contents and namespace. It is not a durable authentication proof.
type StateCheckpoint struct {
	owner  *StateNamespace
	name   string
	info   os.FileInfo
	digest [32]byte
}

func (s *StateNamespace) ReadCheckpoint(name string) ([]byte, *StateCheckpoint, error) {
	if s == nil || !safeStateName(name) {
		return nil, nil, ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.verifyLocked(); e != nil {
		return nil, nil, e
	}
	return s.readCheckpointLocked(name)
}
func (s *StateNamespace) readCheckpointLocked(name string) ([]byte, *StateCheckpoint, error) {
	pin, info, e := s.inspectLocked(name)
	if e != nil {
		return nil, nil, e
	}
	defer pin.Close()
	b, e := checkpointBytes(pin, info)
	if e != nil {
		return nil, nil, e
	}
	current, now, e := s.inspectLocked(name)
	if e != nil {
		return nil, nil, ErrUnavailable
	}
	defer current.Close()
	if !SameProofMetadata(info, now) || s.verifyLocked() != nil {
		return nil, nil, ErrUnavailable
	}
	return b, &StateCheckpoint{owner: s, name: name, info: now, digest: sha256.Sum256(b)}, nil
}
func checkpointBytes(pin *os.File, info os.FileInfo) ([]byte, error) {
	if info.Size() < 0 || info.Size() > maxStateValue {
		return nil, ErrUnavailable
	}
	f, e := reopenDescriptor(pin, os.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxStateValue+1))
	if e != nil || len(b) > maxStateValue || int64(len(b)) != info.Size() {
		return nil, ErrUnavailable
	}
	now, e := f.Stat()
	if e != nil || !SameProofMetadata(info, now) {
		return nil, ErrUnavailable
	}
	return b, nil
}

// CompareReplaceCheckpoint implements expected-content publication under the
// namespace mutex and the provisioner's exclusive-writer contract. nil means
// create-only; no ambient path, no overwrite after observed disagreement.
// This is NOT a kernel CAS against arbitrary external writers.
func (s *StateNamespace) CompareReplaceCheckpoint(name string, expected *StateCheckpoint, value []byte) (*StateCheckpoint, error) {
	var result *StateCheckpoint
	e := s.publish(name, value, expected == nil, expected, &result)
	return result, e
}

// Replace atomically updates a flat private state file; no ambient path
// writes, no symlinks, no temporary overwrite. Failure after rename is
// explicitly uncertain: caller must stop and reconcile before reuse.
func (s *StateNamespace) Replace(name string, value []byte) error {
	return s.publish(name, value, false, nil, nil)
}

// Create publishes a new immutable receipt without replacing an old one.
func (s *StateNamespace) Create(name string, value []byte) error {
	return s.publish(name, value, true, nil, nil)
}

// MatchesContent binds a state adapter to precisely the configured content volumes.
func (s *StateNamespace) MatchesContent(ids []Identity) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(ids) != len(s.guards) || s.verifyLocked() != nil {
		return false
	}
	seen := make(map[Identity]bool, len(ids))
	for _, id := range ids {
		if seen[id] {
			return false
		}
		seen[id] = true
	}
	for _, id := range s.guards {
		if !seen[id] {
			return false
		}
	}
	return true
}

func (s *StateNamespace) publish(name string, value []byte, exclusive bool, expected *StateCheckpoint, result **StateCheckpoint) error {
	if s == nil || !safeStateName(name) || len(value) > maxStateValue {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.verifyLocked(); e != nil {
		return e
	}
	old, oldInfo, e := s.inspectLocked(name)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if old != nil {
		defer old.Close()
		if exclusive {
			return os.ErrExist
		}
	}
	if expected != nil {
		if expected.owner != s || expected.name != name || old == nil || !SameProofMetadata(expected.info, oldInfo) {
			return ErrUnavailable
		}
		b, readErr := checkpointBytes(old, oldInfo)
		if readErr != nil || sha256.Sum256(b) != expected.digest {
			return ErrUnavailable
		}
	}
	var token [16]byte
	if _, e = rand.Read(token[:]); e != nil {
		return e
	}
	stage := stateTempPrefix + hex.EncodeToString(token[:])
	parent := int(s.root.dir.Fd())
	fd, e := unix.Openat(parent, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(fd), stage)
	defer file.Close()
	// Never remove an attacker-replaced temp pathname; stage is private under
	// the provisioner contract. Leave uncertain remnants for manual recovery.
	created, e := file.Stat()
	if e != nil || !stateOwner(created, false) || !s.root.sameMount(file, created) {
		s.invalid = true
		return ErrUnavailable
	}
	if n, e := file.Write(value); e != nil || n != len(value) {
		s.invalid = true
		return ErrUnavailable
	}
	if e = file.Sync(); e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	final, e := file.Stat()
	if e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	if e = file.Close(); e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	current, now, e := s.inspectLocked(stage)
	if e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	_ = current.Close()
	if !SameProofMetadata(final, now) || s.verifyLocked() != nil {
		s.invalid = true
		return ErrUnavailable
	}
	dest, destInfo, e := s.inspectLocked(name)
	if dest != nil {
		defer dest.Close()
	}
	if oldInfo == nil {
		if !errors.Is(e, os.ErrNotExist) {
			s.invalid = true
			return ErrUnavailable
		}
		// linkat no-clobber supports Linux 4.9 even where renameat2 unsupported.
		if e = unix.Linkat(parent, stage, parent, name, 0); e == nil {
			e = unix.Unlinkat(parent, stage, 0)
		}
	} else {
		if e != nil || !SameProofMetadata(oldInfo, destInfo) {
			s.invalid = true
			return ErrUnavailable
		}
		e = unix.Renameat(parent, stage, parent, name)
	}
	if e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	d, e := reopenDescriptor(s.root.dir, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		s.invalid = true
		return ErrUnavailable
	}
	e = errors.Join(d.Sync(), d.Close())
	check, checkInfo, ce := s.inspectLocked(name)
	if check != nil {
		_ = check.Close()
	}
	// Link/unlink/rename changes ctime, so compare inode+size and validated
	// ownership rather than the pre-publication ctime.
	if e != nil || ce != nil || !os.SameFile(final, checkInfo) || checkInfo.Size() != int64(len(value)) || s.verifyLocked() != nil {
		s.invalid = true
		return ErrUnavailable
	}
	if result != nil {
		b, stamp, e := s.readCheckpointLocked(name)
		if e != nil || !os.SameFile(checkInfo, stamp.info) || sha256.Sum256(b) != sha256.Sum256(value) {
			s.invalid = true
			return ErrUnavailable
		}
		*result = stamp
	}
	return nil
}
