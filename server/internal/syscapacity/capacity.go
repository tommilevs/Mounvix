// Package syscapacity samples bounded local filesystem capacity without walking
// user directories. Network and unsupported filesystems are never sampled.
package syscapacity

import (
	"context"
	"errors"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
)

const maxMountBytes = 128 << 10
const maxMounts = 512
const MaxFilesystems = 16

// Filesystem identifies an observed mount, NOT a durable volume UUID. Mount
// IDs may change/reuse after unmount or reboot. Do not equate history across
// observed missing/replaced mounts. Rows must never be summed since devices
// and logical filesystems can overlap.
type Filesystem struct {
	MountID                                          uint64
	Device                                           string
	MountPoint                                       string
	FileSystem                                       string
	TotalBytes, UsedBytes, FreeBytes, AvailableBytes uint64
}

// Snapshot.Available means the mount topology could be read and revalidated.
// A partial snapshot omits unsafe, failed, changed or capped local candidates.
// An empty set is not proof of available capacity.
type Snapshot struct {
	Filesystems        []Filesystem
	Available, Partial bool
}

// Read reads mount identity and capacity on the current mount namespace.
// Schedule it in a single background sampler, not on request paths.
func Read(ctx context.Context) Snapshot {
	if ctx == nil || ctx.Err() != nil {
		return Snapshot{}
	}
	return readPlatform(ctx)
}

type mount struct {
	ID, Parent                uint64
	Major, Minor              uint32
	Root, Point, Kind, Source string
}

func (m mount) device() string {
	return strconv.FormatUint(uint64(m.Major), 10) + ":" + strconv.FormatUint(uint64(m.Minor), 10)
}

// Only kernel local, block-backed filesystem implementations. FUSE (including
// fuseblk), NFS, cifs, SMB, overlay, 9p, virtiofs, autofs and tmpfs are excluded.
// Numeric magic also guards against a mismatch on the opened descriptor.
func fsMagic(kind string) (uint32, bool) {
	switch kind {
	case "ext2", "ext3", "ext4":
		return 0xef53, true
	case "xfs":
		return 0x58465342, true
	case "btrfs":
		return 0x9123683e, true
	case "f2fs":
		return 0xf2f52010, true
	case "vfat", "msdos":
		return 0x4d44, true
	case "exfat":
		return 0x2011bab0, true
	case "ntfs3":
		return 0x7366746e, true
	}
	return 0, false
}

func local(m mount) bool {
	_, ok := fsMagic(m.Kind)
	// Require a device source, not a network export, pseudo mount, bind subtree
	// or subvolume root. Never open or inspect the source device itself.
	return ok && m.Root == "/" && strings.HasPrefix(m.Source, "/dev/") && len(m.Source) > len("/dev/") && path.Clean(m.Source) == m.Source
}
func safeAncestor(m mount) bool {
	if _, ok := fsMagic(m.Kind); ok {
		return strings.HasPrefix(m.Source, "/dev/")
	}
	// These kernel-local pseudo filesystem paths are allowed for traversal only
	// (e.g. /tmp/mnt on Keenetic). No statfs is called for them.
	switch m.Kind {
	case "rootfs", "ramfs", "tmpfs", "overlay", "squashfs", "ubifs":
		return true
	}
	return false
}

// mountinfo escapes exactly these four bytes. Reject other escape spellings
// and control characters rather than treating a potentially hidden parent
// mount as harmless.
func decode(s string) (string, error) {
	if len(s) == 0 || len(s) > 4096 {
		return "", errors.New("invalid mount value")
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		v := s[i]
		if v == '\\' {
			if i+3 >= len(s) {
				return "", errors.New("invalid mount escape")
			}
			switch s[i+1 : i+4] {
			case "040":
				v = ' '
			case "011":
				v = '\t'
			case "012":
				v = '\n'
			case "134":
				v = '\\'
			default:
				return "", errors.New("invalid mount escape")
			}
			i += 3
		}
		if v < 32 || v == 127 {
			return "", errors.New("control character in mount value")
		}
		b.WriteByte(v)
	}
	return b.String(), nil
}

func parseMounts(b []byte) ([]mount, error) {
	bad := errors.New("invalid or oversized mountinfo")
	if len(b) == 0 || len(b) > maxMountBytes || b[len(b)-1] != '\n' {
		return nil, bad
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) > maxMounts {
		return nil, bad
	}
	out := make([]mount, 0, len(lines))
	seen := map[uint64]bool{}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 10 {
			return nil, bad
		}
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 6 || len(f) != sep+4 {
			return nil, bad
		}
		id, e1 := strconv.ParseUint(f[0], 10, 64)
		parent, e2 := strconv.ParseUint(f[1], 10, 64)
		dev := strings.Split(f[2], ":")
		if len(dev) != 2 {
			return nil, bad
		}
		maj, e3 := strconv.ParseUint(dev[0], 10, 32)
		min, e4 := strconv.ParseUint(dev[1], 10, 32)
		root, e5 := decode(f[3])
		point, e6 := decode(f[4])
		source, e7 := decode(f[sep+2])
		kind := f[sep+1]
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil || id == 0 || parent == 0 || seen[id] ||
			!strings.HasPrefix(root, "/") || path.Clean(root) != root || !strings.HasPrefix(point, "/") || path.Clean(point) != point || len(kind) > 32 {
			return nil, bad
		}
		seen[id] = true
		out = append(out, mount{ID: id, Parent: parent, Major: uint32(maj), Minor: uint32(min), Root: root, Point: point, Kind: kind, Source: source})
	}
	return out, nil
}

func parentOf(parent, child string) bool {
	return parent == "/" || strings.HasPrefix(child, parent+"/")
}

func chooseMounts(ms []mount) ([]mount, bool) {
	byID := make(map[uint64]mount, len(ms))
	points := make(map[string]int, len(ms))
	for _, m := range ms {
		byID[m.ID] = m
		points[m.Point]++
	}
	safe := func(m mount) bool {
		for n := 0; n < len(ms); n++ {
			if points[m.Point] != 1 || !safeAncestor(m) {
				return false
			}
			if m.Point == "/" {
				return true
			}
			p, ok := byID[m.Parent]
			if !ok || !parentOf(p.Point, m.Point) || p.ID == m.ID {
				return false
			}
			m = p
		}
		return false
	}
	candidates := make([]mount, 0, len(ms))
	partial := false
	for _, m := range ms {
		if !local(m) {
			continue
		}
		if !safe(m) {
			partial = true
			continue
		}
		candidates = append(candidates, m)
	}
	// Prefer the shortest visible path for whole-root aliases of a device.
	// Stable ordering prevents arbitrary selection when the bound is reached.
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if len(a.Point) != len(b.Point) {
			return len(a.Point) < len(b.Point)
		}
		if a.Point != b.Point {
			return a.Point < b.Point
		}
		return a.ID < b.ID
	})
	out := make([]mount, 0, MaxFilesystems)
	devices := map[string]bool{}
	for _, m := range candidates {
		key := m.device() + ":" + m.Kind
		if devices[key] {
			continue
		}
		devices[key] = true
		if len(out) == MaxFilesystems {
			partial = true
			continue
		}
		out = append(out, m)
	}
	return out, partial
}

func capacity(m mount, unit, blocks, free, available uint64) (Filesystem, error) {
	if unit == 0 || unit > 1<<20 || blocks == 0 || blocks > math.MaxUint64/unit || available > free || free > blocks {
		return Filesystem{}, errors.New("invalid filesystem counters")
	}
	return Filesystem{MountID: m.ID, Device: m.device(), MountPoint: m.Point, FileSystem: m.Kind,
		TotalBytes: blocks * unit, UsedBytes: (blocks - free) * unit, FreeBytes: free * unit, AvailableBytes: available * unit}, nil
}

type operations struct {
	read  func() ([]mount, error)
	pin   func(mount) (int, error)
	stat  func(int, mount) (Filesystem, error)
	close func(int)
}

// All fstatfs calls are performed on pinned, already-verified descriptors,
// never by path. Revalidate topology in one bounded read before stat calls
// and again before publishing; no stat on a missing/changed candidate.
func collect(ctx context.Context, ops operations) Snapshot {
	if ctx.Err() != nil {
		return Snapshot{}
	}
	ms, err := ops.read()
	if err != nil {
		return Snapshot{}
	}
	chosen, partial := chooseMounts(ms)
	result := Snapshot{Available: true, Partial: partial}
	if len(chosen) == 0 {
		return result
	}
	type pinned struct {
		fd int
		m  mount
	}
	pins := make([]pinned, 0, len(chosen))
	defer func() {
		for _, p := range pins {
			ops.close(p.fd)
		}
	}()
	for _, m := range chosen {
		if ctx.Err() != nil {
			return Snapshot{}
		}
		fd, err := ops.pin(m)
		if err != nil {
			result.Partial = true
			continue
		}
		pins = append(pins, pinned{fd, m})
	}
	if len(pins) == 0 {
		return result
	}
	lookup := func() (map[uint64]mount, error) {
		ms, err := ops.read()
		if err != nil {
			return nil, err
		}
		chosen, partial := chooseMounts(ms)
		result.Partial = result.Partial || partial
		selected := make(map[uint64]mount, len(chosen))
		for _, m := range chosen {
			selected[m.ID] = m
		}
		return selected, nil
	}
	if ctx.Err() != nil {
		return Snapshot{}
	}
	live, err := lookup()
	if err != nil {
		return Snapshot{Partial: true}
	}
	measured := make([]Filesystem, 0, len(pins))
	for _, p := range pins {
		if ctx.Err() != nil {
			return Snapshot{}
		}
		if current, ok := live[p.m.ID]; !ok || current != p.m {
			result.Partial = true
			continue
		}
		f, err := ops.stat(p.fd, p.m)
		if err != nil {
			result.Partial = true
			continue
		}
		measured = append(measured, f)
	}
	if len(measured) == 0 {
		return result
	}
	if ctx.Err() != nil {
		return Snapshot{}
	}
	final, err := lookup()
	if err != nil {
		return Snapshot{Partial: true}
	}
	for _, f := range measured {
		old := live[f.MountID]
		current, ok := final[f.MountID]
		if !ok || old != current {
			result.Partial = true
			continue
		}
		result.Filesystems = append(result.Filesystems, f)
	}
	return result
}
