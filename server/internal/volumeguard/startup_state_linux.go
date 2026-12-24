//go:build linux

package volumeguard

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxPrivateStatePaths = 96
const maxPrivateStateEntries = 4096
const maxPrivateStateDepth = 64

// rejectPrivateChildMounts checks the bounded mountinfo snapshot before and
// after the metadata walk. Any nested bind/submount or stacked private-root
// mount is unknown, even if a different device appears harmless.
func rejectPrivateChildMounts(r io.Reader, trees []string) error {
	b, e := io.ReadAll(io.LimitReader(r, maxMountInfo+1))
	if e != nil || len(b) > maxMountInfo {
		return ErrUnavailable
	}
	exact := make(map[string]int, len(trees))
	scan := bufio.NewScanner(strings.NewReader(string(b)))
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) < 10 {
			return ErrUnavailable
		}
		if _, e := mountID(f[0]); e != nil {
			return ErrUnavailable
		}
		if _, _, e := deviceNumbers(f[2]); e != nil {
			return ErrUnavailable
		}
		point := mountEscapes.Replace(f[4])
		if !filepath.IsAbs(point) || filepath.Clean(point) != point {
			return ErrUnavailable
		}
		for _, tree := range trees {
			if strings.HasPrefix(point, tree+"/") {
				return ErrUnavailable
			}
			if point == tree {
				exact[tree]++
				if exact[tree] > 1 {
					return ErrUnavailable
				}
			}
		}
	}
	if scan.Err() != nil {
		return ErrUnavailable
	}
	return nil
}
func privateMountTopology(trees []string) error {
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return ErrUnavailable
	}
	defer f.Close()
	return rejectPrivateChildMounts(f, trees)
}

func privateInfo(f *os.File, guards []*PinnedRoot) (os.FileInfo, uint64, error) {
	info, e := f.Stat()
	if e != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
		return nil, 0, ErrUnavailable
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode().IsRegular() && stat.Nlink != 1 {
		return nil, 0, ErrUnavailable
	}
	id, e := fdMountID(f)
	if e != nil {
		return nil, 0, ErrUnavailable
	}
	for _, g := range guards {
		if g.SharesFilesystem(info) {
			return nil, 0, ErrUnavailable
		}
	}
	return info, id, nil
}

// openPrivateState resolves each existing component with O_PATH|NOFOLLOW.
// Missing optional leaves stop at a checked existing ancestor; do NOT create
// or trust a missing suffix. Regular leaves may not be bind mounts or links.
func openPrivateState(target PrivateStatePath, guards []*PinnedRoot) (*os.File, error) {
	fd, e := unix.Open("/", unix.O_PATH|unix.O_CLOEXEC|unix.O_DIRECTORY, 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	cur := os.NewFile(uintptr(fd), "/")
	for _, part := range strings.Split(strings.TrimPrefix(target.Path, "/"), "/") {
		info, parentID, e := privateInfo(cur, guards)
		if e != nil || !info.IsDir() {
			cur.Close()
			return nil, ErrUnavailable
		}
		next, e := openPathAt(cur, part)
		if ce := cur.Close(); ce != nil {
			if next != nil {
				_ = next.Close()
			}
			return nil, ErrUnavailable
		}
		if errors.Is(e, os.ErrNotExist) && !target.Required {
			return nil, nil
		}
		if e != nil {
			return nil, ErrUnavailable
		}
		info, id, e := privateInfo(next, guards)
		if e != nil || info.Mode().IsRegular() && id != parentID {
			next.Close()
			return nil, ErrUnavailable
		}
		cur = next
	}
	info, _, e := privateInfo(cur, guards)
	if e != nil || target.Directory != info.IsDir() {
		cur.Close()
		return nil, ErrUnavailable
	}
	return cur, nil
}

// inspectPrivateTree reads only directory entry names and inode metadata;
// no user content. Refuse on limit, symlink, hardlink, special inode, nested
// mount or observed metadata changes. No partial success.
func inspectPrivateTree(root *os.File, guards []*PinnedRoot, rootID uint64, depth int, remaining *int) error {
	if depth > maxPrivateStateDepth {
		return ErrUnavailable
	}
	before, id, e := privateInfo(root, guards)
	if e != nil || !before.IsDir() || id != rootID {
		return ErrUnavailable
	}
	dir, e := reopenDescriptor(root, os.O_RDONLY, 0)
	if e != nil {
		return ErrUnavailable
	}
	defer dir.Close()
	info, id, e := privateInfo(dir, guards)
	if e != nil || id != rootID || !SameProofMetadata(before, info) {
		return ErrUnavailable
	}
	for {
		names, e := dir.Readdirnames(64)
		for _, name := range names {
			if *remaining <= 0 {
				return ErrUnavailable
			}
			(*remaining)--
			child, se := openPathAt(dir, name)
			if se != nil {
				return ErrUnavailable
			}
			st, id, se := privateInfo(child, guards)
			if se != nil || id != rootID {
				child.Close()
				return ErrUnavailable
			}
			if st.IsDir() {
				se = inspectPrivateTree(child, guards, rootID, depth+1, remaining)
			}
			ce := child.Close()
			if se != nil || ce != nil {
				return ErrUnavailable
			}
		}
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil || len(names) == 0 {
			return ErrUnavailable
		}
	}
	after, id, e := privateInfo(dir, guards)
	if e != nil || id != rootID || !SameProofMetadata(before, after) {
		return ErrUnavailable
	}
	return nil
}

// CheckPrivateStatePaths is a bounded read-only observation, not a fencing
// mechanism and not a guarantee against later path or namespace swaps.
func CheckPrivateStatePaths(guards []*PinnedRoot, targets []PrivateStatePath) error {
	if len(guards) == 0 || len(guards) > 32 || len(targets) == 0 || len(targets) > maxPrivateStatePaths {
		return ErrUnavailable
	}
	for _, g := range guards {
		if g == nil || g.VerifyMarker() != nil {
			return ErrUnavailable
		}
	}
	var trees []string
	seen := map[string]bool{}
	for _, t := range targets {
		if t.Path == "/" || !filepath.IsAbs(t.Path) || filepath.Clean(t.Path) != t.Path || len(t.Path) > 4096 || strings.ContainsAny(t.Path, "\x00\\") || t.PrivateTree && !t.Directory {
			return ErrUnavailable
		}
		if t.PrivateTree && !seen[t.Path] {
			trees = append(trees, t.Path)
			seen[t.Path] = true
		}
	}
	if e := privateMountTopology(trees); e != nil {
		return e
	}
	remaining := maxPrivateStateEntries
	inspected := map[string]bool{}
	for _, t := range targets {
		f, e := openPrivateState(t, guards)
		if e != nil {
			return e
		}
		if f == nil {
			continue
		}
		covered := false
		for path := range inspected {
			if path == t.Path || strings.HasPrefix(t.Path, path+"/") {
				covered = true
				break
			}
		}
		if t.PrivateTree && !covered {
			_, id, e := privateInfo(f, guards)
			if e == nil {
				e = inspectPrivateTree(f, guards, id, 0, &remaining)
			}
			inspected[t.Path] = true
			if e != nil {
				f.Close()
				return e
			}
		}
		if e := f.Close(); e != nil {
			return ErrUnavailable
		}
	}
	if e := privateMountTopology(trees); e != nil {
		return e
	}
	for _, g := range guards {
		if g.VerifyMarker() != nil {
			return ErrUnavailable
		}
	}
	return nil
}
