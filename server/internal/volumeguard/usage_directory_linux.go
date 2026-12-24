//go:build linux

package volumeguard

import (
	"golang.org/x/sys/unix"
	"os"
)

// OpenUsageDirectory opens only an already inspected directory, never a file
// payload. The pinned descriptor prevents following a replacement symlink.
func (p *PinnedRoot) OpenUsageDirectory(name string, expected os.FileInfo) (*os.File, error) {
	parent, leaf, e := p.parent(name)
	if e != nil {
		return nil, e
	}
	defer parent.Close()
	pin, known, e := p.inspect(parent, leaf)
	if e != nil {
		return nil, e
	}
	defer pin.Close()
	if !known.IsDir() || !SameProofMetadata(known, expected) {
		return nil, ErrUnavailable
	}
	f, e := reopenDescriptor(pin, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if e != nil {
		return nil, e
	}
	now, e := p.acceptable(f)
	if e != nil || !SameProofMetadata(known, now) {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
