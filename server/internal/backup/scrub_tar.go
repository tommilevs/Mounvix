package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"path"
	"sort"
	"strings"
)

const (
	scrubTarBlock        = 512
	maxScrubTarMembers   = 2048
	maxScrubTarNameBytes = 64 << 10
)

type scrubTarMember struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
}

func canonicalTarName(raw string, dir bool) (string, bool) {
	// A conventional root "." directory and a single "./" prefix are
	// accepted. No normalization of dangerous paths, backslashes, links,
	// alternate separators, or ambiguous dot components is permitted.
	if dir && raw == "./" {
		return ".", true
	}
	name := strings.TrimPrefix(raw, "./")
	if dir {
		name = strings.TrimSuffix(name, "/")
	}
	if dir && name == "." {
		return ".", true
	}
	return name, canonicalScrubPath(name)
}

func validTarCheckpoint(c ScrubCursor) bool {
	if len(c.TarSeen) > maxScrubTarMembers || c.TarNameBytes < 0 || c.TarNameBytes > maxScrubTarNameBytes {
		return false
	}
	names := 0
	for i, m := range c.TarSeen {
		if m.Name != "." && !canonicalScrubPath(m.Name) {
			return false
		}
		if m.Name == "." && !m.Dir {
			return false
		}
		if i > 0 && c.TarSeen[i-1].Name >= m.Name {
			return false
		}
		names += len(m.Name)
	}
	if names != c.TarNameBytes {
		return false
	}
	if c.Phase == "tar" {
		return c.TarTailBytes == 0 && c.Offset%scrubTarBlock == 0
	}
	if c.TarTailBytes < scrubTarBlock || c.TarTailBytes > c.Offset {
		return false
	}
	return (c.Offset-c.TarTailBytes)%scrubTarBlock == 0
}

func memberIndex(seen []scrubTarMember, name string) int {
	return sort.Search(len(seen), func(i int) bool { return seen[i].Name >= name })
}

func addTarMember(c *ScrubCursor, name string, dir bool) ScrubStatus {
	if len(c.TarSeen) >= maxScrubTarMembers || c.TarNameBytes+len(name) > maxScrubTarNameBytes {
		return ScrubUnsupported
	}
	i := memberIndex(c.TarSeen, name)
	if i < len(c.TarSeen) && c.TarSeen[i].Name == name {
		return ScrubUnsafe
	}
	if name != "." {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			j := memberIndex(c.TarSeen, parent)
			if j < len(c.TarSeen) && c.TarSeen[j].Name == parent && !c.TarSeen[j].Dir {
				return ScrubUnsafe
			}
		}
	}
	if !dir {
		// Check for a previously seen descendant. A lexicographically adjacent
		// unrelated "a-" may precede "a/", so search the prefix explicitly.
		j := memberIndex(c.TarSeen, name+"/")
		if j < len(c.TarSeen) && strings.HasPrefix(c.TarSeen[j].Name, name+"/") {
			return ScrubUnsafe
		}
	}
	c.TarSeen = append(c.TarSeen, scrubTarMember{})
	copy(c.TarSeen[i+1:], c.TarSeen[i:])
	c.TarSeen[i] = scrubTarMember{Name: name, Dir: dir}
	c.TarNameBytes += len(name)
	return ScrubVerified
}

func zeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// scrubTar is a strict, seekable, header-level validator of uncompressed
// regular-file/directory tar archives. Hash verification already read every
// raw byte, so this pass can skip file payloads using checked sizes. Extended,
// sparse, link and special-file formats are intentionally not certified: no
// unbounded PAX allocations, decompression or extraction on a router.
func scrubTar(ctx context.Context, f ScrubReadFile, e ScrubEntry, c *ScrubCursor, m scrubMeter) (*ScrubResult, error) {
	if e.Size < 2*scrubTarBlock || e.Size%scrubTarBlock != 0 {
		return verdict(e, ScrubCorrupt, "tar_size_alignment"), nil
	}
	var block [scrubTarBlock]byte
	for c.Phase == "tar" && m.remaining() >= scrubTarBlock && m.r.TarHeaders < m.b.MaxTarHeaders {
		if c.Offset > e.Size-scrubTarBlock {
			return verdict(e, ScrubCorrupt, "tar_missing_end"), nil
		}
		truncated, err := m.read(ctx, f, c.Offset, block[:])
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if truncated {
				return verdict(e, ScrubCorrupt, "tar_truncated_header"), nil
			}
			return verdict(e, ScrubUnavailable, "tar_read_error"), nil
		}
		m.r.TarHeaders++
		if zeroBytes(block[:]) {
			c.Offset += scrubTarBlock
			c.TarTailBytes = scrubTarBlock
			c.Phase = "tar_tail"
			break
		}
		// Inspect type first: archive/tar can consume extra bytes for PAX or GNU
		// extended headers. Do not feed such a header into the regular parser.
		switch block[156] {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return verdict(e, ScrubUnsafe, "tar_link_or_special_member"), nil
		default:
			return verdict(e, ScrubUnsupported, "tar_extended_or_unsupported_member"), nil
		}
		h, err := tar.NewReader(bytes.NewReader(block[:])).Next()
		if errors.Is(err, tar.ErrInsecurePath) {
			return verdict(e, ScrubUnsafe, "tar_unsafe_path"), nil
		}
		if err != nil || h == nil {
			return verdict(e, ScrubCorrupt, "tar_header_invalid"), nil
		}
		dir := h.Typeflag == tar.TypeDir
		if h.Linkname != "" || (!dir && h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) {
			return verdict(e, ScrubUnsafe, "tar_unsafe_member"), nil
		}
		name, ok := canonicalTarName(h.Name, dir)
		if !ok {
			return verdict(e, ScrubUnsafe, "tar_unsafe_path"), nil
		}
		if h.Size < 0 || h.Size > e.Size-c.Offset-scrubTarBlock || (dir && h.Size != 0) {
			return verdict(e, ScrubCorrupt, "tar_member_size_invalid"), nil
		}
		// e.Size is capped at one PiB, so this rounding cannot overflow.
		padded := (h.Size + scrubTarBlock - 1) / scrubTarBlock * scrubTarBlock
		if padded > e.Size-c.Offset-scrubTarBlock {
			return verdict(e, ScrubCorrupt, "tar_member_truncated"), nil
		}
		switch addTarMember(c, name, dir) {
		case ScrubUnsafe:
			return verdict(e, ScrubUnsafe, "tar_duplicate_or_path_conflict"), nil
		case ScrubUnsupported:
			return verdict(e, ScrubUnsupported, "tar_member_limit"), nil
		}
		c.Offset += scrubTarBlock + padded
	}
	if c.Phase == "tar" && c.Offset == e.Size {
		return verdict(e, ScrubCorrupt, "tar_missing_end"), nil
	}
	if c.Phase != "tar_tail" {
		return nil, nil
	}
	buf := make([]byte, scrubChunk)
	for c.Offset < e.Size && m.remaining() > 0 {
		n := min(int64(len(buf)), e.Size-c.Offset, m.remaining())
		truncated, err := m.read(ctx, f, c.Offset, buf[:int(n)])
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if truncated {
				return verdict(e, ScrubCorrupt, "tar_truncated_end"), nil
			}
			return verdict(e, ScrubUnavailable, "tar_read_error"), nil
		}
		if !zeroBytes(buf[:int(n)]) {
			return verdict(e, ScrubCorrupt, "tar_nonzero_trailer"), nil
		}
		c.Offset += n
		c.TarTailBytes += n
	}
	if c.Offset < e.Size {
		return nil, nil
	}
	if c.TarTailBytes < 2*scrubTarBlock {
		return verdict(e, ScrubCorrupt, "tar_missing_end"), nil
	}
	return verdict(e, ScrubVerified, ""), nil
}
