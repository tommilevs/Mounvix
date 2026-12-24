// Package peertransfer is the bounded, receiver-side local fixture foundation
// for a peerpair permit. It performs no discovery, listener, network dial or
// external relay. It streams to private same-volume staging and publishes one
// complete batch directory, never partial files into the final namespace.
package peertransfer

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
)

var (
	ErrInvalid         = errors.New("invalid peer transfer")
	ErrUnavailable     = errors.New("peer transfer unavailable")
	ErrBusy            = errors.New("peer transfer busy")
	ErrSpace           = errors.New("peer transfer storage reserve unavailable")
	ErrCollision       = errors.New("peer transfer destination exists")
	ErrIntegrity       = errors.New("peer transfer integrity mismatch")
	ErrCleanup         = errors.New("peer transfer private staging cleanup incomplete")
	ErrCommitUncertain = errors.New("peer transfer published but durability not confirmed")
)

const (
	hardFiles = 10000
	hardBytes = int64(16) << 40
)

type FileSpec struct {
	Name   string
	Size   int64
	SHA256 [32]byte
}
type Limits struct {
	MaxFiles                    int
	MaxFileBytes, MaxTotalBytes int64
}

func normalizeLimits(v Limits) (Limits, error) {
	if v.MaxFiles == 0 {
		v.MaxFiles = 128
	}
	if v.MaxTotalBytes == 0 {
		v.MaxTotalBytes = 1 << 30
	}
	if v.MaxFileBytes == 0 {
		v.MaxFileBytes = v.MaxTotalBytes
	}
	if v.MaxFiles < 1 || v.MaxFiles > hardFiles || v.MaxTotalBytes < 1 || v.MaxTotalBytes > hardBytes ||
		v.MaxFileBytes < 1 || v.MaxFileBytes > v.MaxTotalBytes {
		return Limits{}, ErrInvalid
	}
	return v, nil
}
func safeLeaf(s string) bool {
	if !utf8.ValidString(s) || len(s) < 1 || len(s) > 255 || strings.TrimSpace(s) != s ||
		strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.ContainsAny(s, "/\\<>:\"|?*") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	stem := strings.TrimRight(strings.ToUpper(strings.SplitN(s, ".", 2)[0]), " .")
	if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
		(len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9') {
		return false
	}
	return true
}

// canonicalFold rejects Unicode simple case-fold aliases without quadratic
// comparisons. Unicode normalization across remote OSes is not claimed;
// receiver writes exact, verified UTF-8 filenames in a new local directory.
func canonicalFold(s string) string {
	return strings.Map(func(r rune) rune {
		lowest := r
		for x := unicode.SimpleFold(r); x != r; x = unicode.SimpleFold(x) {
			if x < lowest {
				lowest = x
			}
		}
		return lowest
	}, s)
}
func metadata(files []FileSpec, limit Limits) (peerpair.Metadata, error) {
	if len(files) < 1 || len(files) > limit.MaxFiles {
		return peerpair.Metadata{}, ErrInvalid
	}
	h := sha256.New()
	h.Write([]byte("MOUNVIX-PEER-MANIFEST-V1\x00"))
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[:4], uint32(len(files)))
	h.Write(buf[:4])
	var total int64
	seen := make(map[string]struct{}, len(files))
	previous := ""
	for _, f := range files {
		// Canonical byte-lexicographic order, strict single leaves, no ambiguous
		// case aliases. The serialized length and raw digest eliminate concatenation
		// ambiguity. No filename or manifest text is returned/logged by a receiver.
		if !safeLeaf(f.Name) || f.Name <= previous || f.Size < 0 || f.Size > limit.MaxFileBytes ||
			f.Size > limit.MaxTotalBytes-total || f.SHA256 == ([32]byte{}) {
			return peerpair.Metadata{}, ErrInvalid
		}
		key := canonicalFold(f.Name)
		if _, ok := seen[key]; ok {
			return peerpair.Metadata{}, ErrInvalid
		}
		seen[key] = struct{}{}
		previous = f.Name
		total += f.Size
		binary.BigEndian.PutUint16(buf[:2], uint16(len(f.Name)))
		h.Write(buf[:2])
		h.Write([]byte(f.Name))
		binary.BigEndian.PutUint64(buf[:], uint64(f.Size))
		h.Write(buf[:])
		h.Write(f.SHA256[:])
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return peerpair.Metadata{Files: int64(len(files)), Bytes: total, ManifestSHA256: digest}, nil
}

// ManifestMetadata is the protocol's canonical preview metadata. It validates
// hard bounds; a receiver independently enforces smaller configured limits.
// The caller supplies immutable specifications, already sorted by UTF-8 bytes.
func ManifestMetadata(files []FileSpec) (peerpair.Metadata, error) {
	return metadata(files, Limits{MaxFiles: hardFiles, MaxFileBytes: hardBytes, MaxTotalBytes: hardBytes})
}
