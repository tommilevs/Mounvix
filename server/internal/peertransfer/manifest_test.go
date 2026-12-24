package peertransfer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func spec(name, data string) FileSpec {
	return FileSpec{Name: name, Size: int64(len(data)), SHA256: sha256.Sum256([]byte(data))}
}
func TestIndependentCanonicalManifestVectorAndBounds(t *testing.T) {
	files := []FileSpec{spec("a.txt", "abc"), spec("b.txt", "")}
	m, e := ManifestMetadata(files)
	if e != nil || m.Files != 2 || m.Bytes != 3 || hex.EncodeToString(m.ManifestSHA256[:]) != "fcfa9e3ac493a9e2b09fc829f837e6ae10437144b3195aa99ae5477404626e39" {
		t.Fatalf("manifest vector mismatch: %v", e)
	}
	for _, name := range []string{"", "..", ".marker", "../other", "a/b", "a\\b", "/absolute", "C:evil", "NUL.txt", "CON .txt", "a\u202Eb", "x\n", "x.", " x", "x\x00", strings.Repeat("x", 256)} {
		_, e := ManifestMetadata([]FileSpec{spec(name, "x")})
		if !errors.Is(e, ErrInvalid) {
			t.Fatalf("unsafe filename admitted %q", name)
		}
	}
	for index, bad := range [][]FileSpec{
		nil, {spec("b", "x"), spec("a", "y")}, {spec("same", "x"), spec("same", "y")},
		{spec("A.txt", "x"), spec("a.txt", "y")}, {spec("K", "x"), spec("\u212A", "y")},
		{{Name: "a", Size: -1, SHA256: files[0].SHA256}}, {{Name: "a", Size: hardBytes + 1, SHA256: files[0].SHA256}},
		{{Name: "a", Size: 0}}, {{Name: "a", Size: hardBytes, SHA256: files[0].SHA256}, spec("b", "x")},
	} {
		_, e := ManifestMetadata(bad)
		if !errors.Is(e, ErrInvalid) {
			t.Fatalf("invalid manifest fixture index %d admitted", index)
		}
	}
	if _, e := metadata(files, Limits{MaxFiles: 1, MaxFileBytes: 10, MaxTotalBytes: 10}); !errors.Is(e, ErrInvalid) {
		t.Fatal("file count bound bypass")
	}
	if _, e := metadata(files, Limits{MaxFiles: 2, MaxFileBytes: 2, MaxTotalBytes: 10}); !errors.Is(e, ErrInvalid) {
		t.Fatal("per-file bound bypass")
	}
	if _, e := metadata(files, Limits{MaxFiles: 2, MaxFileBytes: 3, MaxTotalBytes: 2}); !errors.Is(e, ErrInvalid) {
		t.Fatal("total bound bypass")
	}
}
