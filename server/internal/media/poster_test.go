package media

import (
	"bytes"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreVideoPosterJPEGReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cache", "poster.jpg")
	first := testJPEG(t, 128, 72)
	second := testJPEG(t, 64, 36)
	if err := StoreVideoPosterJPEG(first, path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, first) {
		t.Fatalf("first poster mismatch: err=%v", err)
	}
	if err := StoreVideoPosterJPEG(second, path); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, second) {
		t.Fatalf("replacement mismatch: err=%v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "poster.jpg" {
		t.Fatalf("temporary poster leaked: %+v", entries)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("poster permissions=%o", st.Mode().Perm())
	}
}

func TestVideoPosterCachePathIncludesSourceRevision(t *testing.T) {
	base := VideoPosterCachePath("cache", "root", "folder/clip.mp4", 300, 100, 200)
	if base == VideoPosterCachePath("cache", "root", "folder/clip.mp4", 300, 101, 200) {
		t.Fatal("source size did not change poster cache key")
	}
	if base == VideoPosterCachePath("cache", "root", "folder/clip.mp4", 300, 100, 201) {
		t.Fatal("source modification time did not change poster cache key")
	}
	if base == VideoPosterCachePath("cache", "root", "folder/clip.mp4", 301, 100, 200) {
		t.Fatal("cache width did not change poster cache key")
	}
}

func testJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewRGBA(image.Rect(0, 0, w, h)), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestValidateVideoPosterJPEG(t *testing.T) {
	encode := func(w, h int, pngFormat bool) []byte {
		t.Helper()
		var b bytes.Buffer
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		var err error
		if pngFormat {
			err = png.Encode(&b, img)
		} else {
			err = jpeg.Encode(&b, img, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	good := encode(256, 144, false)
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"valid", good, true},
		{"empty", nil, false},
		{"nonimage", []byte("not jpeg"), false},
		{"png", encode(16, 16, true), false},
		{"truncated", good[:len(good)/2], false},
		{"oversize", append(append([]byte{}, good...), make([]byte, 512*1024)...), false},
		{"too wide", encode(1025, 1, false), false},
		{"too many pixels", encode(1024, 1024, false), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateVideoPosterJPEG(tc.data)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t error=%v", tc.valid, err)
			}
		})
	}
}
