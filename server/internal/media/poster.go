package media

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"image/jpeg"
	"os"
	"path/filepath"
)

const (
	maxVideoPosterBytes  = 512 << 10
	maxVideoPosterPixels = 1_000_000
	maxVideoPosterSide   = 1024
)

// ValidateVideoPosterJPEG accepts only a fully decodable, bounded JPEG poster.
func ValidateVideoPosterJPEG(data []byte) error {
	if len(data) == 0 || len(data) > maxVideoPosterBytes {
		return errors.New("poster size out of range")
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("decode poster config: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxVideoPosterSide || cfg.Height > maxVideoPosterSide || int64(cfg.Width)*int64(cfg.Height) > maxVideoPosterPixels {
		return errors.New("poster dimensions out of range")
	}
	if _, err := jpeg.Decode(bytes.NewReader(data)); err != nil {
		return fmt.Errorf("decode poster: %w", err)
	}
	return nil
}

// StoreVideoPosterJPEG atomically replaces a private cache entry with validated JPEG bytes.
func StoreVideoPosterJPEG(data []byte, outPath string) error {
	if err := ValidateVideoPosterJPEG(data); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(outPath), ".poster-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, outPath)
}

// VideoPosterCachePrefix identifies all revisions and widths for one video path.
func VideoPosterCachePrefix(cacheDir, root, rel string) string {
	sum := sha1.Sum([]byte(fmt.Sprintf("%s|%s", root, rel)))
	return filepath.Join(cacheDir, hex.EncodeToString(sum[:]))
}

// VideoPosterCachePath binds a poster to the source file revision and transform width.
func VideoPosterCachePath(cacheDir, root, rel string, width int, size, mtimeNS int64) string {
	return fmt.Sprintf("%s-%d-%d-%d.jpg", VideoPosterCachePrefix(cacheDir, root, rel), width, size, mtimeNS)
}

// InvalidateVideoPosters removes every cached revision and width for a video path.
func InvalidateVideoPosters(cacheDir, root, rel string) error {
	matches, err := filepath.Glob(VideoPosterCachePrefix(cacheDir, root, rel) + "-*.jpg")
	if err != nil {
		return err
	}
	for _, path := range matches {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
