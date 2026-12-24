package app

import (
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"os"
	"path/filepath"
	"strings"
)

var errGuardedPathUnavailable = errors.New("guarded volume operation unavailable")

func guardedRootsPresent(roots []Root) bool {
	for _, r := range roots {
		if r.VolumeGuard != nil {
			return true
		}
	}
	return false
}

// Guarded mode is opt-in. Until legacy path-based features are converted, do
// not mix guarded and ambient roots (including aliases), enable feed scans or
// rclone sources. State/config/plugin directories must remain separate.
func validateVolumeGuardConfig(cfg Config, cfgPath string) error {
	if !guardedRootsPresent(cfg.Roots) {
		return nil
	}
	if cfg.Feeds.Enabled || strings.TrimSpace(cfg.RcloneSourceRoot) != "" {
		return errors.New("guarded roots require feeds and rclone source to be disabled")
	}
	names := map[string]bool{}
	uuids := map[string]bool{}
	overlap := func(a, b string) bool { return pathWithin(a, b) || pathWithin(b, a) }
	for i, r := range cfg.Roots {
		if r.VolumeGuard == nil || r.VolumeGuard.Validate() != nil || r.Path != r.VolumeGuard.MountPoint || r.Name == "" || names[r.Name] {
			return errors.New("invalid or mixed guarded roots")
		}
		names[r.Name] = true
		if uuids[r.VolumeGuard.UUID] {
			return errors.New("duplicate guarded filesystem identity")
		}
		uuids[r.VolumeGuard.UUID] = true
		resolved, err := resolvedPath(r.Path)
		if err != nil || resolved != r.Path {
			return errors.New("guarded root path must not use a symlink")
		}
		for _, prev := range cfg.Roots[:i] {
			if overlap(r.Path, prev.Path) {
				return errors.New("overlapping guarded roots")
			}
		}
		for _, p := range []string{cfg.DataDir, cfgPath, pluginDirForConfig(cfg, cfgPath, cfg.DataDir)} {
			if strings.TrimSpace(p) == "" {
				return errors.New("guarded roots require explicit state and configuration paths")
			}
			abs, err := filepath.Abs(p)
			if err != nil || overlap(r.Path, abs) {
				return errors.New("guarded root overlaps application state")
			}
			resolved, err := resolvedPath(p)
			if err != nil || overlap(r.Path, resolved) {
				return errors.New("guarded root aliases application state")
			}
		}
	}
	return nil
}

// Recheck actual filesystem identity after the volume is pinned. Lexical
// validation cannot see application state exposed via a bind mount elsewhere.
func guardedStateIsolated(cfg Config, cfgPath string, pinned *volumeguard.PinnedRoot) bool {
	if pinned == nil {
		return false
	}
	for _, raw := range []string{cfg.DataDir, cfgPath, pluginDirForConfig(cfg, cfgPath, cfg.DataDir)} {
		absolute, err := filepath.Abs(raw)
		if err != nil || strings.TrimSpace(raw) == "" {
			return false
		}
		for {
			info, err := os.Stat(absolute)
			if err == nil {
				if pinned.SharesFilesystem(info) {
					return false
				}
				break
			}
			if !errors.Is(err, os.ErrNotExist) {
				return false
			}
			next := filepath.Dir(absolute)
			if next == absolute {
				return false
			}
			absolute = next
		}
	}
	return true
}
