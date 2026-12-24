package app

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

var ErrGuardedStartupPhysicalUnavailable = errors.New("guarded startup unavailable: volume or private state identity not verified")
var ErrGuardedStartupAuthorityUnavailable = errors.New("guarded startup unavailable: dedicated lifetime state namespace authority is not configured")

const maxGuardedConfigBytes = 1 << 20

// LoadExistingGuardedConfig is an explicit no-bootstrap path for a guarded
// launch. Missing/malformed/non-guarded configuration never generates the
// default ambient-root configuration or creates state in a fallback mount.
func LoadExistingGuardedConfig(path string) (Config, string, error) {
	cfg := DefaultConfig()
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return cfg, path, errors.New("guarded launch requires an existing absolute configuration path")
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return cfg, path, errors.New("guarded configuration unavailable")
	}
	before, e := os.Lstat(path)
	if e != nil || !before.Mode().IsRegular() || before.Size() > maxGuardedConfigBytes {
		return cfg, path, errors.New("guarded configuration unavailable")
	}
	f, e := os.Open(path)
	if e != nil {
		return cfg, path, errors.New("guarded configuration unavailable")
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(before, opened) {
		return cfg, path, errors.New("guarded configuration changed")
	}
	b, e := io.ReadAll(io.LimitReader(f, maxGuardedConfigBytes+1))
	after, se := f.Stat()
	if e != nil || se != nil || len(b) > maxGuardedConfigBytes || int64(len(b)) != before.Size() || !volumeguard.SameProofMetadata(before, after) {
		return cfg, path, errors.New("guarded configuration changed or unavailable")
	}
	if e := json.Unmarshal(b, &cfg); e != nil || !guardedRootsPresent(cfg.Roots) {
		return cfg, path, errors.New("guarded configuration required")
	}
	if cfg.Port == 0 {
		cfg.Port = 48100
	}
	if cfg.Lang == "" {
		cfg.Lang = "ru"
	}
	return cfg, path, nil
}

func guardedStartupStateTargets(cfg Config, cfgPath string) ([]volumeguard.PrivateStatePath, error) {
	targets := make([]volumeguard.PrivateStatePath, 0, 64)
	add := func(raw string, dir, required, tree bool) error {
		if raw == "" {
			return ErrGuardedStartupPhysicalUnavailable
		}
		name, e := filepath.Abs(raw)
		if e != nil {
			return ErrGuardedStartupPhysicalUnavailable
		}
		targets = append(targets, volumeguard.PrivateStatePath{Path: name, Directory: dir, Required: required, PrivateTree: tree})
		return nil
	}
	for _, raw := range []string{cfg.DataDir, pluginDirForConfig(cfg, cfgPath, cfg.DataDir), filepath.Join(cfg.DataDir, "plugins")} {
		if e := add(raw, true, false, true); e != nil {
			return nil, e
		}
	}
	if e := add(filepath.Dir(cfgPath), true, true, false); e != nil {
		return nil, e
	}
	if e := add(cfgPath, false, true, false); e != nil {
		return nil, e
	}
	if e := add(cfgPath+".tmp", false, false, false); e != nil {
		return nil, e
	}
	// Explicit fixed state files and their atomic staging siblings. Guarded
	// mode pauses legacy backups/plugins but private histories must not alias
	// the data volume. Inspect existing private trees as a separate bounded
	// metadata pass; future new names require a lifetime namespace authority.
	for _, name := range []string{
		"users.json", "shares.json", "registrations.json", "plugins-state.json",
		"plugin-audit.json", "plugin-notifications.json", "feeds.json",
		"http-history-rollup.json", "host-metrics-rollup.json", "host-io-rollup.json",
		"host-capacity-rollup.json", "backup-jobs.json", "backup-reports.json",
		"plugin-jobs.json", "plugin-hook-events.json", adminBootstrapPasswordFile, "audit.jsonl",
	} {
		for _, leaf := range []string{name, name + ".tmp"} {
			if e := add(filepath.Join(cfg.DataDir, leaf), false, false, false); e != nil {
				return nil, e
			}
		}
	}
	return targets, nil
}

// Verify a bounded read-only physical snapshot before *any* application
// state initialization. A successful snapshot is deliberately insufficient
// to start an ambient-path state engine: a genuine lifetime namespace
// authority is still required and is not implemented/installed here.
func verifyGuardedStartupPhysical(cfg Config, cfgPath string) error {
	if !guardedRootsPresent(cfg.Roots) || len(cfg.Roots) > 32 || validateVolumeGuardConfig(cfg, cfgPath) != nil {
		return ErrGuardedStartupPhysicalUnavailable
	}
	targets, e := guardedStartupStateTargets(cfg, cfgPath)
	if e != nil {
		return ErrGuardedStartupPhysicalUnavailable
	}
	guards := make([]*volumeguard.PinnedRoot, 0, len(cfg.Roots))
	defer func() {
		for _, p := range guards {
			_ = p.Close()
		}
	}()
	for _, root := range cfg.Roots {
		pin, e := volumeguard.Open(*root.VolumeGuard)
		if e != nil || pin == nil {
			return ErrGuardedStartupPhysicalUnavailable
		}
		info, e := pin.Stat("")
		if e != nil {
			pin.Close()
			return ErrGuardedStartupPhysicalUnavailable
		}
		for _, prior := range guards {
			if prior.SharesFilesystem(info) {
				pin.Close()
				return ErrGuardedStartupPhysicalUnavailable
			}
		}
		guards = append(guards, pin)
	}
	if e := volumeguard.CheckPrivateStatePaths(guards, targets); e != nil {
		return ErrGuardedStartupPhysicalUnavailable
	}
	for i, p := range guards {
		if p.VerifyCurrentMount(*cfg.Roots[i].VolumeGuard) != nil {
			return ErrGuardedStartupPhysicalUnavailable
		}
	}
	return nil
}
