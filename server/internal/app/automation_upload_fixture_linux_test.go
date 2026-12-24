//go:build linux && mounvix_receipt_fixture

package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/resumable"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// Unprivileged descriptor fixture: existing tmpfs /dev/shm only, no mount,
// no raw block device, no live data. The outbox remains on actual separate
// local persistent filesystem under t.TempDir. Production UUID proof is not
// simulated as real; the hosted fixture independently covers actual ext4.
func TestUploadAutomationSyntheticDescriptorE2E(t *testing.T) {
	cfg, cfgPath, _ := guardedFixtureConfig(t)
	volume, e := os.MkdirTemp("/dev/shm", "mounvix-r10-fixture-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := os.RemoveAll(volume); e != nil {
			t.Error(e)
		}
	})
	cfg.Roots[0].Path = volume
	cfg.Roots[0].VolumeGuard.MountPoint = volume
	if e = os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	runUploadAutomationE2E(t, cfg, cfgPath, resumable.OpenGuardedReceiptFixture)
}
