//go:build linux && mounvix_receipt_fixture

package resumable

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// OpenGuardedReceiptFixture is compiled ONLY with explicit test tag. It does
// not establish block UUID identity; it accepts only a disposable owner-private
// test directory on existing /dev/shm, without mounting anything. Default
// production builds never expose this fixture symbol.
func OpenGuardedReceiptFixture(id volumeguard.Identity, o GuardedOptions) (*GuardedHandler, error) {
	if id.Validate() != nil || filepath.Dir(id.MountPoint) != "/dev/shm" || !strings.HasPrefix(filepath.Base(id.MountPoint), "mounvix-r10-fixture-") {
		return nil, ErrUnavailable
	}
	actual, e := filepath.EvalSymlinks(id.MountPoint)
	if e != nil || actual != id.MountPoint {
		return nil, ErrUnavailable
	}
	info, e := os.Lstat(id.MountPoint)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrUnavailable
	}
	f, e := os.Open(id.MountPoint)
	if e != nil {
		return nil, e
	}
	p, e := volumeguard.PinDirectory(f, id.Marker)
	if e != nil {
		f.Close()
		return nil, e
	}
	return openGuardedPinned(p, id, p.VerifyMarker, o)
}
