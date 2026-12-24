package volumeguard

import (
	"errors"
	"testing"
)

func TestInvalidIdentityFailsClosed(t *testing.T) {
	for _, id := range []Identity{{}, {MountPoint: "/", UUID: "12345678-1234-1234-1234-123456789abc", Marker: "0123456789abcdef0123456789abcdef"}, {MountPoint: "/tmp/../tmp", UUID: "12345678-1234-1234-1234-123456789abc", Marker: "0123456789abcdef0123456789abcdef"}, {MountPoint: "/tmp/test", UUID: "../sda", Marker: "0123456789abcdef0123456789abcdef"}} {
		root, err := Open(id)
		if root != nil || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("invalid identity accepted: %v", err)
		}
	}
}
