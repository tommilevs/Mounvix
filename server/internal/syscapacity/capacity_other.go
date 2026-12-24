//go:build !linux

package syscapacity

import "context"

// Do not infer platform capacity from arbitrary paths or network shares.
func readPlatform(context.Context) Snapshot { return Snapshot{} }
