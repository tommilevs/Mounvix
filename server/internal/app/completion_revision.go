package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

func localRootRevision(r Root) string {
	// Bind current exact root policy, including path/volume marker, but never
	// persist or return the raw path or serialized configuration.
	b, e := json.Marshal(r)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
