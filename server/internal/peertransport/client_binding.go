package peertransport

import "github.com/tommilevs/Mounvix/server/internal/peerpair"

// MatchesPeers verifies exact immutable local/remote peer identities without
// exposing certificate material or private key. Client still needs actual
// CheckClientConn on the established direct mutual TLS socket.
func (p *Pair) MatchesPeers(local, remote peerpair.Peer) bool {
	return p != nil && p.local.Peer == local && p.remote.Peer == remote
}
