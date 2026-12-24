//go:build linux

// Package dedicatedrunner is the opt-in child-side transport, not a host
// isolation provider. A trusted external Linux supervisor must actually
// provision/fence the namespace and exclusively own its side of the socket.
package dedicatedrunner

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/app"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/sys/unix"
)

var ErrUnavailable = errors.New("dedicated lease unavailable")

const packetMax = 4096
const rpcDeadline = 750 * time.Millisecond
const maxLeaseMS = 5000

type Binding struct {
	State   volumeguard.Identity   `json:"state"`
	Content []volumeguard.Identity `json:"content"`
}

func (b Binding) valid() bool {
	if b.State.Validate() != nil || len(b.Content) == 0 || len(b.Content) > 32 {
		return false
	}
	uuids := map[string]bool{b.State.UUID: true}
	paths := map[string]bool{b.State.MountPoint: true}
	for _, i := range b.Content {
		if i.Validate() != nil || uuids[i.UUID] || paths[i.MountPoint] {
			return false
		}
		uuids[i.UUID] = true
		paths[i.MountPoint] = true
	}
	return true
}
func (b Binding) digest() string {
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type wireMessage struct {
	Version   int    `json:"version"`
	Kind      string `json:"kind"`
	Sequence  uint64 `json:"sequence"`
	Challenge string `json:"challenge"`
	Binding   string `json:"binding"`
	OK        bool   `json:"ok"`
	TTLMS     int    `json:"ttl_ms"`
	Uncertain bool   `json:"uncertain"`
}
type wireEnvelope struct {
	Message wireMessage `json:"message"`
	MAC     string      `json:"mac"`
}

func sign(key [32]byte, msg wireMessage) wireEnvelope {
	raw, _ := json.Marshal(msg)
	mac := hmac.New(sha256.New, key[:])
	mac.Write(raw)
	return wireEnvelope{Message: msg, MAC: hex.EncodeToString(mac.Sum(nil))}
}
func verifyEnvelope(key [32]byte, e wireEnvelope) bool {
	return hmac.Equal([]byte(e.MAC), []byte(sign(key, e.Message).MAC))
}

// Strictly reject repeated (including case aliases) object fields anywhere
// in the bounded message before Go's case-insensitive struct decoding.
func strictObjectJSON(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	var scan func(int) bool
	scan = func(depth int) bool {
		if depth > 16 {
			return false
		}
		t, e := d.Token()
		if e != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				// All schema field names are ASCII. Go's JSON decoder
				// also folds Unicode SimpleFold aliases (e.g. long s),
				// so reject non-ASCII before ASCII case duplicate tracking.
				for _, ch := range key {
					if ch > 127 {
						return false
					}
				}
				key = strings.ToLower(key)
				if e != nil || !ok || seen[key] || len(seen) >= 64 {
					return false
				}
				seen[key] = true
				if !scan(depth + 1) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim('}')
		case json.Delim('['):
			for d.More() {
				if !scan(depth + 1) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim(']')
		default:
			if _, delimiter := t.(json.Delim); delimiter {
				return false
			}
			return true
		}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !scan(0) {
		return false
	}
	_, e := d.Token()
	return e == io.EOF
}
func readPacket(c *net.UnixConn) (wireEnvelope, error) {
	var zero wireEnvelope
	var b [packetMax + 1]byte
	// No ancillary receive buffer: Linux discards passed descriptors rather
	// than installing them into the child. MSG_CTRUNC rejects the packet.
	n, on, flags, _, e := c.ReadMsgUnix(b[:], nil)
	if e != nil || n == 0 || n > packetMax || on != 0 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return zero, ErrUnavailable
	}
	if !strictObjectJSON(b[:n]) {
		return zero, ErrUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(b[:n]))
	dec.DisallowUnknownFields()
	var env wireEnvelope
	if e = dec.Decode(&env); e != nil {
		return zero, ErrUnavailable
	}
	if e = dec.Decode(new(any)); e != io.EOF {
		return zero, ErrUnavailable
	}
	return env, nil
}
func writePacket(c *net.UnixConn, e wireEnvelope) error {
	b, err := json.Marshal(e)
	if err != nil || len(b) > packetMax {
		return ErrUnavailable
	}
	n, err := c.Write(b)
	if err != nil || n != len(b) {
		return ErrUnavailable
	}
	return nil
}

// LeaseClient authenticates an inherited Unix SOCK_SEQPACKET endpoint by
// kernel peer PID/UID and a per-run secret delivered over the inherited
// manifest pipe. It cannot itself establish host/disk isolation.
type LeaseClient struct {
	mu                     sync.Mutex
	conn                   *net.UnixConn
	key                    [32]byte
	binding                string
	sequence               uint64
	expiry                 time.Time
	active, failed, closed bool
	closeErr               error
}

var _ app.DedicatedRuntimeAuthority = (*LeaseClient)(nil)
var _ app.DedicatedRuntimeLease = (*LeaseClient)(nil)

// NewLeaseClient requires a root-owned supervisor peer. It never dials a
// path or trusts an environment variable or an unverified endpoint.
func NewLeaseClient(f *os.File, pid int32, key [32]byte, b Binding) (*LeaseClient, error) {
	return newLeaseClient(f, pid, 0, key, b)
}
func newLeaseClient(f *os.File, pid int32, uid uint32, key [32]byte, b Binding) (*LeaseClient, error) {
	if f == nil || pid <= 1 || key == ([32]byte{}) || !b.valid() {
		return nil, ErrUnavailable
	}
	c, e := net.FileConn(f)
	if e != nil {
		return nil, ErrUnavailable
	}
	u, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, ErrUnavailable
	}
	raw, e := u.SyscallConn()
	if e != nil {
		_ = u.Close()
		return nil, ErrUnavailable
	}
	verified := false
	e = raw.Control(func(fd uintptr) {
		kind, ke := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		peer, pe := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		verified = ke == nil && kind == unix.SOCK_SEQPACKET && pe == nil && peer.Pid == pid && peer.Uid == uid
	})
	if e != nil || !verified {
		_ = u.Close()
		return nil, ErrUnavailable
	}
	return &LeaseClient{conn: u, key: key, binding: b.digest()}, nil
}
func (c *LeaseClient) rpc(kind string, uncertain bool) error {
	if c.failed || c.closed || c.sequence == ^uint64(0) {
		return ErrUnavailable
	}
	c.sequence++
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		c.failed = true
		return ErrUnavailable
	}
	msg := wireMessage{Version: 1, Kind: kind, Sequence: c.sequence, Challenge: hex.EncodeToString(nonce[:]), Binding: c.binding, Uncertain: uncertain}
	started := time.Now()
	if e := c.conn.SetDeadline(started.Add(rpcDeadline)); e != nil {
		c.failed = true
		return ErrUnavailable
	}
	if e := writePacket(c.conn, sign(c.key, msg)); e != nil {
		c.failed = true
		return ErrUnavailable
	}
	response, e := readPacket(c.conn)
	r := response.Message
	if e != nil || !verifyEnvelope(c.key, response) || r.Version != 1 || r.Kind != kind+"_ack" || r.Sequence != msg.Sequence || r.Challenge != msg.Challenge || r.Binding != msg.Binding || !r.OK || r.Uncertain != uncertain {
		c.failed = true
		return ErrUnavailable
	}
	if (kind == "verify" || kind == "drain") && !time.Now().Before(c.expiry) {
		c.failed = true
		return ErrUnavailable
	}
	if kind == "drain" {
		if r.TTLMS != 0 {
			c.failed = true
			return ErrUnavailable
		}
		return nil
	}
	if r.TTLMS < 2000 || r.TTLMS > maxLeaseMS {
		c.failed = true
		return ErrUnavailable
	}
	expiry := started.Add(time.Duration(r.TTLMS) * time.Millisecond)
	if !time.Now().Before(expiry) {
		c.failed = true
		return ErrUnavailable
	}
	c.expiry = expiry
	return nil
}
func (c *LeaseClient) AcquireDedicatedRuntime(state volumeguard.Identity, content []volumeguard.Identity) (app.DedicatedRuntimeLease, error) {
	if c == nil {
		return nil, ErrUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	b := Binding{State: state, Content: content}
	if c.active || c.failed || c.closed || !b.valid() || b.digest() != c.binding {
		return nil, ErrUnavailable
	}
	if e := c.rpc("acquire", false); e != nil {
		return nil, e
	}
	c.active = true
	return c, nil
}
func (c *LeaseClient) VerifyDedicatedRuntime(state volumeguard.Identity, content []volumeguard.Identity) error {
	if c == nil {
		return ErrUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	b := Binding{State: state, Content: content}
	if !c.active || c.failed || c.closed || !b.valid() || b.digest() != c.binding || !time.Now().Before(c.expiry) {
		c.failed = true
		return ErrUnavailable
	}
	return c.rpc("verify", false)
}
func (c *LeaseClient) CloseAfterDrain(uncertain error) error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return c.closeErr
	}
	var e error
	if !c.active || c.failed || !time.Now().Before(c.expiry) {
		e = ErrUnavailable
	} else {
		e = c.rpc("drain", uncertain != nil)
	}
	c.closed = true
	c.active = false
	if uncertain != nil && e == nil {
		e = ErrUnavailable
	}
	c.closeErr = errors.Join(e, c.conn.Close())
	return c.closeErr
}

// Abort closes the transport without asserting drain. The supervisor must
// independently fence/reconcile a disconnected or uncertain child.
func (c *LeaseClient) Abort() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		c.failed = true
		c.closeErr = errors.Join(ErrUnavailable, c.conn.Close())
	}
}
