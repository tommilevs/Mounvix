//go:build linux

package dedicatedrunner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/app"
	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/sys/unix"
)

// Mirror the existing app/guarded_real_mount_linux_test.go hosted-only
// safety gate and fresh regular-image/loop ownership checks. Test helpers
// remain in test compilation only; no local privilege command is authorized.
func requireDedicatedHostedMount(t *testing.T) {
	t.Helper()
	if os.Getenv("MOUNVIX_MOUNT_FIXTURE") != "1" {
		t.Skip("disposable block mount fixture is opt-in in hosted CI")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Geteuid() != 0 {
		t.Fatal("requires disposable GitHub-hosted private mount runner")
	}
	self, e := os.Readlink("/proc/self/ns/mnt")
	if e != nil {
		t.Fatal(e)
	}
	init, e := os.Readlink("/proc/1/ns/mnt")
	if e != nil || self == init {
		t.Fatal("requires separate private mount namespace")
	}
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if e != nil || len(b) == 0 || len(b) > 4<<20 {
		t.Fatal("mountinfo unavailable or oversized")
	}
	records := 0
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			t.Fatal("malformed mountinfo")
		}
		id, e1 := strconv.ParseUint(fields[0], 10, 64)
		_, e2 := strconv.ParseUint(fields[1], 10, 64)
		major, minor, ok := strings.Cut(fields[2], ":")
		_, e3 := strconv.ParseUint(major, 10, 32)
		_, e4 := strconv.ParseUint(minor, 10, 32)
		if e1 != nil || id == 0 || e2 != nil || !ok || e3 != nil || e4 != nil || !strings.HasPrefix(fields[3], "/") || !strings.HasPrefix(fields[4], "/") {
			t.Fatal("malformed mountinfo identity")
		}
		sep := 6
		for sep < len(fields) && fields[sep] != "-" {
			sep++
		}
		if sep+3 >= len(fields) {
			t.Fatal("mountinfo separator missing")
		}
		for _, field := range fields[6:sep] {
			if strings.HasPrefix(field, "shared:") || strings.HasPrefix(field, "master:") || strings.HasPrefix(field, "propagate_from:") {
				t.Fatal("namespace contains nonprivate mount propagation")
			}
		}
		records++
	}
	if records == 0 {
		t.Fatal("empty mountinfo")
	}
}
func dedicatedMountCmd(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, e := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s failed: %w", args[0], e)
	}
	return strings.TrimSpace(string(b)), nil
}
func mustDedicatedMountCmd(t *testing.T, args ...string) string {
	t.Helper()
	out, e := dedicatedMountCmd(args...)
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func fixtureUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		t.Fatal(e)
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var dedicatedLoopName = regexp.MustCompile("^/dev/loop[0-9]+$")

// Each artifact is under a fresh private directory without testing.TempDir
// recursive cleanup. Any uncertain operation retains disposable evidence;
// never traverse a possibly still-mounted filesystem.
type dedicatedVolumeFixture struct {
	root, image, target, loop                string
	rootInfo, imageInfo, targetInfo          os.FileInfo
	allocationAttempted, allocationConfirmed bool
}

func fixtureSamePath(p string, expected os.FileInfo, dir bool) bool {
	if expected == nil {
		return false
	}
	info, e := os.Lstat(p)
	if e != nil || !os.SameFile(info, expected) {
		return false
	}
	if dir {
		return info.IsDir() && info.Mode()&os.ModeSymlink == 0
	}
	return info.Mode().IsRegular()
}

var fixtureMountEscape = strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\")

type fixtureMountState struct {
	targetCount, loopCount int
	exact                  bool
}

// Observe exact target and every mount of the loop in this private
// namespace; stacked/child/aliased mounts are uncertainty, not absence.
func inspectFixtureMount(target, loop string) (fixtureMountState, error) {
	var result fixtureMountState
	f, e := os.Open("/proc/self/mountinfo")
	if e != nil {
		return result, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if e != nil || len(raw) > 4<<20 {
		return result, fmt.Errorf("mountinfo unavailable")
	}
	var dev string
	if loop != "" {
		info, e := os.Stat(loop)
		if e != nil || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice != 0 {
			return result, fmt.Errorf("fixture loop unavailable")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return result, fmt.Errorf("fixture block identity unavailable")
		}
		dev = fmt.Sprintf("%d:%d", unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev)))
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return result, fmt.Errorf("invalid mountinfo")
		}
		sep := 6
		for sep < len(fields) && fields[sep] != "-" {
			sep++
		}
		if sep+3 >= len(fields) {
			return result, fmt.Errorf("invalid mountinfo record")
		}
		point := fixtureMountEscape.Replace(fields[4])
		src := fixtureMountEscape.Replace(fields[sep+2])
		if strings.HasPrefix(point, target+"/") {
			return result, fmt.Errorf("unexpected child mount")
		}
		if loop != "" && (src == loop || fields[2] == dev) {
			result.loopCount++
		}
		if point != target {
			continue
		}
		result.targetCount++
		if src == loop && loop != "" && fields[2] == dev && fields[3] == "/" && fields[sep+1] == "ext4" {
			result.exact = true
		}
	}
	if result.targetCount > 1 {
		return result, fmt.Errorf("stacked fixture target")
	}
	return result, nil
}
func (v *dedicatedVolumeFixture) ownsLoop() bool {
	if !v.allocationConfirmed || !dedicatedLoopName.MatchString(v.loop) || !fixtureSamePath(v.image, v.imageInfo, false) {
		return false
	}
	current, e := dedicatedMountCmd("losetup", "-j", v.image)
	if e != nil || !strings.HasPrefix(current, v.loop+": ") || strings.Contains(current, "\n") {
		return false
	}
	backing, e := dedicatedMountCmd("losetup", "--list", "--noheadings", "--raw", "--output", "BACK-FILE", v.loop)
	return e == nil && backing == v.image
}
func (v *dedicatedVolumeFixture) cleanup(t *testing.T) {
	t.Helper()
	retain := func() { t.Error("fixture cleanup uncertain; retained exact disposable artifacts") }
	if !fixtureSamePath(v.root, v.rootInfo, true) {
		retain()
		return
	}
	if v.allocationAttempted && !v.allocationConfirmed {
		retain()
		return
	}
	if v.targetInfo != nil {
		if v.allocationConfirmed && !v.ownsLoop() {
			retain()
			return
		}
		state, e := inspectFixtureMount(v.target, v.loop)
		if e != nil {
			retain()
			return
		}
		if state.targetCount > 0 {
			if !v.ownsLoop() || !state.exact || state.targetCount != 1 || state.loopCount != 1 {
				retain()
				return
			}
			if _, e = dedicatedMountCmd("umount", "--no-mtab", v.target); e != nil {
				retain()
				return
			}
		}
		state, e = inspectFixtureMount(v.target, v.loop)
		if e != nil || state.targetCount != 0 || state.loopCount != 0 || !fixtureSamePath(v.target, v.targetInfo, true) {
			retain()
			return
		}
	}
	if v.allocationConfirmed {
		if !v.ownsLoop() {
			retain()
			return
		}
		if _, e := dedicatedMountCmd("losetup", "-d", v.loop); e != nil {
			retain()
			return
		}
		current, e := dedicatedMountCmd("losetup", "-j", v.image)
		if e != nil || current != "" {
			retain()
			return
		}
	}
	if v.targetInfo != nil {
		if !fixtureSamePath(v.target, v.targetInfo, true) || os.Remove(v.target) != nil {
			retain()
			return
		}
	}
	if v.imageInfo != nil {
		if !fixtureSamePath(v.image, v.imageInfo, false) || os.Remove(v.image) != nil {
			retain()
			return
		}
	}
	// Nonrecursive removal only: unexpected files leave the root intact.
	if os.Remove(v.root) != nil {
		retain()
	}
}
func newDedicatedVolumeFixture(t *testing.T, uuid string) *dedicatedVolumeFixture {
	t.Helper()
	root, e := os.MkdirTemp("", "mounvix-dedicated-hosted-")
	if e != nil {
		t.Fatal(e)
	}
	v := &dedicatedVolumeFixture{root: root, image: filepath.Join(root, "disposable.ext4"), target: filepath.Join(root, "mount")}
	// Register before creating image, allocating loop or attempting mount.
	t.Cleanup(func() { v.cleanup(t) })
	resolved, e := filepath.EvalSymlinks(root)
	if e != nil || resolved != root || !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, " \t\r\n\\") {
		t.Fatal("unsafe fixture root")
	}
	v.rootInfo, e = os.Lstat(root)
	if e != nil || !fixtureSamePath(root, v.rootInfo, true) {
		t.Fatal("private fixture directory unavailable")
	}
	if e = os.Mkdir(v.target, 0700); e != nil {
		t.Fatal(e)
	}
	v.targetInfo, e = os.Lstat(v.target)
	if e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(v.image, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	v.imageInfo, e = f.Stat()
	if e != nil || !v.imageInfo.Mode().IsRegular() {
		f.Close()
		t.Fatal("fixture image not regular")
	}
	if e = f.Truncate(32 << 20); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if !fixtureSamePath(v.image, v.imageInfo, false) {
		t.Fatal("fixture image replaced")
	}
	mustDedicatedMountCmd(t, "mkfs.ext4", "-F", "-q", "-U", uuid, v.image)
	v.allocationAttempted = true
	loop, e := dedicatedMountCmd("losetup", "--find", "--show", "--nooverlap", v.image)
	if e != nil || !dedicatedLoopName.MatchString(loop) {
		t.Fatal("fixture loop allocation uncertain")
	}
	v.loop = loop
	v.allocationConfirmed = true
	if !v.ownsLoop() {
		v.allocationConfirmed = false
		t.Fatal("allocated loop backing image mismatch")
	}
	state, e := inspectFixtureMount(v.target, v.loop)
	if e != nil || state.targetCount != 0 || state.loopCount != 0 {
		t.Fatal("fixture already mounted")
	}
	mustDedicatedMountCmd(t, "mount", "--no-mtab", "-t", "ext4", "-o", "nosuid,nodev,noexec", "--source", v.loop, "--target", v.target)
	state, e = inspectFixtureMount(v.target, v.loop)
	if e != nil || !state.exact || state.targetCount != 1 || state.loopCount != 1 {
		t.Fatal("fixture mount identity unavailable")
	}
	return v
}
func fixtureReadOnly(path string) bool {
	var st unix.Statfs_t
	return unix.Statfs(path, &st) == nil && st.Flags&unix.ST_RDONLY != 0
}
func writeFixture(t *testing.T, path string, b []byte) {
	t.Helper()
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
}
func fixtureJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func fixtureCertificate(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, e := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	k, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), pool
}

func TestDedicatedHostedRunnerChild(t *testing.T) {
	if os.Getenv("MOUNVIX_DEDICATED_CHILD") != "1" {
		t.Skip("hosted runner child only")
	}
	requireDedicatedHostedMount(t)
	m, e := OpenManifestPipeFD(3)
	if e != nil {
		t.Fatal("manifest pipe unavailable")
	}
	l := os.NewFile(4, "lease")
	s := os.NewFile(5, "listener")
	if l == nil || s == nil {
		t.Fatal("inherited child descriptors unavailable")
	}
	defer m.Close()
	defer l.Close()
	defer s.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer cancel()
	if ServeInherited(ctx, m, l, s) != nil {
		t.Fatal("dedicated child unavailable")
	}
}

// This actual block-mount + inherited child fixture is hosted-only and
// root inside a disposable private namespace. The synthetic supervisor
// validates exact live mount evidence but does NOT claim real production
// process/UID/device/VM isolation. No user/ambient volume is touched.
func TestDedicatedHostedRunnerRealMount(t *testing.T) {
	requireDedicatedHostedMount(t)
	marker := strings.Repeat("a", 32)
	stateUUID, contentUUID := fixtureUUID(t), fixtureUUID(t)
	stateDisk := newDedicatedVolumeFixture(t, stateUUID)
	contentDisk := newDedicatedVolumeFixture(t, contentUUID)
	sid := volumeguard.Identity{MountPoint: stateDisk.target, UUID: stateUUID, Marker: marker}
	cid := volumeguard.Identity{MountPoint: contentDisk.target, UUID: contentUUID, Marker: strings.Repeat("b", 32)}
	stateLoop, contentLoop := stateDisk.loop, contentDisk.loop
	if stateLoop == contentLoop {
		t.Fatal("fixture loops not distinct")
	}
	if e := os.Chmod(sid.MountPoint, 0700); e != nil {
		t.Fatal(e)
	}
	writeFixture(t, filepath.Join(sid.MountPoint, volumeguard.MarkerName), []byte(sid.Marker))
	writeFixture(t, filepath.Join(cid.MountPoint, volumeguard.MarkerName), []byte(cid.Marker))
	const payload = "dedicated hosted readonly fixture"
	writeFixture(t, filepath.Join(cid.MountPoint, "file.txt"), []byte(payload))
	cfg := app.DefaultConfig()
	cfg.DataDir = sid.MountPoint
	cfg.Roots = []app.Root{{Name: "content", Path: cid.MountPoint, ReadOnly: true, VolumeGuard: &cid}}
	cfg.Feeds.Enabled = false
	hash, e := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	token := strings.Repeat("c", 32)
	now := time.Now()
	originals := map[string][]byte{
		"config.json": fixtureJSON(t, cfg),
		"users.json":  fixtureJSON(t, []app.User{{Name: "admin", Role: "admin", PassHash: string(hash)}}),
		"shares.json": fixtureJSON(t, []share.Share{{Token: token, Root: "content", Path: "file.txt", CreatedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour), PasswordHash: string(hash)}}),
	}
	for name, b := range originals {
		writeFixture(t, filepath.Join(sid.MountPoint, name), b)
	}
	for _, disk := range []*dedicatedVolumeFixture{stateDisk, contentDisk} {
		before, e := inspectFixtureMount(disk.target, disk.loop)
		if e != nil || !disk.ownsLoop() || !before.exact || before.targetCount != 1 || before.loopCount != 1 {
			t.Fatal("fixture remount ownership unavailable")
		}
		mustDedicatedMountCmd(t, "mount", "--no-mtab", "-o", "remount,ro,nosuid,nodev,noexec", "--source", disk.loop, "--target", disk.target)
		after, e := inspectFixtureMount(disk.target, disk.loop)
		if e != nil || !disk.ownsLoop() || !after.exact || after.targetCount != 1 || after.loopCount != 1 || !fixtureReadOnly(disk.target) {
			t.Fatal("fixture remount not verified read-only")
		}
	}
	ns, e := volumeguard.OpenStateNamespace(sid, []volumeguard.Identity{cid})
	if e != nil {
		t.Fatal("actual state volume unavailable")
	}
	if e = ns.Close(); e != nil {
		t.Fatal("state descriptor close failed")
	}
	binding := Binding{State: sid, Content: []volumeguard.Identity{cid}}
	// Hold exact verified mount instances for all synthetic supervisor checks.
	sp, e := volumeguard.Open(sid)
	if e != nil {
		t.Fatal(e)
	}
	defer sp.Close()
	cp, e := volumeguard.Open(cid)
	if e != nil {
		t.Fatal(e)
	}
	defer cp.Close()
	stateID, e := sp.VerifiedMountInstance()
	if e != nil {
		t.Fatal(e)
	}
	contentID, e := cp.VerifiedMountInstance()
	if e != nil {
		t.Fatal(e)
	}
	verify := func() bool {
		a, e := sp.VerifiedMountInstance()
		b, e2 := cp.VerifiedMountInstance()
		return e == nil && e2 == nil && a == stateID && b == contentID && sp.VerifyCurrentMount(sid) == nil && cp.VerifyCurrentMount(cid) == nil && fixtureReadOnly(sid.MountPoint) && fixtureReadOnly(cid.MountPoint)
	}
	cert, priv, pool := fixtureCertificate(t)
	for _, mode := range []string{"normal-drain", "disconnect", "no-renew"} {
		t.Run(mode, func(t *testing.T) {
			exerciseDedicatedHostedChild(t, binding, verify, cert, priv, pool, token, payload, mode)
		})
	}
	for name, b := range originals {
		got, e := os.ReadFile(filepath.Join(sid.MountPoint, name))
		if e != nil || string(got) != string(b) {
			t.Fatal("state fixture changed")
		}
	}
	got, e := os.ReadFile(filepath.Join(cid.MountPoint, "file.txt"))
	if e != nil || string(got) != payload {
		t.Fatal("content fixture changed")
	}
}

func exerciseDedicatedHostedChild(t *testing.T, b Binding, verify func() bool, cert, priv []byte, pool *x509.CertPool, token, payload, mode string) {
	t.Helper()
	f, peer := socketFixture(t)
	defer peer.Close()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := listener.Addr().String()
	lf, e := listener.(*net.TCPListener).File()
	_ = listener.Close()
	if e != nil {
		t.Fatal(e)
	}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	defer lf.Close()
	defer r.Close()
	defer w.Close()
	var key [32]byte
	if _, e = rand.Read(key[:]); e != nil {
		t.Fatal(e)
	}
	manifest := fixtureJSON(t, Manifest{Version: 1, Binding: b, SupervisorPID: int32(os.Getpid()), LeaseKey: hex.EncodeToString(key[:]), TLSCertificate: cert, TLSPrivateKey: priv})
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDedicatedHostedRunnerChild$", "-test.timeout=35s")
	child.Env = append(os.Environ(), "MOUNVIX_DEDICATED_CHILD=1")
	child.ExtraFiles = []*os.File{r, f, lf}
	child.Stdout = io.Discard
	child.Stderr = io.Discard
	if e = child.Start(); e != nil {
		t.Fatal(e)
	}
	finished := make(chan error, 1)
	go func() { finished <- child.Wait() }()
	waited := false
	defer func() {
		if !waited {
			cancel()
			<-finished
		}
	}()
	_ = r.Close()
	_ = f.Close()
	_ = lf.Close()
	if _, e = w.Write(manifest); e != nil {
		t.Fatal("manifest write failed")
	}
	_ = w.Close()
	parentNS, e := os.Readlink("/proc/self/ns/mnt")
	childNS, e2 := os.Readlink(fmt.Sprintf("/proc/%d/ns/mnt", child.Process.Pid))
	if e != nil || e2 != nil || parentNS != childNS {
		t.Fatal("child mount namespace mismatch")
	}
	var revoke atomic.Bool
	drain := make(chan bool, 1)
	supervisor := make(chan struct{})
	go func() {
		defer close(supervisor)
		defer peer.Close()
		active := false
		for seq := uint64(1); ; seq++ {
			_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
			env, e := readPacket(peer)
			if e != nil {
				return
			}
			m := env.Message
			if !verifyEnvelope(key, env) || m.Binding != b.digest() || m.Sequence != seq || m.Challenge == "" || !verify() {
				return
			}
			if revoke.Load() {
				if mode == "no-renew" {
					select {
					case <-time.After(4 * time.Second):
					case <-ctx.Done():
					}
				}
				return
			}
			if m.Kind == "acquire" && !active {
				active = true
			} else if !active || m.Kind != "verify" && m.Kind != "drain" {
				return
			}
			reply := m
			reply.Kind = m.Kind + "_ack"
			reply.OK = true
			reply.TTLMS = 3000
			if m.Kind == "drain" {
				reply.TTLMS = 0
			}
			if writePacket(peer, sign(key, reply)) != nil {
				return
			}
			if m.Kind == "drain" {
				drain <- !m.Uncertain
				return
			}
		}
	}()
	defer func() { _ = peer.Close(); <-supervisor }()
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	base := "https://" + address
	request := func(method, path, body string, c *http.Cookie) (*http.Response, []byte, error) {
		q, e := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if e != nil {
			return nil, nil, e
		}
		q.Header.Set("Origin", base)
		q.Header.Set("Content-Type", "application/json")
		if c != nil {
			q.AddCookie(c)
		}
		resp, e := client.Do(q)
		if e != nil {
			return nil, nil, e
		}
		defer resp.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(resp.Body, 4097))
		return resp, raw, e
	}
	healthy := false
	deadline := time.Now().Add(18 * time.Second)
	for time.Now().Before(deadline) {
		resp, _, e := request("GET", "/health", "", nil)
		if e == nil && resp.StatusCode == 200 {
			healthy = true
			break
		}
		select {
		case <-finished:
			waited = true
			t.Fatal("child exited during startup")
		case <-ctx.Done():
			t.Fatal("child startup timed out")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !healthy {
		t.Fatal("actual dedicated child health unavailable")
	}
	resp, _, e := request("POST", "/session/login", `{"Name":"admin","Password":"fixture-password"}`, nil)
	if e != nil || resp.StatusCode != 204 || len(resp.Cookies()) != 1 {
		t.Fatal("actual TLS login failed")
	}
	resp, _, e = request("GET", "/session?root=content", "", resp.Cookies()[0])
	if e != nil || resp.StatusCode != 200 {
		t.Fatal("current user ACL failed")
	}
	resp, _, e = request("POST", "/share/unlock", `{"Token":"`+token+`","Password":"fixture-password"}`, nil)
	if e != nil || resp.StatusCode != 204 || len(resp.Cookies()) != 1 {
		t.Fatal("share unlock failed")
	}
	cookie := resp.Cookies()[0]
	resp, body, e := request("GET", "/s/"+token, "", cookie)
	if e != nil || resp.StatusCode != 200 || string(body) != payload || resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatal("actual pinned file attachment failed")
	}
	resp, body, e = request("HEAD", "/s/"+token, "", cookie)
	if e != nil || resp.StatusCode != 200 || len(body) != 0 {
		t.Fatal("actual pinned HEAD failed")
	}
	resp, _, e = request("POST", "/s/"+token, "{}", cookie)
	if e != nil || resp.StatusCode != 405 {
		t.Fatal("write route enabled")
	}
	if mode == "normal-drain" {
		if e = child.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
	} else if mode == "disconnect" {
		_ = peer.Close()
	} else {
		revoke.Store(true)
	}
	select {
	case e = <-finished:
		waited = true
	case <-time.After(12 * time.Second):
		t.Fatal("child failed to stop after drain/loss")
	}
	if mode == "normal-drain" {
		if e != nil {
			t.Fatal("normal child drain failed")
		}
		select {
		case clean := <-drain:
			if !clean {
				t.Fatal("normal drain uncertain")
			}
		case <-time.After(time.Second):
			t.Fatal("normal drain missing acknowledgement")
		}
	} else {
		if e == nil {
			t.Fatal("authority loss falsely clean")
		}
		select {
		case <-drain:
			t.Fatal("lost authority falsely acknowledged drain")
		default:
		}
		resp, body, e = request("GET", "/s/"+token, "", cookie)
		if e == nil && resp.StatusCode == 200 || len(body) > 0 && strings.Contains(string(body), payload) {
			t.Fatal("data available after authority loss")
		}
	}
}
