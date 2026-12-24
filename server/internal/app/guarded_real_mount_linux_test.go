package app

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// This test is intentionally opt-in and must only be executed by the
// GitHub-hosted CI script in a private mount namespace. Ordinary go test,
// WSL, shared hosts and self-hosted runners never run privileged commands.
func requireHostedMountFixture(t *testing.T) {
	t.Helper()
	if os.Getenv("MOUNVIX_MOUNT_FIXTURE") != "1" {
		t.Skip("disposable block mount fixture is opt-in in hosted CI")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Geteuid() != 0 {
		t.Fatal("mount fixture requires a disposable GitHub-hosted runner")
	}
	self, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/mnt")
	if err != nil || self == init {
		t.Fatal("mount fixture requires a distinct private mount namespace")
	}
	// Fail before allocating anything if the namespace is still shared.
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		for _, field := range fields[6:] {
			if field == "-" {
				break
			}
			if strings.HasPrefix(field, "shared:") {
				t.Fatal("mount fixture namespace contains shared mounts")
			}
		}
	}
}

func mountFixtureCmd(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", args[0], err, b)
	}
	return strings.TrimSpace(string(b)), nil
}

func mustMountFixtureCmd(t *testing.T, args ...string) string {
	t.Helper()
	s, err := mountFixtureCmd(args...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mountFixtureUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var fixtureLoopName = regexp.MustCompile("^/dev/loop[0-9]+$")

// mkfs is only ever applied to a newly-created regular temporary file.
// losetup selects its own unused loop device; the exact backing image must
// match at detachment. Never accepts arbitrary devices from env or config.
func newMountFixtureLoop(t *testing.T, uuid string) string {
	t.Helper()
	return newMountFixtureLoopSized(t, uuid, 32<<20)
}

// Only the explicitly sized R4 fixture may use the larger test image.
// No environment-supplied size or device path is accepted.
func newMountFixtureLoopSized(t *testing.T, uuid string, size int64) string {
	t.Helper()
	requireHostedMountFixture(t)
	if size != 32<<20 && size != 128<<20 {
		t.Fatal("unexpected disposable image size")
	}
	image := filepath.Join(t.TempDir(), "disposable.ext4")
	f, err := os.OpenFile(image, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(image)
	if err != nil || !st.Mode().IsRegular() {
		t.Fatal("fixture image is not a regular file")
	}
	mustMountFixtureCmd(t, "mkfs.ext4", "-F", "-q", "-U", uuid, image)
	loop := mustMountFixtureCmd(t, "losetup", "--find", "--show", "--nooverlap", image)
	if !fixtureLoopName.MatchString(loop) {
		t.Fatalf("unexpected allocated loop device: %q", loop)
	}
	t.Cleanup(func() {
		current, err := mountFixtureCmd("losetup", "-j", image)
		if err != nil {
			t.Error(err)
			return
		}
		if current == "" {
			return // already detached
		}
		if !strings.HasPrefix(current, loop+": ") || strings.Contains(current, "\n") {
			t.Error("refusing to detach an unexpected loop association")
			return
		}
		if _, err = mountFixtureCmd("losetup", "-d", loop); err != nil {
			t.Error(err)
		}
	})
	current := mustMountFixtureCmd(t, "losetup", "-j", image)
	if !strings.HasPrefix(current, loop+": ") || strings.Contains(current, "\n") {
		t.Fatal("allocated loop backing image mismatch")
	}
	return loop
}

// Return an explicit unmount function for this test-owned target only.
// Cleanup is registered after all loop attachments, hence runs before their
// detachment. A lazy detach is used only for the in-flight pinning test.
func mountFixture(t *testing.T, args []string, target string) func(bool) {
	t.Helper()
	mustMountFixtureCmd(t, append(append([]string{"mount", "--no-mtab"}, args...), "--target", target)...)
	active := true
	unmount := func(lazy bool) {
		t.Helper()
		if !active {
			return
		}
		args := []string{"umount", "--no-mtab"}
		if lazy {
			args = append(args, "-l")
		}
		if _, err := mountFixtureCmd(append(args, target)...); err != nil {
			t.Error(err)
			return
		}
		active = false
	}
	t.Cleanup(func() { unmount(true) })
	return unmount
}

func TestGuardedRealMountLifecycle(t *testing.T) {
	requireHostedMountFixture(t)
	cfg, cfgPath, volume := guardedFixtureConfig(t)
	goodUUID, wrongUUID := mountFixtureUUID(t), mountFixtureUUID(t)
	cfg.Roots[0].VolumeGuard.UUID = goodUUID
	identity := *cfg.Roots[0].VolumeGuard
	goodLoop := newMountFixtureLoop(t, goodUUID)
	wrongLoop := newMountFixtureLoop(t, wrongUUID)

	// Hide host udev's UUID mapping in this private namespace only, exercising
	// the router's no-/dev/disk/by-uuid path with a genuine ext4 block device.
	// If the directory exists, also test explicit good/contradictory mappings.
	mappingDir := ""
	if st, err := os.Stat("/dev/disk/by-uuid"); err == nil && st.IsDir() {
		mappingDir = t.TempDir()
		mountFixture(t, []string{"--bind", mappingDir}, "/dev/disk/by-uuid")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	fallback := filepath.Join(volume, "keep.txt")
	if err := os.WriteFile(fallback, []byte("ambient sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	writeMarker := func(value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A copied marker alone must not make an unmounted directory available.
	writeMarker(identity.Marker)
	seedTestAdmin(t, cfg.DataDir)
	a, err := newAdmittedGuardedFixtureApp(t, cfg, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	server := httptest.NewServer(a)
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	request := func(method, name, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+"/dav/share/"+name, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", testAdminPassword)
		req.Header.Set("Depth", "0")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, string(b)
	}
	session := a.store.CreateSession("admin")
	fileRequest := func(session, relative, rangeValue string) (int, string, http.Header) {
		t.Helper()
		q := url.Values{"root": {"share"}, "path": {relative}}
		req, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/file?"+q.Encode(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		if rangeValue != "" {
			req.Header.Set("Range", rangeValue)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body), resp.Header
	}
	var fileShareToken string
	assertUnavailable := func() {
		if fileShareToken != "" {
			res, err := client.Get(server.URL + "/s/" + fileShareToken)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("unmounted guarded share=%d", res.StatusCode)
			}
		}
		if code, _, _ := fileRequest(session, "keep.txt", ""); code != http.StatusServiceUnavailable {
			t.Fatalf("unavailable guarded file stream=%d", code)
		}
		t.Helper()
		for _, tc := range [][3]string{{"PROPFIND", "", ""}, {"GET", "keep.txt", ""}, {"PUT", "fallback-created", "bad"}, {"DELETE", "keep.txt", ""}, {"MKCOL", "fallback-dir", ""}} {
			if s, _ := request(tc[0], tc[1], tc[2]); s != http.StatusServiceUnavailable {
				t.Fatalf("%s %s: got %d, want 503", tc[0], tc[1], s)
			}
		}
	}
	assertFallback := func() {
		t.Helper()
		b, err := os.ReadFile(fallback)
		if err != nil || string(b) != "ambient sentinel" {
			t.Fatal("unmounted fallback sentinel changed")
		}
		entries, err := os.ReadDir(volume)
		if err != nil || len(entries) != 2 {
			t.Fatal("unmounted fallback contains unexpected entries")
		}
	}
	assertUnavailable()
	assertFallback()

	goodUnmount := mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", goodLoop}, volume)
	// Correct device, missing marker; then correct device, wrong marker.
	assertUnavailable()
	writeMarker(strings.Repeat("a", len(identity.Marker)))
	if identity.Marker == strings.Repeat("a", len(identity.Marker)) {
		t.Fatal("fixture marker collision")
	}
	assertUnavailable()
	writeMarker(identity.Marker)
	// Separate actual startup admission fixture: mounted UUID+marker with
	// independent private state passes the read-only physical snapshot, but
	// ordinary production New still refuses absent a real lifetime authority.
	startupCfg := cfg
	startupCfg.DataDir = filepath.Join(t.TempDir(), "not-created")
	startupPath := filepath.Join(t.TempDir(), "existing.json")
	if e := SaveConfig(startupPath, startupCfg); e != nil {
		t.Fatal(e)
	}
	if e := verifyGuardedStartupPhysical(startupCfg, startupPath); e != nil {
		t.Fatalf("physical startup preflight: %v", e)
	}
	if started, e := New(startupCfg, startupPath); !errors.Is(e, ErrGuardedStartupAuthorityUnavailable) {
		if started != nil {
			started.Close()
		}
		t.Fatalf("guarded startup authority missing: %v", e)
	}
	if _, e := os.Stat(startupCfg.DataDir); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("failed authority admission created state")
	}
	// A child bind mount inside an otherwise unrelated private state root
	// aliases the actual guarded filesystem. Reject it before state creation.
	startupCfg.DataDir = t.TempDir()
	nestedState := filepath.Join(startupCfg.DataDir, "nested-state")
	if e := os.Mkdir(nestedState, 0700); e != nil {
		t.Fatal(e)
	}
	if e := SaveConfig(startupPath, startupCfg); e != nil {
		t.Fatal(e)
	}
	unbindState := mountFixture(t, []string{"--bind", volume}, nestedState)
	if e := verifyGuardedStartupPhysical(startupCfg, startupPath); !errors.Is(e, ErrGuardedStartupPhysicalUnavailable) {
		t.Fatalf("nested state mount alias admitted: %v", e)
	}
	if started, e := New(startupCfg, startupPath); !errors.Is(e, ErrGuardedStartupPhysicalUnavailable) {
		if started != nil {
			started.Close()
		}
		t.Fatalf("nested state startup admitted: %v", e)
	}
	unbindState(false)
	if names, e := os.ReadDir(startupCfg.DataDir); e != nil || len(names) != 1 || names[0].Name() != "nested-state" {
		t.Fatal("failed alias admission wrote app state")
	}
	if status, _ := request("PROPFIND", "", ""); status != http.StatusMultiStatus {
		t.Fatalf("mounted PROPFIND=%d, want 207", status)
	}
	// Default guarded DAV remains read-only even with correct device, marker
	// and admin RW ACL. A dedicated test-only typed claim on this disposable
	// mount proves the explicitly admitted write path, not production fencing.
	if status, _ := request("MKCOL", "docs", ""); status != http.StatusServiceUnavailable {
		t.Fatal("default mounted mkdir admitted")
	}
	if status, _ := request("PUT", "default-denied", "bad"); status != http.StatusServiceUnavailable {
		t.Fatal("default mounted PUT admitted")
	}
	lease := &fixtureDAVLease{identity: identity}
	writer, err := a.newGuardedDAVWriter("share", lease)
	if err != nil {
		t.Fatal(err)
	}
	writerServer := httptest.NewServer(writer)
	writerRequest := func(method, name, body string) int {
		req, err := http.NewRequest(method, writerServer.URL+"/dav/share/"+name, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", testAdminPassword)
		resp, err := writerServer.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if status := writerRequest("MKCOL", "docs", ""); status != http.StatusCreated {
		t.Fatalf("claimed MKCOL=%d", status)
	}
	if status := writerRequest("PUT", "docs/a", "disk content"); status != http.StatusCreated {
		t.Fatalf("claimed PUT=%d", status)
	}
	writerServer.Close()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if status, body := request("GET", "docs/a", ""); status != http.StatusOK || body != "disk content" {
		t.Fatalf("mounted GET=%d", status)
	}
	if code, body, header := fileRequest(session, "docs/a", "bytes=0-3"); code != http.StatusPartialContent || body != "disk" || header.Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("guarded range/attachment failed: %d", code)
	}
	if code, _, _ := fileRequest(session, volumeguard.MarkerName, ""); code >= 200 && code < 300 {
		t.Fatal("guarded marker leaked")
	}
	if err := a.store.AddUser("guarded-file-reader", "fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := fileRequest(a.store.CreateSession("guarded-file-reader"), "docs/a", ""); code != http.StatusForbidden {
		t.Fatalf("guarded ACL=%d", code)
	}
	fileShare, err := a.createUserShare("share", "docs/a", "admin", time.Hour, "", false)
	if err != nil {
		t.Fatal(err)
	}
	fileShareToken = fileShare.Token
	folderShare, err := a.createUserShare("share", "docs", "admin", time.Hour, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.createUserShare("share", "docs", "admin", time.Hour, "", true); err == nil {
		t.Fatal("guarded upload share accepted")
	}
	for _, tc := range []struct {
		url      string
		want     int
		contains string
	}{{"/s/" + fileShare.Token, 200, "disk content"}, {"/s/" + folderShare.Token, 200, "?path=a"}, {"/s/" + folderShare.Token + "?path=a", 200, "disk content"}, {"/s/" + folderShare.Token + "?path=../.mounvix-volume-id", 403, ""}} {
		res, err := client.Get(server.URL + tc.url)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != tc.want || !strings.Contains(string(body), tc.contains) {
			t.Fatalf("guarded public share status=%d want %d", res.StatusCode, tc.want)
		}
	}
	// Real handler refuses unbounded depths and COPY before traversal.
	for _, tc := range []struct{ method, depth string }{{"PROPFIND", "infinity"}, {"PROPFIND", ""}, {"COPY", "0"}} {
		req, err := http.NewRequest(tc.method, server.URL+"/dav/share/docs", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", testAdminPassword)
		if tc.depth != "" {
			req.Header.Set("Depth", tc.depth)
		}
		req.Header.Set("Destination", server.URL+"/dav/share/copied-dir")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unbounded %s depth %q accepted: %d", tc.method, tc.depth, resp.StatusCode)
		}
	}

	if mappingDir != "" {
		mapping := filepath.Join(mappingDir, identity.UUID)
		if err := os.Symlink(wrongLoop, mapping); err != nil {
			t.Fatal(err)
		}
		assertUnavailable()
		if err := os.Remove(mapping); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(goodLoop, mapping); err != nil {
			t.Fatal(err)
		}
		if status, _ := request("GET", "docs/a", ""); status != http.StatusOK {
			t.Fatalf("valid UUID mapping GET=%d", status)
		}
		if err := os.Remove(mapping); err != nil {
			t.Fatal(err)
		}
	}
	// Even a same-filesystem bind mount nested below the volume must reject
	// admission. Depth-zero request keeps this regression bounded.
	nested := filepath.Join(volume, "nested")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	admitted, err := volumeguard.Open(identity)
	if err != nil {
		t.Fatal(err)
	}
	defer admitted.Close()
	// Test the pinned path-admission primitive directly, independent of the
	// default-disabled HTTP writer gate.
	// A lexically unrelated application state path can alias the volume
	// through a bind mount; check actual device identity, not prefixes.
	aliasState := t.TempDir()
	aliasUnmount := mountFixture(t, []string{"--bind", filepath.Join(volume, "docs")}, aliasState)
	aliasCfg := cfg
	aliasCfg.PluginDir = aliasState
	if guardedStateIsolated(aliasCfg, cfgPath, admitted) {
		t.Fatal("bind-mounted state alias accepted")
	}
	aliasUnmount(false)
	nestedUnmount := mountFixture(t, []string{"--bind", filepath.Join(volume, "docs")}, nested)
	assertUnavailable()
	// The mount was attached after admission. The pinned parent walk must
	// still reject the same-filesystem bind mount before any mutation.
	if f, err := admitted.OpenFile("nested/canary", os.O_CREATE|os.O_WRONLY, 0600); err == nil {
		f.Close()
		t.Fatal("late bind create accepted")
	}
	if err := admitted.Mkdir("nested/newdir", 0700); err == nil {
		t.Fatal("late bind mkdir accepted")
	}
	if err := admitted.Remove("nested/a"); err == nil {
		t.Fatal("late bind remove accepted")
	}
	if err := admitted.Rename("nested/a", "late-bind-moved"); err == nil {
		t.Fatal("late bind rename accepted")
	}
	if _, err := admitted.Stat("nested/a"); err == nil {
		t.Fatal("late bind stat accepted")
	}
	nestedUnmount(false)
	if err := admitted.Close(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(volume, "docs")); err != nil || len(entries) != 1 || entries[0].Name() != "a" {
		t.Fatal("late bind alias mutation escaped")
	}

	if status, _ := request("GET", "docs/a", ""); status != http.StatusOK {
		t.Fatalf("GET after nested unmount=%d", status)
	}

	// A new request after a real lazy detach must refuse the ambient path;
	// an already pinned operation may finish on the detached volume or fail,
	// but must never create a file in the underlying ordinary directory.
	pin, err := volumeguard.Open(identity)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.Close()
	// Preserve the lower-level descriptor anchoring regression even though the
	// production DAV writer gate now additionally rejects detached instances.
	goodUnmount(true)
	f, err := pin.OpenFile("detached-canary", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err == nil {
		_, writeErr := f.Write([]byte("pinned only"))
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal("in-flight pinned write failed after open")
		}
	}
	assertUnavailable()
	assertFallback()
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	wrongUnmount := mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", wrongLoop}, volume)
	writeMarker(identity.Marker)
	assertUnavailable()
	// A stale/forged matching symlink to the actually mounted wrong device
	// must not override its raw ext4 UUID.
	if mappingDir != "" {
		mapping := filepath.Join(mappingDir, identity.UUID)
		if err := os.Symlink(wrongLoop, mapping); err != nil {
			t.Fatal(err)
		}
		assertUnavailable()
		if err := os.Remove(mapping); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(volume, "fallback-created")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrong UUID volume changed")
	}
	wrongUnmount(false)
	assertFallback()
	// Remount correct media: normal I/O returns without any app restart.
	finalUnmount := mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", goodLoop}, volume)
	if status, body := request("GET", "docs/a", ""); status != http.StatusOK || body != "disk content" {
		t.Fatalf("correct media remount GET=%d", status)
	}
	finalUnmount(false)
	assertUnavailable()
	assertFallback()
	t.Log("MOUNVIX_MOUNT_FIXTURE_OK missing/wrong marker, wrong UUID, nested bind, lazy detach, fallback untouched, correct remount")
}
