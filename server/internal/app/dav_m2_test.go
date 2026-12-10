package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebDAVCreateDownloadRenameDeleteAndOverwriteConflict(t *testing.T) {
	a, share := newTestApp(t)
	server := httptest.NewServer(a)
	defer server.Close()
	request := func(method, path string, body io.Reader, headers map[string]string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", testAdminPassword)
		for key, value := range headers {
			req.Header.Set(key, value)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := request("MKCOL", "/dav/share/docs/", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL=%d", resp.StatusCode)
	}
	resp = request(http.MethodPut, "/dav/share/docs/space+name%20one.txt", strings.NewReader("original"), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT=%d", resp.StatusCode)
	}
	resp = request(http.MethodGet, "/dav/share/docs/space+name%20one.txt", nil, nil)
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != "original" {
		t.Fatalf("GET=%d content=%q", resp.StatusCode, got)
	}

	resp = request(http.MethodPut, "/dav/share/docs/space+name%20one.txt", strings.NewReader("replacement"), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT overwrite=%d", resp.StatusCode)
	}
	replaced, err := os.ReadFile(filepath.Join(share, "docs", "space+name one.txt"))
	if err != nil || string(replaced) != "replacement" {
		t.Fatalf("overwrite result=%q err=%v", replaced, err)
	}
	resp = request("MOVE", "/dav/share/docs/space+name%20one.txt", nil, map[string]string{
		"Destination": server.URL + "/dav/share/docs/conflict.txt", "Overwrite": "F",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("MOVE to missing target=%d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(share, "docs", "conflict.txt")); err != nil {
		t.Fatalf("renamed target missing: %v", err)
	}

	if err := os.WriteFile(filepath.Join(share, "docs", "occupied.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp = request("MOVE", "/dav/share/docs/conflict.txt", nil, map[string]string{
		"Destination": server.URL + "/dav/share/docs/occupied.txt", "Overwrite": "F",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("conflicting MOVE=%d want 412", resp.StatusCode)
	}
	keep, err := os.ReadFile(filepath.Join(share, "docs", "occupied.txt"))
	if err != nil || string(keep) != "keep" {
		t.Fatalf("destination overwritten: %q err=%v", keep, err)
	}

	resp = request(http.MethodDelete, "/dav/share/docs/conflict.txt", nil, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE=%d", resp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(share, "docs", "conflict.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted object remains: %v", err)
	}
}

func TestWebDAVReadOnlyRootBlocksAllFileMutations(t *testing.T) {
	a, share := newTestApp(t)
	if err := os.WriteFile(filepath.Join(share, "keep.txt"), []byte("unaltered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a.cfgMu.Lock()
	a.cfg.Roots[0].ReadOnly = true
	a.cfgMu.Unlock()
	server := httptest.NewServer(a)
	defer server.Close()
	for _, tc := range []struct {
		method, path string
		body         io.Reader
	}{
		{http.MethodPut, "/dav/share/new.txt", strings.NewReader("should-not-write")},
		{"MKCOL", "/dav/share/new-dir", nil},
		{"MOVE", "/dav/share/keep.txt", nil},
		{http.MethodDelete, "/dav/share/keep.txt", nil},
	} {
		t.Run(tc.method, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, server.URL+tc.path, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			req.SetBasicAuth("admin", testAdminPassword)
			if tc.method == "MOVE" {
				req.Header.Set("Destination", server.URL+"/dav/share/moved.txt")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s status=%d want 403", tc.method, resp.StatusCode)
			}
		})
	}
	original, err := os.ReadFile(filepath.Join(share, "keep.txt"))
	if err != nil || string(original) != "unaltered" {
		t.Fatalf("read-only original=%q err=%v", original, err)
	}
	for _, missing := range []string{"new.txt", "new-dir", "moved.txt"} {
		if _, err := os.Stat(filepath.Join(share, missing)); !os.IsNotExist(err) {
			t.Fatalf("unexpected mutation %s err=%v", missing, err)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, server.URL+"/dav/share/keep.txt", nil)
	req.SetBasicAuth("admin", testAdminPassword)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(got) != "unaltered" {
		t.Fatalf("read-only GET status=%d content=%q", resp.StatusCode, got)
	}
}
