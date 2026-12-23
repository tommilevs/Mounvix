package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

// Bounded, opt-in CI load fixture. All requests use an ephemeral loopback
// server and synthetic files/users, never a deployment. Timing is diagnostic,
// not a production capacity target or a flaky pass/fail threshold.
func TestConcurrentIsolatedRequests(t *testing.T) {
	if os.Getenv("MOUNVIX_LOAD_TEST") != "1" {
		t.Skip("set MOUNVIX_LOAD_TEST=1 for the bounded integration fixture")
	}
	a, root := newTestApp(t)
	defer a.Close()
	const workers, iterations = 8, 10
	const password = "qa-load-fixture-only-password"
	data := bytes.Repeat([]byte("mounvix synthetic load fixture\n"), 2048)
	wantHash := sha256.Sum256(data)
	if err := os.WriteFile(filepath.Join(root, "fixture.txt"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"qa-load-reader", "qa-load-writer", "qa-load-denied"} {
		if err := a.store.AddUser(name, password, "user"); err != nil {
			t.Fatal(err)
		}
	}
	a.store.SetACL("qa-load-reader", map[string]string{"share": "r"})
	a.store.SetACL("qa-load-writer", map[string]string{"share": "rw"})
	reader := a.store.CreateSession("qa-load-reader")
	denied := a.store.CreateSession("qa-load-denied")
	browser := a.store.CreateBrowserSession("admin")
	shared, err := a.createUserShare("share", "fixture.txt", "qa-load-reader", time.Hour, "", false)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 20 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	type result struct {
		elapsed time.Duration
		err     error
		bytes   int
	}
	results := make(chan result, workers*iterations*2)
	run := func(method, path, session, user string, body []byte, token string, want int, hash bool) {
		started := time.Now()
		r := result{}
		defer func() {
			r.elapsed = time.Since(started)
			results <- r
		}()
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, bytes.NewReader(body))
		if err != nil {
			r.err = err
			return
		}
		if session != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		if user != "" {
			req.SetBasicAuth(user, password)
		}
		if method == http.MethodPost {
			// RCI-like request after browser Origin/Referer were stripped.
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		if token != "" {
			req.Header.Set("X-CSRF-Token", token)
		}
		resp, err := client.Do(req)
		if err != nil {
			r.err = err
			return
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if err != nil {
			r.err = err
			return
		}
		r.bytes = len(got)
		if resp.StatusCode != want {
			r.err = fmt.Errorf("%s fixture status=%d want=%d", method, resp.StatusCode, want)
			return
		}
		if hash && sha256.Sum256(got) != wantHash {
			r.err = fmt.Errorf("%s fixture checksum mismatch", method)
		}
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-start
			for i := 0; i < iterations; i++ {
				switch (i + worker) % iterations {
				case 0:
					run(http.MethodGet, "/api/v1/file?root=share&path=fixture.txt", reader, "", nil, "", http.StatusOK, true)
				case 1:
					run(http.MethodGet, "/api/v1/file?root=share&path=fixture.txt", denied, "", nil, "", http.StatusForbidden, false)
				case 2:
					run(http.MethodGet, "/s/"+shared.Token, "", "", nil, "", http.StatusOK, true)
				case 3:
					run(http.MethodGet, "/settings", browser, "", nil, "", http.StatusOK, false)
				case 4:
					run(http.MethodGet, "/users", reader, "", nil, "", http.StatusForbidden, false)
				case 5:
					name := fmt.Sprintf("/dav/share/writer-%d.txt", worker)
					run(http.MethodPut, name, "", "qa-load-writer", data, "", http.StatusCreated, false)
					run(http.MethodGet, name, "", "qa-load-reader", nil, "", http.StatusOK, true)
				case 6:
					run(http.MethodPut, fmt.Sprintf("/dav/share/denied-%d.txt", worker), "", "qa-load-reader", data, "", http.StatusForbidden, false)
				case 7:
					run(http.MethodPost, "/api/v1/backup/run", browser, "", nil, "", http.StatusForbidden, false)
				case 8:
					run(http.MethodPost, "/api/v1/backup/run", browser, "", nil, sessionCSRFToken(browser), http.StatusBadRequest, false)
				case 9:
					run(http.MethodGet, "/api/v1/shares", reader, "", nil, "", http.StatusOK, false)
				}
			}
		}(worker)
	}
	started := time.Now()
	close(start)
	wg.Wait()
	elapsed := time.Since(started)
	close(results)
	latencies := make([]time.Duration, 0, workers*(iterations+1))
	failures, received := 0, 0
	for r := range results {
		latencies = append(latencies, r.elapsed)
		received += r.bytes
		if r.err != nil {
			failures++
			t.Error(r.err)
		}
	}
	if len(latencies) != workers*(iterations+1) {
		t.Fatalf("completed=%d want=%d", len(latencies), workers*(iterations+1))
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	t.Logf("MOUNVIX_LOAD workers=%d requests=%d failures=%d response_bytes=%d duration_ms=%d requests_per_sec=%.2f p50_ms=%.2f p95_ms=%.2f",
		workers, len(latencies), failures, received, elapsed.Milliseconds(), float64(len(latencies))/elapsed.Seconds(),
		float64(latencies[len(latencies)*50/100])/float64(time.Millisecond), float64(latencies[len(latencies)*95/100])/float64(time.Millisecond))
	for worker := 0; worker < workers; worker++ {
		got, err := os.ReadFile(filepath.Join(root, fmt.Sprintf("writer-%d.txt", worker)))
		if err != nil || sha256.Sum256(got) != wantHash {
			t.Errorf("written fixture %d checksum mismatch or read error", worker)
		}
		if _, err := os.Stat(filepath.Join(root, fmt.Sprintf("denied-%d.txt", worker))); !os.IsNotExist(err) {
			t.Errorf("forbidden write %d was not absent", worker)
		}
	}
}
