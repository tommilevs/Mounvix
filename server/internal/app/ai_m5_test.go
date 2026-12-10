package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAIDescribeAPIRequiresRootReadAccessAndSameOriginBeforeModelCall(t *testing.T) {
	var modelCalls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelCalls.Add(1)
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("AI endpoint path=%q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"synthetic result"}}]}`))
	}))
	defer model.Close()

	a, share := newTestApp(t)
	if err := os.WriteFile(filepath.Join(share, "synthetic.png"), []byte("synthetic image bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.cfgMu.Lock()
	a.cfg.AIBaseURL = model.URL
	a.cfg.AIModel = "local-test-model"
	a.cfg.AIKey = "synthetic-only"
	a.cfgMu.Unlock()
	if err := a.store.AddUser("no-reader", "synthetic-password", "user"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddUser("reader", "synthetic-password", "user"); err != nil {
		t.Fatal(err)
	}
	a.store.SetACL("reader", map[string]string{"share": "r"})

	srv := httptest.NewServer(a)
	defer srv.Close()
	payload, err := json.Marshal(map[string]string{"root": "share", "path": "synthetic.png", "prompt": "describe synthetic fixture"})
	if err != nil {
		t.Fatal(err)
	}

	denied := apiSessionClient(t, srv, "no-reader", "synthetic-password")
	resp, err := denied.Post(srv.URL+"/api/v1/ai/describe", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user without root read ACL status=%d; want 403", resp.StatusCode)
	}
	if modelCalls.Load() != 0 {
		t.Fatalf("unauthorized user caused %d AI request(s)", modelCalls.Load())
	}

	reader := apiSessionClient(t, srv, "reader", "synthetic-password")
	request, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/ai/describe", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", srv.URL)
	resp, err = reader.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reader with root ACL status=%d; want 200", resp.StatusCode)
	}
	if modelCalls.Load() != 1 {
		t.Fatalf("authorized same-origin reader caused %d AI request(s); want one", modelCalls.Load())
	}
}

func TestAIDescribeAPIForeignOriginBlockedBeforeModelCall(t *testing.T) {
	var modelCalls atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelCalls.Add(1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"synthetic result"}}]}`))
	}))
	defer model.Close()
	a, share := newTestApp(t)
	if err := os.WriteFile(filepath.Join(share, "synthetic.png"), []byte("synthetic image bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.cfgMu.Lock()
	a.cfg.AIBaseURL = model.URL
	a.cfg.AIModel = "local-test-model"
	a.cfgMu.Unlock()
	srv := httptest.NewServer(a)
	defer srv.Close()
	admin := loginClient(t, srv.URL)
	payload := `{"root":"share","path":"synthetic.png","prompt":"describe fixture"}`
	request, err := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/ai/describe", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://attacker.example")
	resp, err := admin.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign-origin AI describe status=%d; want 403", resp.StatusCode)
	}
	if modelCalls.Load() != 0 {
		t.Fatalf("foreign-origin request caused %d AI request(s)", modelCalls.Load())
	}
}

func TestAIStatusAPIRequiresSessionButOnlyReturnsNonSecretConfiguration(t *testing.T) {
	a, _ := newTestApp(t)
	a.cfgMu.Lock()
	a.cfg.AIBaseURL = "http://127.0.0.1:12345"
	a.cfg.AIModel = "local-test-model"
	a.cfg.AIKey = "synthetic-never-return"
	a.cfgMu.Unlock()
	srv := httptest.NewServer(a)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/ai/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous AI status=%d; want 401", resp.StatusCode)
	}

	admin := loginClient(t, srv.URL)
	resp, err = admin.Get(srv.URL + "/api/v1/ai/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var status map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || status["configured"] != true || status["base_url"] != "http://127.0.0.1:12345" || status["model"] != "local-test-model" {
		t.Fatalf("unexpected authenticated AI status: status=%d body=%v", resp.StatusCode, status)
	}
	if _, leaked := status["key"]; leaked {
		t.Fatal("AI status exposed its configured key")
	}
	if _, leaked := status["api_key"]; leaked {
		t.Fatal("AI status exposed its configured API key")
	}
}
