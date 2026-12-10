package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDescribeSendsImageAndParsesAnswer(t *testing.T) {
	var got chatRequest
	var auth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %s", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("body: %v", err)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"на фото красный квадрат"}}]}`))
	}))
	defer server.Close()

	c := &Client{BaseURL: server.URL, Model: "vision-test", Key: "secret"}
	answer, err := c.Describe(context.Background(), []byte{1, 2, 3}, "image/png", "Что на фото?")
	if err != nil {
		t.Fatal(err)
	}
	if answer != "на фото красный квадрат" {
		t.Fatalf("answer = %q", answer)
	}
	if auth != "Bearer secret" {
		t.Fatalf("auth = %q", auth)
	}
	if got.Model != "vision-test" || len(got.Messages) != 1 || len(got.Messages[0].Content) != 2 {
		t.Fatalf("request = %+v", got)
	}
	img := got.Messages[0].Content[1]
	if img.Type != "image_url" || img.ImageURL == nil || !strings.HasPrefix(img.ImageURL.URL, "data:image/png;base64,") {
		t.Fatalf("image content = %+v", img)
	}
	if got.Messages[0].Content[0].Text != "Что на фото?" {
		t.Fatalf("prompt = %q", got.Messages[0].Content[0].Text)
	}
}

func TestDescribeAcceptsVersionedBaseURL(t *testing.T) {
	for _, tc := range []struct{ base, want string }{
		{"", "/v1/chat/completions"},
		{"/", "/v1/chat/completions"},
		{"/v1", "/v1/chat/completions"},
		{"/v1/", "/v1/chat/completions"},
		{"/proxy", "/proxy/v1/chat/completions"},
		{"/proxy/v1/", "/proxy/v1/chat/completions"},
	} {
		t.Run(tc.base, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.want {
					http.NotFound(w, r)
					return
				}
				if r.Method != http.MethodPost {
					t.Errorf("method = %s", r.Method)
				}
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
			}))
			defer server.Close()
			c := &Client{BaseURL: server.URL + tc.base, Model: "vision-test"}
			answer, err := c.Describe(context.Background(), []byte{1}, "image/png", "test")
			if err != nil || answer != "ok" {
				t.Fatalf("base suffix %q: answer=%q error=%v", tc.base, answer, err)
			}
		})
	}
}

func TestSelectFrameReturnsStrictCandidateIndex(t *testing.T) {
	var got chatRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path=%s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("body: %v", err)
		}
		if len(got.Messages) != 1 || len(got.Messages[0].Content) != 3 {
			t.Errorf("content=%+v", got.Messages)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"index\":1}"}}]}`))
	}))
	defer server.Close()
	frame := validTestJPEG(t)
	index, err := (&Client{BaseURL: server.URL, Model: "vision-test"}).SelectFrame(context.Background(), [][]byte{frame, frame})
	if err != nil || index != 1 {
		t.Fatalf("index=%d error=%v", index, err)
	}
}

func TestSelectFrameRejectsMalformedModelChoice(t *testing.T) {
	for _, answer := range []string{"", "0", `{"index":2}`, `{"index":0,"extra":true}`} {
		t.Run(answer, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + mustJSONString(t, answer) + `}}]}`))
			}))
			defer server.Close()
			_, err := (&Client{BaseURL: server.URL, Model: "vision-test"}).SelectFrame(context.Background(), [][]byte{validTestJPEG(t), validTestJPEG(t)})
			if err == nil {
				t.Fatal("invalid model choice accepted")
			}
		})
	}
}

func TestSelectFrameRejectsCrossOriginRedirectWithoutExportingFramesOrKey(t *testing.T) {
	var foreignCalls atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer foreign.Close()
	var originalCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originalCalls.Add(1)
		w.Header().Set("Location", foreign.URL+"/stolen")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	frame := validTestJPEG(t)
	_, err := (&Client{BaseURL: origin.URL, Model: "vision-test", Key: "synthetic-key"}).SelectFrame(context.Background(), [][]byte{frame, frame})
	if err == nil || originalCalls.Load() != 1 || foreignCalls.Load() != 0 {
		t.Fatalf("redirect err=%v originCalls=%d foreignCalls=%d", err, originalCalls.Load(), foreignCalls.Load())
	}
}

func TestSelectFrameDeadlineReturnsWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	frame := validTestJPEG(t)
	started := time.Now()
	_, err := (&Client{BaseURL: server.URL, Model: "vision-test"}).SelectFrame(ctx, [][]byte{frame, frame})
	if err == nil || time.Since(started) > 3*time.Second {
		t.Fatalf("hung upstream deadline error=%v duration=%s", err, time.Since(started))
	}
	if calls.Load() != 1 {
		t.Fatalf("AI requests=%d want 1 without original retry", calls.Load())
	}
}

func TestSelectFrameCallerCancellationReturnsWithoutRetry(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		entered <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	frame := validTestJPEG(t)
	result := make(chan error, 1)
	go func() {
		_, err := (&Client{BaseURL: server.URL, Model: "vision-test"}).SelectFrame(ctx, [][]byte{frame, frame})
		result <- err
	}()
	select {
	case <-entered:
		cancel()
	case <-time.After(3 * time.Second):
		t.Fatal("AI selector request never reached upstream")
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancelled AI request unexpectedly succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("AI request did not stop after cancellation")
	}
	if calls.Load() != 1 {
		t.Fatalf("AI requests=%d want 1", calls.Load())
	}
}

func validTestJPEG(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := jpeg.Encode(&out, image.NewRGBA(image.Rect(0, 0, 32, 18)), nil); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func mustJSONString(t *testing.T, value string) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestDescribeRejectsCrossOriginRedirectWithoutExportingImage(t *testing.T) {
	var foreignCalls atomic.Int32
	var foreignBody []byte
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignCalls.Add(1)
		foreignBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer foreign.Close()
	var originCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		w.Header().Set("Location", foreign.URL+"/steal")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	_, err := (&Client{BaseURL: origin.URL, Model: "vision-test", Key: "synthetic-key"}).Describe(context.Background(), []byte("synthetic-image"), "image/jpeg", "describe synthetic fixture")
	if err == nil || originCalls.Load() != 1 || foreignCalls.Load() != 0 || len(foreignBody) != 0 {
		t.Fatalf("redirect err=%v originCalls=%d foreignCalls=%d foreignBytes=%d", err, originCalls.Load(), foreignCalls.Load(), len(foreignBody))
	}
}

func TestDescribeHonorsCallerTimeoutWithoutRetry(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := (&Client{BaseURL: server.URL, Model: "vision-test"}).Describe(ctx, []byte("synthetic-image"), "image/jpeg", "describe synthetic fixture")
	if err == nil || time.Since(started) > 3*time.Second || calls.Load() != 1 {
		t.Fatalf("timeout error=%v duration=%s requests=%d", err, time.Since(started), calls.Load())
	}
}

func TestDescribeErrors(t *testing.T) {
	if _, err := (&Client{}).Describe(context.Background(), nil, "", ""); err == nil {
		t.Fatal("unconfigured client accepted")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":{"message":"boom"}}`))
	}))
	defer server.Close()
	c := &Client{BaseURL: server.URL, Model: "m"}
	if _, err := c.Describe(context.Background(), []byte{1}, "image/png", ""); err == nil {
		t.Fatal("500 not reported")
	}
}
