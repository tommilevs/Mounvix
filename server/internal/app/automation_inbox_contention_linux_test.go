//go:build linux

package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A valid-looking cookie must not require waiting for a Store writer.
// Valid, unauthorized and unknown well-formed tokens must all get the same
// unavailable response without leaking a session decision or the inbox page.
func TestAutomationInboxHTTPReadFailsClosedUnderStoreContention(t *testing.T) {
	a, _, p, _ := automationFixture(t, false)
	admin := a.store.CreateBrowserSession("fixture-writer")
	reader := a.store.CreateBrowserSession("fixture-reader")
	native := a.store.CreateSession("fixture-writer")
	revoked := a.store.CreateBrowserSession("fixture-writer")
	a.store.DropSession(revoked)
	unknown := strings.Repeat("ee", 24)
	// Sanity-check the actual status distinctions when the store is free.
	cases := []struct {
		name, token     string
		availableStatus int
	}{
		{"admin", admin, http.StatusOK},
		{"reader", reader, http.StatusForbidden},
		{"native", native, http.StatusUnauthorized},
		{"revoked", revoked, http.StatusUnauthorized},
		{"unknown", unknown, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := automationRequest(p, http.MethodGet, automationInboxPath, tc.token, "", "same-origin")
			if w.Code != tc.availableStatus {
				t.Fatalf("uncontended status = %d, want %d", w.Code, tc.availableStatus)
			}

			// Hold the real store mutex and do not release until the HTTP
			// handler returns or a bounded deadline proves it blocked.
			done := make(chan *httptest.ResponseRecorder, 1)
			a.store.mu.Lock()
			go func() {
				done <- automationRequest(p, http.MethodGet, automationInboxPath, tc.token, "", "same-origin")
			}()
			select {
			case got := <-done:
				a.store.mu.Unlock()
				if got.Code != http.StatusServiceUnavailable || got.Body.String() != "automation inbox unavailable\n" ||
					got.Header().Get("Cache-Control") != "no-store" ||
					got.Header().Get("X-Content-Type-Options") != "nosniff" ||
					got.Header().Get("Vary") != "Cookie, Origin, Sec-Fetch-Site, Referer" {
					t.Fatalf("contended response exposed auth/page state or changed headers: code=%d body=%q headers=%v",
						got.Code, got.Body.String(), got.Header())
				}
			case <-time.After(time.Second):
				a.store.mu.Unlock()
				// Drain the goroutine now that the lock is free before reporting
				// failure, so this negative regression never leaks a waiter.
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("handler did not drain after releasing store")
				}
				t.Fatal("handler waited for the Store writer instead of failing closed")
			}

			after := automationRequest(p, http.MethodGet, automationInboxPath, tc.token, "", "same-origin")
			if after.Code != tc.availableStatus {
				t.Fatalf("status after lock release = %d, want %d", after.Code, tc.availableStatus)
			}
		})
	}
}
