package app

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGuardedPropfindNeverReturnsPartialSuccess(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		failed, limited, overflow bool
		handlerErr                error
		want                      int
	}{
		{"success", false, false, false, nil, http.StatusMultiStatus},
		{"mount lost", true, false, false, nil, http.StatusServiceUnavailable},
		{"directory limit", false, true, false, nil, http.StatusInsufficientStorage},
		{"response limit", false, false, true, nil, http.StatusInsufficientStorage},
		{"handler error", false, false, false, errors.New("listing failed"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &guardedPropfindBuffer{header: make(http.Header)}
			state := &guardedListingState{}
			state.failed.Store(tc.failed)
			state.limited.Store(tc.limited)
			b.WriteHeader(http.StatusMultiStatus)
			_, _ = b.Write([]byte("partial XML"))
			if tc.overflow {
				if _, err := b.Write(make([]byte, maxGuardedPropfindBody)); err == nil {
					t.Fatal("oversized response accepted")
				}
			}
			rr := httptest.NewRecorder()
			finishGuardedPropfind(rr, b, state, tc.handlerErr)
			if rr.Code != tc.want {
				t.Fatalf("status=%d want %d", rr.Code, tc.want)
			}
			if (tc.want == http.StatusMultiStatus) != strings.Contains(rr.Body.String(), "partial XML") {
				t.Fatal("partial success exposed or complete content lost")
			}
		})
	}
}
