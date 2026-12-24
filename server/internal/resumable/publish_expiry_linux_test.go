//go:build linux

package resumable

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A successful commit of the private intent is not a lifetime reservation.
// Use a synthetic store and deterministic clock crossing its TTL during
// save's storage-admission callback, before the irreversible public link.
func expireOnPublishIntentSave(t *testing.T, s *Store, clock *time.Time, st State) *int {
	t.Helper()
	calls := new(int)
	s.reserve = func(n int64) error {
		if n != 0 {
			t.Fatalf("unexpected reservation during finish: %d", n)
		}
		*calls++
		*clock = st.Expires // exact boundary is expired, not still admissible
		return nil
	}
	return calls
}

func assertExpiredIntentPreserved(t *testing.T, s *Store, root *os.Root, st State, payload string) {
	t.Helper()
	if _, err := root.Lstat(st.Name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired upload has public destination: %v", err)
	}
	current, err := s.readState(st.ID, false)
	hash := sha256.Sum256([]byte(payload))
	if err != nil || current.Published || current.SHA256 != "" || current.Completion != (CompletionStamp{}) ||
		current.PublishIntentSHA256 != hex.EncodeToString(hash[:]) || current.Offset != st.Length {
		t.Fatalf("expired intent was not preserved privately: state=%+v err=%v", current, err)
	}
	f, err := root.Open(data(st.ID))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(f)
	ce := f.Close()
	if err != nil || ce != nil || string(b) != payload {
		t.Fatal("private stage bytes changed")
	}
	if _, err = root.Lstat(dir(st.ID) + "/meta.next"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected pending metadata after durable intent")
	}
}

func TestFinishRejectsExpiryDuringPublishIntentSave(t *testing.T) {
	s, root, clock, _, _ := fixture(t)
	st := mustCreate(t, s, "alice", "fixture.bin", 4, "")
	st = mustPatch(t, s, "alice", st.ID, 0, "data", nil)
	calls := expireOnPublishIntentSave(t, s, clock, st)
	result, err := s.Finish(context.Background(), st.Owner, st.ID)
	if !errors.Is(err, ErrExpired) || result.Published {
		t.Fatalf("expired upload was admitted for publication: published=%v err=%v", result.Published, err)
	}
	if *calls != 1 {
		t.Fatalf("publication attempted additional commit: calls=%d", *calls)
	}
	assertExpiredIntentPreserved(t, s, root, st, "data")
	// An expired retry remains denied; do not reconcile or delete staged data
	// from a read-only status check or an expired publication attempt.
	if _, err = s.Finish(context.Background(), st.Owner, st.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired retry accepted: %v", err)
	}
	if *calls != 1 {
		t.Fatal("expired retry performed a storage admission")
	}
	assertExpiredIntentPreserved(t, s, root, st, "data")
}

func TestHTTPFinalPatchRejectsExpiryDuringPublishIntentSave(t *testing.T) {
	s, root, clock, _, _ := fixture(t)
	st := mustCreate(t, s, "alice", "fixture.bin", 4, "")
	st = mustPatch(t, s, "alice", st.ID, 0, "data", nil)
	calls := expireOnPublishIntentSave(t, s, clock, st)
	acquire, release, scope := 0, 0, 0
	handler, err := NewHTTPHandler(s, HTTPOptions{
		BasePath: "/files", BodyTimeout: time.Second, PublishTimeout: time.Second,
		Owner: func(*http.Request) (string, error) { return st.Owner, nil },
		Authorize: func(_ *http.Request, a Access) error {
			if a.Owner != st.Owner || a.ID != st.ID || a.Name != st.Name {
				return ErrForbidden
			}
			return nil
		},
		PublishGrant: func(_ *http.Request, a Access) (func(), error) {
			if a.Operation != OpPublish {
				return nil, ErrForbidden
			}
			acquire++
			return func() { release++ }, nil
		},
		CompletionScope: func(_ *http.Request, a Access) (CompletionScope, error) {
			if a.Operation != OpPublish {
				return CompletionScope{}, ErrForbidden
			}
			scope++
			return CompletionScope{RootID: "fixture-root", RootRevision: strings.Repeat("a", 64)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	patch := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPatch, "/files/"+st.ID, http.NoBody)
		r.Header.Set("Tus-Resumable", TusVersion)
		r.Header.Set("Content-Type", mediaType)
		r.Header.Set("Upload-Offset", strconv.FormatInt(st.Length, 10))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	w := patch()
	if w.Code != http.StatusGone || w.Header().Get("Upload-Offset") != "" {
		t.Fatalf("expired final PATCH falsely acknowledged: status=%d offset=%q", w.Code, w.Header().Get("Upload-Offset"))
	}
	if acquire != 1 || release != 1 || scope != 1 || *calls != 1 {
		t.Fatal("publication grant, scope, or storage admission was not bounded")
	}
	assertExpiredIntentPreserved(t, s, root, st, "data")
	if w = patch(); w.Code != http.StatusGone || w.Header().Get("Upload-Offset") != "" {
		t.Fatalf("expired final retry accepted: status=%d", w.Code)
	}
	head := httptest.NewRequest(http.MethodHead, "/files/"+st.ID, nil)
	head.Header.Set("Tus-Resumable", TusVersion)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, head)
	if w.Code != http.StatusGone || w.Header().Get("Upload-Offset") != "" {
		t.Fatalf("expired HEAD falsely exposed completed state: status=%d", w.Code)
	}
	if acquire != 1 || release != 1 || scope != 1 || *calls != 1 {
		t.Fatal("expired retry or HEAD performed publication work")
	}
	assertExpiredIntentPreserved(t, s, root, st, "data")
}
