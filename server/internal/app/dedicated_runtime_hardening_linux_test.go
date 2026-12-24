//go:build linux

package app

import (
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type blockedRuntimeLease struct {
	base    *runtimeFixtureLease
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (l *blockedRuntimeLease) VerifyDedicatedRuntime(id volumeguard.Identity, content []volumeguard.Identity) error {
	if l.calls.Add(1) <= 2 {
		l.entered <- struct{}{}
		<-l.release
	}
	return l.base.VerifyDedicatedRuntime(id, content)
}
func (l *blockedRuntimeLease) CloseAfterDrain(e error) error { return l.base.CloseAfterDrain(e) }

func TestDedicatedOuterAdmissionBeforeRPC(t *testing.T) {
	r, base := dedicatedServerFixture(t)
	lease := &blockedRuntimeLease{base: base, entered: make(chan struct{}, 2), release: make(chan struct{})}
	r.gate.lease = lease
	gate := &dedicatedServerGate{runtime: r, limiter: newDedicatedRateLimiter(), now: time.Now, deadline: time.Second, admission: make(chan struct{}, 2)}
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() {
			w := httptest.NewRecorder()
			gate.ServeHTTP(w, httptest.NewRequest("GET", "https://fixture.invalid/health", nil))
			done <- struct{}{}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-lease.entered:
		case <-time.After(time.Second):
			close(lease.release)
			t.Fatal("did not enter expected RPCs")
		}
	}
	w := httptest.NewRecorder()
	gate.ServeHTTP(w, httptest.NewRequest("GET", "https://fixture.invalid/health", nil))
	calls := lease.calls.Load()
	close(lease.release)
	<-done
	<-done
	if w.Code != 429 || calls != 2 {
		t.Fatal("unbounded RPC admission")
	}
}
func TestDedicatedRuntimeCloseUncertaintySticky(t *testing.T) {
	r, lease := dedicatedServerFixture(t)
	if !errors.Is(r.CloseWithUncertainty(ErrDedicatedState), ErrDedicatedState) || !errors.Is(r.Close(), ErrDedicatedState) || lease.closed.Load() != 1 {
		t.Fatal("close uncertainty erased")
	}
}
