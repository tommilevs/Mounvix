package peertransport

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The independent authority may spend time finishing its grant after the
// synchronous callback returns. The test clock and cancellation occur there,
// not before the callback or in a real device/transport.
type postCallbackConsent struct {
	base  EnrollmentAuthority
	after func(EnrollmentAction)
}

func (p *postCallbackConsent) WithConsent(ctx context.Context, r ConsentRequest, fn func() error) error {
	if err := p.base.WithConsent(ctx, r, fn); err != nil {
		return err
	}
	if p.after != nil {
		p.after(r.Action)
	}
	return nil
}

func TestEnrollmentRechecksConsentReturnFence(t *testing.T) {
	for _, tt := range []struct {
		name   string
		action EnrollmentAction
		cancel bool
	}{
		{name: "issue-scan-deadline", action: EnrollmentIssue},
		{name: "issue-cancelled", action: EnrollmentIssue, cancel: true},
		{name: "accept-scan-deadline", action: EnrollmentAccept},
		{name: "accept-cancelled", action: EnrollmentAccept, cancel: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old, base, o, _, remote, advance := enrollmentFixture(t)
			old.Close()
			authority := &postCallbackConsent{base: base}
			o.Authority = authority
			m, err := NewEnrollmentRegistry(o)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			ctx := context.Background()
			attempt, cancel := context.WithCancel(ctx)
			defer cancel()
			var preview EnrollmentPreview
			if tt.action == EnrollmentAccept {
				preview, err = m.Issue(ctx, "local_admin", remote, time.Minute, 10*time.Minute)
				if err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			authority.after = func(a EnrollmentAction) {
				if a != tt.action {
					return
				}
				calls++
				if tt.cancel {
					cancel()
				} else {
					advance(time.Minute)
				}
			}
			switch tt.action {
			case EnrollmentIssue:
				got, err := m.Issue(attempt, "local_admin", remote, time.Minute, 10*time.Minute)
				if !errors.Is(err, ErrEnrollmentDenied) || got.DisplayPayload() != "" {
					t.Error("late issuance returned a usable invitation")
				}
			case EnrollmentAccept:
				got, err := m.Accept(attempt, "local_admin", preview.DisplayPayload(), remote)
				if !errors.Is(err, ErrEnrollmentDenied) || got != (EnrollmentRecord{}) {
					t.Error("late consent returned accepted trust")
				}
			}
			if calls != 1 {
				t.Fatal("late boundary did not occur after a successful callback")
			}
			// Inspect before a later call can prune expired entries.
			if len(m.pending) != 0 || len(m.records) != 0 {
				t.Fatal("late grant left tentative trust or invitation")
			}
			authority.after = nil
			if tt.action == EnrollmentAccept {
				if _, err := m.Accept(ctx, "local_admin", preview.DisplayPayload(), remote); !errors.Is(err, ErrEnrollmentDenied) {
					t.Fatal("failed acceptance invitation became replayable")
				}
			}
			// Fresh explicit consent before the boundary continues to work.
			fresh, err := m.Issue(ctx, "local_admin", remote, time.Minute, 10*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			authority.after = func(a EnrollmentAction) {
				if a == EnrollmentAccept {
					advance(30 * time.Second)
				}
			}
			record, err := m.Accept(ctx, "local_admin", fresh.DisplayPayload(), remote)
			if err != nil || record.Remote != remote.Peer || len(m.pending) != 0 || len(m.records) != 1 {
				t.Fatal("fresh valid consent did not activate exactly one record")
			}
		})
	}
}
