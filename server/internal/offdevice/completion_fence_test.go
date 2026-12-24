package offdevice

import (
	"context"
	"strings"
	"testing"
)

func TestCompletionRechecksLeaseAfterVerification(t *testing.T) {
	for _, tt := range []struct {
		name     string
		claimAt  int64
		verifyAt int64
		cancel   bool
		wantErr  error
	}{
		{name: "before-expiry", claimAt: 1000, verifyAt: 1009},
		{name: "lease-boundary", claimAt: 1000, verifyAt: 1010, wantErr: ErrLeaseExpired},
		{name: "job-boundary", claimAt: 1055, verifyAt: 1060, wantErr: ErrLeaseExpired},
		{name: "cancelled-verification", claimAt: 1000, verifyAt: 1005, cancel: true, wantErr: ErrUnavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			j := enqueue(t, f, rq(w1, OCR, "verify-fence"))
			f.now.Store(tt.claimAt)
			l := claim(t, f, w1, OCR)
			before, err := f.root.ReadFile(stateName)
			if err != nil {
				t.Fatal(err)
			}
			callCtx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := Completion{Outcome: Success, ResultRef: "result_verify"}
			sha := strings.Repeat("a", 64)
			calls := 0
			verify := func(_ context.Context, a Access) error {
				calls++
				if a.ResultRef != result.ResultRef || a.ResultSHA256 != sha || a.ResultBytes != 17 {
					t.Fatal("wrong verification scope")
				}
				f.now.Store(tt.verifyAt)
				if tt.cancel {
					cancel()
				}
				return nil
			}
			got, err := f.q.complete(callCtx, w1, j.ID, token(l), OCR, result, sha, 17, verify)
			if calls != 1 {
				t.Fatalf("verification calls = %d, want 1", calls)
			}
			if tt.wantErr != nil {
				want(t, err, tt.wantErr)
				after, err := f.root.ReadFile(stateName)
				if err != nil {
					t.Fatal(err)
				}
				if string(before) != string(after) {
					t.Fatal("failed verification fence mutated durable state")
				}
				reopen(t, f, f.opts)
				saved, err := f.q.Inspect(ctx, w1.OwnerID, j.ID)
				if err != nil || saved.Status != Leased || saved.Receipt != nil || saved.Attempts != l.Job.Attempts || !saved.LeaseUntil.Equal(l.Job.LeaseUntil) {
					t.Fatalf("failed fence changed persisted job: status=%q err=%v", saved.Status, err)
				}
				if tt.name == "lease-boundary" {
					f.now.Store(1011)
					_, err = f.q.Claim(ctx, w1, OCR)
					want(t, err, ErrNoWork)
					// First backoff is two seconds plus up to 500 ms of jitter.
					f.now.Store(1013)
					next := claim(t, f, w1, OCR)
					if next.Job.ID != j.ID || next.Job.Attempts != 2 || token(next) == token(l) {
						t.Fatal("expired attempt did not follow normal bounded retry")
					}
					_, err = f.q.complete(ctx, w1, j.ID, token(l), OCR, result, sha, 17, verify)
					want(t, err, ErrNotFound)
					if calls != 1 {
						t.Fatal("stale lease reached verifier again")
					}
				}
				return
			}
			if err != nil || got.Status != Succeeded || got.Receipt == nil || got.Receipt.FinishedAt.Unix() != tt.verifyAt || got.Receipt.ResultSHA256 != sha || got.Receipt.ResultBytes != 17 {
				t.Fatalf("receipt must use verification completion time: status=%q err=%v", got.Status, err)
			}
			// A receipt already committed before lease expiry remains replayable
			// with identical acknowledgement, with no second verification.
			reopen(t, f, f.opts)
			f.now.Store(1010)
			duplicate, err := f.q.complete(ctx, w1, j.ID, token(l), OCR, result, sha, 17, verify)
			if err != nil || duplicate.Receipt == nil || !duplicate.Receipt.FinishedAt.Equal(got.Receipt.FinishedAt) || calls != 1 {
				t.Fatal("committed acknowledgement was not replayed exactly")
			}
		})
	}
}
