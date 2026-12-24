package offdevice

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerProtocolRoundTrip(t *testing.T) {
	f := newFixture(t)
	j := enqueue(t, f, rq(w1, OCR, "wire"))
	var verify atomic.Int32
	h, e := NewProtocol(f.q, ProtocolOptions{BodyTimeout: time.Second,
		Authenticate: func(r *http.Request) (WorkerIdentity, error) {
			switch r.Header.Get("Authorization") {
			case "fixture-a":
				return w1, nil
			case "fixture-b":
				return w2, nil
			}
			return WorkerIdentity{}, fmt.Errorf("private secret auth")
		},
		VerifyResult: func(_ context.Context, a Access) error {
			verify.Add(1)
			if a.ResultRef != "result_wire" || a.ResultSHA256 != strings.Repeat("a", 64) || a.ResultBytes != 17 {
				return fmt.Errorf("private secret ACL")
			}
			return nil
		}})
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(path, actor, body string, wantCode int) (controlReply, string) {
		t.Helper()
		r, e := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", actor)
		resp, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != wantCode {
			t.Fatalf("%s status %d want %d response %s", path, resp.StatusCode, wantCode, b)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || strings.Contains(string(b), "private secret") {
			t.Fatal("unsafe response")
		}
		var out controlReply
		if wantCode == 200 {
			if e = json.Unmarshal(b, &out); e != nil {
				t.Fatal(e)
			}
		}
		return out, string(b)
	}
	claimBody := "\x7b\"capability\":\"ocr\",\"claim_key\":\"wire-claim\"\x7d"
	call("/claim", "bad", claimBody, 403)
	call("/claim", "fixture-b", claimBody, 403)
	call("/claim", "fixture-a", `{"capability":"ocr","capability":"ocr","claim_key":"x"}`, 400)
	call("/claim", "fixture-a", `{"capability":"ocr","claim_key":"x","owner_id":"bob"}`, 400)
	call("/claim", "fixture-a", `{"capability":"ocr","claim_key":"x","bytes":null}`, 400)
	call("/claim", "fixture-a", strings.Repeat("x", maxControlBody+1), 413)
	l, _ := call("/claim", "fixture-a", claimBody, 200)
	if l.JobID != j.ID || !hexString(l.Token, 32) || l.InputRef != j.InputRef {
		t.Fatal("claim invalid")
	}
	_, bad := call("/claim", "fixture-a", claimBody, 409)
	if strings.Contains(bad, l.Token) {
		t.Fatal("token replay")
	}
	f.now.Store(1003)
	heartbeat := func(seq int, cap, token string) string {
		return fmt.Sprintf(`{"capability":%q,"job_id":%q,"lease_token":%q,"sequence":%d}`, cap, j.ID, token, seq)
	}
	call("/heartbeat", "fixture-a", heartbeat(2, "ocr", l.Token), 409)
	call("/heartbeat", "fixture-a", heartbeat(1, "ocr", strings.Repeat("a", 64)), 404)
	call("/heartbeat", "fixture-a", heartbeat(1, "ai", l.Token), 404)
	hb, body := call("/heartbeat", "fixture-a", heartbeat(1, "ocr", l.Token), 200)
	if hb.LeaseUntil.Unix() != 1013 || strings.Contains(body, l.Token) {
		t.Fatal("bad heartbeat")
	}
	f.now.Store(1005)
	hb, _ = call("/heartbeat", "fixture-a", heartbeat(1, "ocr", l.Token), 200)
	if hb.LeaseUntil.Unix() != 1013 {
		t.Fatal("duplicate renewed")
	}
	hb, _ = call("/heartbeat", "fixture-a", heartbeat(2, "ocr", l.Token), 200)
	if hb.LeaseUntil.Unix() != 1015 {
		t.Fatal("second renewal")
	}
	result := func(sha string, n int) string {
		return fmt.Sprintf(`{"capability":"ocr","job_id":%q,"lease_token":%q,"outcome":"success","result_ref":"result_wire","sha256":%q,"bytes":%d}`, j.ID, l.Token, sha, n)
	}
	call("/result", "fixture-a", result("bad", 17), 400)
	call("/result", "fixture-a", result(strings.Repeat("a", 64), maxResultBytes+1), 400)
	call("/result", "fixture-a", result(strings.Repeat("b", 64), 17), 403)
	ack, body := call("/result", "fixture-a", result(strings.Repeat("a", 64), 17), 200)
	if ack.Status != Succeeded || ack.Receipt.ResultSHA256 != strings.Repeat("a", 64) || ack.Receipt.ResultBytes != 17 || strings.Contains(body, l.Token) {
		t.Fatal("invalid receipt")
	}
	_, _ = call("/result", "fixture-a", result(strings.Repeat("a", 64), 17), 200)
	if verify.Load() != 2 {
		t.Fatalf("verify calls %d", verify.Load())
	}
	call("/result", "fixture-a", result(strings.Repeat("a", 64), 18), 409)
	disk, e := f.root.ReadFile(stateName)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(disk), l.Token) || strings.Contains(string(disk), "wire-claim") {
		t.Fatal("raw secret persisted")
	}
}
func TestProtocolRestartAndExpiry(t *testing.T) {
	f := newFixture(t)
	j := enqueue(t, f, rq(w1, OCR, "restart"))
	l, e := f.q.claim(ctx, w1, OCR, "unique-key")
	if e != nil {
		t.Fatal(e)
	}
	reopen(t, f, f.opts)
	_, e = f.q.claim(ctx, w1, OCR, "unique-key")
	want(t, e, ErrConflict)
	f.now.Store(1004)
	h, e := f.q.heartbeat(ctx, w1, j.ID, token(l), OCR, 1)
	if e != nil || h.LeaseUntil.Unix() != 1014 {
		t.Fatal(h, e)
	}
	reopen(t, f, f.opts)
	f.now.Store(1005)
	h, e = f.q.heartbeat(ctx, w1, j.ID, token(l), OCR, 1)
	if e != nil || h.LeaseUntil.Unix() != 1014 {
		t.Fatal(h, e)
	}
	f.allow.Store(false)
	_, e = f.q.heartbeat(ctx, w1, j.ID, token(l), OCR, 2)
	want(t, e, ErrForbidden)
	f.allow.Store(true)
	f.now.Store(1014)
	_, e = f.q.heartbeat(ctx, w1, j.ID, token(l), OCR, 2)
	want(t, e, ErrLeaseExpired)
	f.now.Store(1020)
	l2, e := f.q.claim(ctx, w1, OCR, "next-key")
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.q.claim(ctx, w1, OCR, "unique-key")
	want(t, e, ErrConflict)
	_, e = f.q.heartbeat(ctx, w1, j.ID, token(l), OCR, 1)
	want(t, e, ErrNotFound)
	_, e = f.q.heartbeat(ctx, w1, j.ID, token(l2), OCR, 1)
	if e != nil {
		t.Fatal(e)
	}
}
