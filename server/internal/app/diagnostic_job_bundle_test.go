package app

import (
	"context"
	"encoding/json"
	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"github.com/tommilevs/Mounvix/server/internal/plugins"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticBundleJobAggregateAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if e := a.store.AddUser("private-job-user", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	r, e := a.jobStore.Enqueue(ctx, plugins.JobRequest{ActorID: "private-job-actor", Kind: "rclone", JobID: "rclone.sync", Operation: "private-job-operation", Payload: json.RawMessage(`{"path":"private-job-path","secret":"private-job-secret"}`), IdempotencyKey: "private-job-key"})
	if e != nil {
		t.Fatal(e)
	}
	if e = a.jobStore.MarkRunning(ctx, r.RunID); e != nil {
		t.Fatal(e)
	}
	if e = a.jobStore.Finish(ctx, r.RunID, "error", "private-job-summary"); e != nil {
		t.Fatal(e)
	}
	v := a.supportJobDiagnostics(time.Now())
	if v.Journal.State != diagnosticbundle.Available || v.Journal.Current == nil || v.Journal.Current.All.Failed != 1 || v.Journal.Current.Rclone.Failed != 1 || v.Journal.Current.Rclone.RuntimeSamples != 1 || v.RetryCount != nil || v.TransferBytes != nil {
		t.Fatalf("unexpected aggregate %+v", v.Journal)
	}
	call := func(session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/diagnostics/bundle", nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		return w
	}
	if call("").Code != 401 || call(a.store.CreateSession("private-job-user")).Code != 403 {
		t.Fatal("job aggregate public")
	}
	w := call(a.store.CreateSession("admin"))
	body := w.Body.String()
	if w.Code != 200 || len(body) > diagnosticbundle.MaxBytes || !strings.Contains(body, `"job_diagnostics"`) || !strings.Contains(body, `"retry_count":null`) || !strings.Contains(body, `"transfer_bytes":null`) {
		t.Fatalf("job export invalid status=%d", w.Code)
	}
	for _, secret := range []string{"private-job-actor", "private-job-operation", "private-job-path", "private-job-secret", "private-job-key", "private-job-summary", r.RunID, "rclone.sync", "private-job-user", "run_id", "job_id", "actor_id", "started_at", "finished_at"} {
		if strings.Contains(body, secret) {
			t.Fatalf("unexpected private material %q", secret)
		}
	}
}
func TestDiagnosticBundleJobSourcesMissing(t *testing.T) {
	a := &App{}
	v := a.supportJobDiagnostics(time.Now())
	if v.Journal.State != diagnosticbundle.Unavailable || v.Journal.Current != nil || v.Manager.State != diagnosticbundle.Unavailable || v.Manager.Current != nil {
		t.Fatal("missing source falsely known")
	}
}

func TestDiagnosticBundleJobRuntimeUnknownVsZero(t *testing.T) {
	if v := bundleJobCounts(plugins.JobDiagnosticCounts{}); v.MaxRuntimeMS != nil {
		t.Fatal("missing duration not null")
	}
	if v := bundleJobCounts(plugins.JobDiagnosticCounts{RuntimeSamples: 1}); v.MaxRuntimeMS == nil || *v.MaxRuntimeMS != 0 {
		t.Fatal("measured sub-ms duration not zero")
	}
}
