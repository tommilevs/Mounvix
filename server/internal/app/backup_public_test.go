package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

const backupFixturePassword = "synthetic-only-backup-password"
const backupFixtureURLSecret = "synthetic-only-url-secret"
const backupFixtureURLPathSecret = "synthetic-only-url-path-secret"
const backupFixtureURL = "https://demo:" + backupFixturePassword + "@example.invalid/" + backupFixtureURLPathSecret + "?token=" + backupFixtureURLSecret + "#private"

func backupFixtureResponse(t *testing.T, c *http.Client, method, u, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}
func assertBackupPublic(t *testing.T, body string) {
	t.Helper()
	for _, secret := range []string{backupFixturePassword, backupFixtureURLSecret, backupFixtureURLPathSecret} {
		if strings.Contains(body, secret) {
			t.Fatal("synthetic credential exposed")
		}
	}
}
func TestBackupPublicJobWriteOnlyCredential(t *testing.T) {
	a, source := newTestApp(t)
	srv := httptest.NewServer(a)
	defer srv.Close()
	c := loginClient(t, srv.URL)
	input := map[string]any{"name": "synthetic remote", "source": source, "targets": []map[string]string{
		{"type": "webdav", "url": backupFixtureURL, "user": "fixture-user", "password": backupFixturePassword},
	}}
	encoded, _ := json.Marshal(input)
	status, body := backupFixtureResponse(t, c, http.MethodPost, srv.URL+"/api/v1/backup/jobs", string(encoded))
	if status != http.StatusOK {
		t.Fatalf("create status %d", status)
	}
	assertBackupPublic(t, body)
	var out struct {
		Job struct {
			ID      string
			Targets []map[string]any
		}
	}
	if e := json.Unmarshal([]byte(body), &out); e != nil || out.Job.ID == "" || len(out.Job.Targets) != 1 {
		t.Fatal("create response shape")
	}
	target := out.Job.Targets[0]
	if _, present := target["password"]; present {
		t.Fatal("password response key")
	}
	if target["password_set"] != true || target["url"] != "https://example.invalid" || target["user"] != "fixture-user" {
		t.Fatal("redacted target response shape")
	}
	if actual := a.backups.Get(out.Job.ID); actual == nil || actual.Targets[0].Password != backupFixturePassword || actual.Targets[0].URL != backupFixtureURL {
		t.Fatal("stored credential changed")
	}
	for _, p := range []string{"/api/v1/backup/jobs", "/backup"} {
		status, body = backupFixtureResponse(t, c, http.MethodGet, srv.URL+p, "")
		if status != 200 {
			t.Fatalf("GET status %d", status)
		}
		assertBackupPublic(t, body)
	}
	if !strings.Contains(body, `type="password" name="webdav_pass"`) {
		t.Fatal("credential form is not password input")
	}
	// A read-shaped payload is not an edit or credential clear operation.
	input["id"] = out.Job.ID
	encoded, _ = json.Marshal(input)
	status, body = backupFixtureResponse(t, c, http.MethodPost, srv.URL+"/api/v1/backup/jobs", string(encoded))
	if status != http.StatusBadRequest {
		t.Fatalf("ambiguous create status %d", status)
	}
	assertBackupPublic(t, body)
	if len(a.backups.List()) != 1 || a.backups.Get(out.Job.ID).Targets[0].Password != backupFixturePassword {
		t.Fatal("existing credential mutated")
	}
	// Malformed trailing JSON cannot create a partially decoded job.
	delete(input, "id")
	encoded, _ = json.Marshal(input)
	status, body = backupFixtureResponse(t, c, http.MethodPost, srv.URL+"/api/v1/backup/jobs", string(encoded)+" garbage")
	if status != http.StatusBadRequest || len(a.backups.List()) != 1 {
		t.Fatal("malformed create accepted")
	}
	assertBackupPublic(t, body)
	for _, entry := range a.store.AuditTail(100) {
		assertBackupPublic(t, entry.Info)
	}
}

func TestBackupPublicIncompleteAttemptAndAudit(t *testing.T) {
	a, source := newTestApp(t)
	if e := os.WriteFile(filepath.Join(source, "synthetic.txt"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	// Unsupported synthetic target: produces local error without any network.
	job, e := a.backups.Create("fixture", source, []backup.Target{{Type: "fixture-unsupported", URL: backupFixtureURL, Password: backupFixturePassword}}, 0)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	c := loginClient(t, srv.URL)
	resp, e := c.PostForm(srv.URL+"/api/v1/backup/run?id="+url.QueryEscape(job.ID), url.Values{})
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || resp.StatusCode != 200 {
		t.Fatal("terminal attempt not returned")
	}
	assertBackupPublic(t, string(raw))
	var out struct {
		Report struct {
			Outcome          string
			ErrorCount       int `json:"error_count"`
			Errors           []string
			CoverageVerified bool `json:"coverage_verified"`
		}
	}
	if e = json.Unmarshal(raw, &out); e != nil || out.Report.Outcome != "incomplete" || out.Report.ErrorCount != 1 || len(out.Report.Errors) != 1 || out.Report.CoverageVerified {
		t.Fatal("incomplete terminal report mislabeled")
	}
	for _, p := range []string{"/api/v1/backup/report?id=" + url.QueryEscape(job.ID), "/backup"} {
		status, body := backupFixtureResponse(t, c, http.MethodGet, srv.URL+p, "")
		if status != 200 {
			t.Fatalf("report status %d", status)
		}
		assertBackupPublic(t, body)
		if p == "/backup" && !strings.Contains(body, "Неполный запуск") {
			t.Fatal("incomplete report not rendered")
		}
	}
	found := false
	for _, entry := range a.store.AuditTail(100) {
		assertBackupPublic(t, entry.Info)
		if entry.Act == "backup_run" && strings.Contains(entry.Info, job.ID) {
			t.Fatal("incomplete success audit")
		}
		if entry.Act == "backup_run_incomplete" && strings.Contains(entry.Info, job.ID) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing incomplete audit")
	}
}

func TestBackupPublicRestoreFailedAndCompletedUnverified(t *testing.T) {
	a, source := newTestApp(t)
	if e := os.WriteFile(filepath.Join(source, "synthetic.txt"), []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	target := t.TempDir()
	job, e := a.backups.Create("fixture", source, []backup.Target{{Type: "local", Path: target}}, 0)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	c := loginClient(t, srv.URL)
	resp, e := c.PostForm(srv.URL+"/api/v1/backup/run?id="+url.QueryEscape(job.ID), url.Values{})
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || resp.StatusCode != 200 || !strings.Contains(string(raw), `"outcome":"completed_unverified"`) ||
		!strings.Contains(string(raw), `"coverage_verified":false`) {
		t.Fatal("unverified completion mislabeled")
	}
	// Unknown ID is an actual error; raw request text not reflected nor audited.
	resp, e = c.PostForm(srv.URL+"/api/v1/backup/restore", url.Values{"id": {backupFixturePassword}, "dest": {t.TempDir()}})
	if e != nil {
		t.Fatal(e)
	}
	raw, e = io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || resp.StatusCode != 400 {
		t.Fatal("failed attempt status")
	}
	assertBackupPublic(t, string(raw))
	// Local nonexistent backup source: nil walk outcome can still contain errors.
	missing, e := a.backups.Create("restore fixture", source, []backup.Target{{Type: "local", Path: filepath.Join(t.TempDir(), "missing")}}, 0)
	if e != nil {
		t.Fatal(e)
	}
	resp, e = c.PostForm(srv.URL+"/api/v1/backup/restore", url.Values{"id": {missing.ID}, "dest": {t.TempDir()}})
	if e != nil {
		t.Fatal(e)
	}
	raw, e = io.ReadAll(resp.Body)
	resp.Body.Close()
	if e != nil || resp.StatusCode != 200 || !strings.Contains(string(raw), `"outcome":"incomplete"`) {
		t.Fatal("incomplete restore mislabeled")
	}
	found := map[string]bool{}
	for _, entry := range a.store.AuditTail(100) {
		assertBackupPublic(t, entry.Info)
		found[entry.Act] = true
	}
	if !found["backup_run_completed_unverified"] || !found["backup_restore_failed"] || !found["backup_restore_incomplete"] {
		t.Fatal("missing explicit attempt audits")
	}
}
func TestBackupPublicReportBound(t *testing.T) {
	rep := backup.Report{Errors: make([]string, 200)}
	for i := range rep.Errors {
		rep.Errors[i] = backupFixturePassword
	}
	out := publicBackupReport(rep, nil)
	b, e := json.Marshal(out)
	if e != nil || out.ErrorCount != 200 || len(out.Errors) != 128 || !out.ErrorsTruncated {
		t.Fatal("unbounded redacted report")
	}
	assertBackupPublic(t, string(b))
}

func TestBackupPublicURLOriginOnly(t *testing.T) {
	for _, tc := range []struct {
		raw, expected string
		hidden        bool
	}{
		{"https://example.invalid", "https://example.invalid", false},
		{"https://example.invalid/", "https://example.invalid", false},
		{"https://example.invalid/" + backupFixtureURLPathSecret, "https://example.invalid", true},
		{"https://example.invalid/%73ynthetic-only-url-path-secret", "https://example.invalid", true},
		{backupFixtureURL, "https://example.invalid", true},
		{"file:///synthetic-only-url-path-secret", "", true},
	} {
		got, hidden := backupPublicURL(tc.raw)
		if got != tc.expected || hidden != tc.hidden {
			t.Fatal("origin-only redaction mismatch")
		}
		assertBackupPublic(t, got)
	}
}
func TestBackupPublicFailedLabel(t *testing.T) {
	a, _ := newTestApp(t)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/backup", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")})
	u, ok := a.cookieUser(req)
	if !ok {
		t.Fatal("fixture admin unavailable")
	}
	cfg := a.configSnapshot()
	var body strings.Builder
	v := backupView{Title: "Бэкап", Lang: cfg.Lang, User: u, Cfg: cfg,
		Jobs:           []backupPublicJob{{ID: "fixture", Name: "fixture"}},
		Reports:        map[string]backupPublicReport{"fixture": {Outcome: "failed"}},
		RestoreReports: map[string]backupPublicReport{"fixture": {Outcome: "failed"}}}
	if e := a.tmpl.ExecuteTemplate(&body, "backup.html", v); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(body.String(), "Запуск завершился ошибкой") ||
		!strings.Contains(body.String(), "Восстановление завершилось ошибкой") ||
		strings.Contains(body.String(), "без зарегистрированных ошибок") {
		t.Fatal("failed attempt rendered as success")
	}
}
