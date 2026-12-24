package app

import (
	"net/url"
	"regexp"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

// Public DTOs deliberately never embed the persistent Job/Target types.
// Credentials remain write-only input to Create; no update endpoint exists.
type backupPublicTarget struct {
	Type        string `json:"type"`
	Path        string `json:"path,omitempty"`
	URL         string `json:"url,omitempty"`
	User        string `json:"user,omitempty"`
	PasswordSet bool   `json:"password_set"`
	URLRedacted bool   `json:"url_redacted,omitempty"`
}
type backupPublicJob struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	Source        string               `json:"source"`
	Targets       []backupPublicTarget `json:"targets"`
	CreatedAt     time.Time            `json:"created_at"`
	IntervalHours int                  `json:"interval_hours,omitempty"`
	LastRun       time.Time            `json:"last_run"`
}

func backupPublicURL(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", true
	}
	// WebDAV paths can themselves carry bearer-style credentials. The public
	// origin is display metadata only; never return Path or RawPath.
	hidden := u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != ""
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String(), hidden
}
func publicBackupJob(j *backup.Job) backupPublicJob {
	if j == nil {
		return backupPublicJob{}
	}
	out := backupPublicJob{ID: j.ID, Name: j.Name, Source: j.Source, CreatedAt: j.CreatedAt, IntervalHours: j.IntervalHours, LastRun: j.LastRun,
		Targets: make([]backupPublicTarget, 0, len(j.Targets))}
	for _, t := range j.Targets {
		safeURL, hidden := backupPublicURL(t.URL)
		out.Targets = append(out.Targets, backupPublicTarget{Type: t.Type, Path: t.Path, URL: safeURL, User: t.User,
			PasswordSet: t.Password != "", URLRedacted: hidden})
	}
	return out
}
func publicBackupJobs(jobs []*backup.Job) []backupPublicJob {
	out := make([]backupPublicJob, 0, len(jobs))
	for _, j := range jobs {
		if j != nil {
			out = append(out, publicBackupJob(j))
		}
	}
	return out
}

// Legacy Report has no verified-coverage field. A terminal attempt without
// reported errors is not proof of complete/recoverable backup coverage.
type backupPublicReport struct {
	JobID            string    `json:"job_id"`
	Started          time.Time `json:"started"`
	Finished         time.Time `json:"finished"`
	Files            int       `json:"files"`
	Bytes            int64     `json:"bytes"`
	Skipped          int       `json:"skipped"`
	Errors           []string  `json:"errors"`
	ErrorCount       int       `json:"error_count"`
	ErrorsTruncated  bool      `json:"errors_truncated"`
	Outcome          string    `json:"outcome"`
	CoverageVerified bool      `json:"coverage_verified"`
}

func backupAttemptOutcome(rep backup.Report, err error) string {
	if err != nil {
		return "failed"
	}
	if len(rep.Errors) > 0 || rep.Finished.IsZero() {
		return "incomplete"
	}
	return "completed_unverified"
}
func publicBackupReport(rep backup.Report, err error) backupPublicReport {
	// Do not reflect raw filesystem/provider errors: they can contain credentials
	// embedded in a URL, provider text, source names or other private data.
	var errs []string
	if len(rep.Errors) > 0 {
		errs = make([]string, min(len(rep.Errors), 128))
		for i := range errs {
			errs[i] = "backup operation error (details withheld)"
		}
	}
	return backupPublicReport{JobID: rep.JobID, Started: rep.Started, Finished: rep.Finished,
		Files: rep.Files, Bytes: rep.Bytes, Skipped: rep.Skipped, Errors: errs, ErrorCount: len(rep.Errors), ErrorsTruncated: len(rep.Errors) > len(errs),
		Outcome: backupAttemptOutcome(rep, err), CoverageVerified: false}
}

var backupGeneratedJobID = regexp.MustCompile("^[0-9a-f]{16}$")

func backupAuditJobID(id string) string {
	if backupGeneratedJobID.MatchString(id) {
		return id
	}
	return "job unavailable"
}
func (a *App) auditBackupAttempt(actor, operation string, rep backup.Report, err error) {
	a.store.Audit(actor, "backup_"+operation+"_"+backupAttemptOutcome(rep, err), backupAuditJobID(rep.JobID))
}
