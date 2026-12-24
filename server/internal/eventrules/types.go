// Package eventrules evaluates bounded typed automation rules. It never
// executes commands, jobs, network requests or external notifications.
package eventrules

import (
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidConfig = errors.New("invalid automation configuration")
	ErrInvalidEvent  = errors.New("invalid automation event or lineage")
	ErrInvalidState  = errors.New("invalid automation decision state")
	ErrEventConflict = errors.New("event identifier conflicts with prior observation")
	ErrClock         = errors.New("automation clock moved backwards")
	ErrStateFull     = errors.New("automation decision ledger full")
)

const MaxEventJSONBytes = 16 << 10
const MaxStateJSONBytes = 2 << 20
const minuteWindow = time.Minute
const quotaWindow = 24 * time.Hour

type Kind string

const (
	UploadDone      Kind = "upload.done"
	BackupDone      Kind = "backup.done"
	PluginSucceeded Kind = "plugin.job.succeeded"
	PluginFailed    Kind = "plugin.job.failed"
	PluginCancelled Kind = "plugin.job.cancelled"
	RcloneSucceeded Kind = "rclone.sync.succeeded"
	RcloneFailed    Kind = "rclone.sync.failed"
	RcloneCancelled Kind = "rclone.sync.cancelled"
)

type Outcome string

const (
	Succeeded   Outcome = "succeeded"
	Failed      Outcome = "failed"
	Cancelled   Outcome = "cancelled"
	Interrupted Outcome = "interrupted"
)

// Payloads project trusted HookEvent fields, never free-form maps, filenames,
// file contents, error text, tokens, commands, URLs or destination secrets.
type UploadPayload struct {
	RootID     string
	SizeKnown  bool
	Bytes      uint64
	HTTPStatus uint16
	// Durable denotes a committed local receipt; no HTTP response is implied.
	Durable bool `json:",omitempty"`
}
type BackupPayload struct {
	JobID                             string
	Files, Bytes, Skipped, ErrorCount uint64
}
type JobPayload struct {
	JobID, RunID, PluginID string
	Outcome                Outcome
}
type Payload struct {
	Upload *UploadPayload
	Backup *BackupPayload
	Job    *JobPayload
}

// Lineage must be minted/propagated by trusted internal code, never accepted
// from clients or arbitrary plugin payloads. Derived events reference a prior
// admitted intent; root events correlate to themselves.
type Lineage struct {
	CorrelationID                 string
	RootAt                        time.Time
	ParentEventID, ParentIntentID string
	Depth                         uint8
	RuleChain                     []string
}
type Event struct {
	ID        string
	Kind      Kind
	CreatedAt time.Time
	Payload   Payload
	Lineage   Lineage
}
type ActionKind string

const (
	NotifyAdmin      ActionKind = "notify_admin"
	QueueLocalBackup ActionKind = "queue_local_backup"
	QueueLocalIndex  ActionKind = "queue_local_index"
)

// TargetID refers only to trusted configured local targets, no path or
// arguments. Future dispatch must revalidate destination and local scope.
type Action struct {
	Kind     ActionKind
	TargetID string
}
type Catalog struct {
	LocalBackupIDs []string
	LocalIndexIDs  []string
}
type Match struct {
	RootID, JobID, PluginID string
	MinBytes                uint64
	BackupCleanOnly         bool
}
type Rule struct {
	ID                string
	Enabled           bool
	Kind              Kind
	Match             Match
	Action            Action
	PerMinute, PerDay int
}
type Policy struct {
	MaxEventAge, MaxCorrelationAge               time.Duration
	MaxRules, MaxEvents, MaxIntents              int
	MaxDepth                                     uint8
	MaxActionsPerEvent, MaxActionsPerCorrelation int
	GlobalPerMinute, GlobalPerDay                int
}

func DefaultPolicy() Policy {
	return Policy{MaxEventAge: 10 * time.Minute, MaxCorrelationAge: time.Hour, MaxRules: 32, MaxEvents: 512, MaxIntents: 256, MaxDepth: 3,
		MaxActionsPerEvent: 3, MaxActionsPerCorrelation: 8, GlobalPerMinute: 12, GlobalPerDay: 128}
}
func (p Policy) valid() bool {
	return p.MaxEventAge > 0 && p.MaxEventAge <= 24*time.Hour && p.MaxCorrelationAge >= p.MaxEventAge && p.MaxCorrelationAge <= 7*24*time.Hour &&
		p.MaxRules > 0 && p.MaxRules <= 64 && p.MaxEvents > 0 && p.MaxEvents <= 2048 && p.MaxIntents > 0 && p.MaxIntents <= 512 && p.MaxDepth > 0 && p.MaxDepth <= 4 &&
		p.MaxActionsPerEvent > 0 && p.MaxActionsPerEvent <= 8 && p.MaxActionsPerCorrelation >= p.MaxActionsPerEvent && p.MaxActionsPerCorrelation <= 32 &&
		p.GlobalPerMinute > 0 && p.GlobalPerMinute <= 120 && p.GlobalPerDay >= p.GlobalPerMinute && p.GlobalPerDay <= p.MaxIntents
}
func token(s string, max int) bool {
	if len(s) == 0 || len(s) > max || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}
func optionalToken(s string) bool { return s == "" || token(s, 64) }
func hexDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
func intentID(s string) bool {
	return strings.HasPrefix(s, "automation-") && hexDigest(strings.TrimPrefix(s, "automation-"))
}
func kindValid(k Kind) bool {
	switch k {
	case UploadDone, BackupDone, PluginSucceeded, PluginFailed, PluginCancelled, RcloneSucceeded, RcloneFailed, RcloneCancelled:
		return true
	}
	return false
}
func pluginKind(k Kind) bool {
	return k == PluginSucceeded || k == PluginFailed || k == PluginCancelled
}
func rcloneKind(k Kind) bool {
	return k == RcloneSucceeded || k == RcloneFailed || k == RcloneCancelled
}
func outcomeValid(k Kind, o Outcome) bool {
	switch k {
	case PluginSucceeded, RcloneSucceeded:
		return o == Succeeded
	case PluginFailed, RcloneFailed:
		return o == Failed || o == Interrupted
	case PluginCancelled, RcloneCancelled:
		return o == Cancelled
	}
	return false
}
func validPayload(k Kind, p Payload) bool {
	switch k {
	case UploadDone:
		return p.Upload != nil && p.Backup == nil && p.Job == nil && token(p.Upload.RootID, 64) && ((p.Upload.Durable && p.Upload.HTTPStatus == 0) || (!p.Upload.Durable && p.Upload.HTTPStatus >= 200 && p.Upload.HTTPStatus < 300)) && (p.Upload.SizeKnown || p.Upload.Bytes == 0)
	case BackupDone:
		return p.Backup != nil && p.Upload == nil && p.Job == nil && token(p.Backup.JobID, 64)
	default:
		if p.Job == nil || p.Upload != nil || p.Backup != nil || !token(p.Job.JobID, 64) || !token(p.Job.RunID, 128) || !outcomeValid(k, p.Job.Outcome) {
			return false
		}
		if pluginKind(k) {
			return token(p.Job.PluginID, 64)
		}
		return rcloneKind(k) && p.Job.PluginID == ""
	}
}
func validAction(a Action) bool {
	switch a.Kind {
	case NotifyAdmin:
		return a.TargetID == ""
	case QueueLocalBackup, QueueLocalIndex:
		return token(a.TargetID, 64)
	}
	return false
}
func validMatch(k Kind, m Match) bool {
	if !optionalToken(m.RootID) || !optionalToken(m.JobID) || !optionalToken(m.PluginID) {
		return false
	}
	switch k {
	case UploadDone:
		return m.JobID == "" && m.PluginID == "" && !m.BackupCleanOnly
	case BackupDone:
		return m.RootID == "" && m.PluginID == ""
	default:
		return m.RootID == "" && m.MinBytes == 0 && !m.BackupCleanOnly && (pluginKind(k) || m.PluginID == "")
	}
}
func matches(m Match, p Payload) bool {
	switch {
	case p.Upload != nil:
		return (m.RootID == "" || m.RootID == p.Upload.RootID) && (m.MinBytes == 0 || p.Upload.SizeKnown && p.Upload.Bytes >= m.MinBytes)
	case p.Backup != nil:
		return (m.JobID == "" || m.JobID == p.Backup.JobID) && p.Backup.Bytes >= m.MinBytes && (!m.BackupCleanOnly || p.Backup.ErrorCount == 0)
	case p.Job != nil:
		return (m.JobID == "" || m.JobID == p.Job.JobID) && (m.PluginID == "" || m.PluginID == p.Job.PluginID)
	}
	return false
}
func validateCatalog(c Catalog) (map[Action]bool, error) {
	allowed := map[Action]bool{{Kind: NotifyAdmin}: true}
	for kind, ids := range map[ActionKind][]string{QueueLocalBackup: c.LocalBackupIDs, QueueLocalIndex: c.LocalIndexIDs} {
		if len(ids) > 64 {
			return nil, ErrInvalidConfig
		}
		for _, id := range ids {
			a := Action{kind, id}
			if !validAction(a) || allowed[a] {
				return nil, ErrInvalidConfig
			}
			allowed[a] = true
		}
	}
	return allowed, nil
}
func validateRules(p Policy, rules []Rule, c Catalog) error {
	if !p.valid() || len(rules) > p.MaxRules {
		return ErrInvalidConfig
	}
	allowed, err := validateCatalog(c)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if !token(r.ID, 64) || seen[r.ID] || !kindValid(r.Kind) || !validMatch(r.Kind, r.Match) || !allowed[r.Action] ||
			r.PerMinute <= 0 || r.PerMinute > p.GlobalPerMinute || r.PerDay < r.PerMinute || r.PerDay > p.GlobalPerDay {
			return ErrInvalidConfig
		}
		seen[r.ID] = true
	}
	return nil
}
