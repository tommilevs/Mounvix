package diagnosticbundle

// JobDiagnostics carries only aggregate lifecycle information. Rclone is a
// subset of all retained jobs; queue and active counts are a separate
// instantaneous manager view, not an atomic joint snapshot. Source
// contention is busy/current:null, never a false zero. Retry and transferred
// bytes are absent from existing job records and explicitly unknown.
type JobDiagnostics struct {
	Journal       JobJournal `json:"retained_journal"`
	Manager       JobManager `json:"manager"`
	RetryCount    *uint64    `json:"retry_count"`
	TransferBytes *uint64    `json:"transfer_bytes"`
}
type JobJournal struct {
	State   State            `json:"state"`
	Current *JobJournalGauge `json:"current"`
}
type JobJournalGauge struct {
	Retained       uint64    `json:"retained_records"`
	RetentionLimit uint64    `json:"retention_limit_records"`
	All            JobCounts `json:"all_jobs"`
	Rclone         JobCounts `json:"rclone_jobs_subset"`
}
type JobCounts struct {
	Queued         uint64  `json:"queued"`
	Running        uint64  `json:"running"`
	Succeeded      uint64  `json:"succeeded"`
	Failed         uint64  `json:"failed"`
	Cancelled      uint64  `json:"cancelled"`
	Interrupted    uint64  `json:"interrupted"`
	Other          uint64  `json:"other"`
	RuntimeSamples uint64  `json:"terminal_runtime_samples"`
	MaxRuntimeMS   *uint64 `json:"max_terminal_runtime_ms"`
}
type JobManager struct {
	State   State            `json:"state"`
	Current *JobManagerGauge `json:"current"`
}
type JobManagerGauge struct {
	Started       bool   `json:"started"`
	Closed        bool   `json:"closed"`
	QueueDepth    uint64 `json:"queue_depth"`
	QueueCapacity uint64 `json:"queue_capacity"`
	Active        uint64 `json:"tracked_active_executions"`
}
