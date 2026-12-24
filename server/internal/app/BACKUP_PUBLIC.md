# Legacy backup presentation boundary

The current admin API creates jobs; it has no job update/editor or credential
clear endpoint. A POST creates a new job, never modifies an existing job.
Unknown JSON fields (including an ID or a redacted response DTO), malformed
JSON, trailing values and over-1-MiB input are rejected. The password remains
write-only input and is stored unchanged by the existing manager. GET/POST
responses and the HTML view use an explicit public DTO, not backup.Job/Target
serialization. password_set reports only whether the separate password field
is populated. Only the HTTP(S) scheme and host origin are displayed; URL paths can contain
bearer-style credentials and are never returned, even encoded. Userinfo, query
and fragment are omitted (invalid/non-HTTP URL hidden), with url_redacted flag.
Display origins are not a credential export.
No new update, clear, provider or guarded-storage route is introduced.

Report responses retain the existing terminal attempt fields and a redacted
errors array (at most 128 fixed entries), exact error_count and
errors_truncated. Additive outcome is incomplete when recorded errors or missing
terminal time exist, completed_unverified when no errors were recorded, failed
for an actual returned error. Base legacy Report has no verified coverage;
coverage_verified is therefore always false. HTTP 200 means a terminal report
is available, not that all backup data was verified. Failed API operations
return generic 400 without raw filesystem/provider error text. New audit
events store only fixed status and generated job ID, not arbitrary IDs, paths,
URLs, names or raw error text. The existing backup.done event remains a terminal
attempt event; its status no longer incorrectly labels incomplete as completed.

This source-only boundary does not change underlying backup persistence,
remote compatibility, credentials at rest, old audit history, external writer
fencing, or actual coverage. A separate manager lane addresses durable report
error redaction and verified completion/intent. When integrating that newer
Report schema, explicitly project only reviewed public fields and use its
verified coverage/checkpoint/intent-cleared state, never infer success from
nil error alone. Historical audit/report files are not rewritten here.
Tests use synthetic credentials, no provider calls.
