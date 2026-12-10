# Mounvix M3 Hybrid Video Previews Implementation Plan

> **For agentic workers:** Use superpower-executing-plans for Native execution, or superpower-subagent-driven-development if the owner chooses delegation. Steps use checkbox syntax.

**Goal:** Deliver phone-generated video posters with optional, explicitly enabled asynchronous AI selection between two real frames.
**Architecture:** Original transfer receipts precede optional preview work. A separate Android WorkManager task extracts at most three small frames, stores the phone poster via the authenticated Mounvix API, and optionally asks the configured vision model to choose between two candidates. Private server cache entries are revision-bound and never stored beside originals.
**Tech Stack:** Existing Go HTTP/image packages, Kotlin/WorkManager/MediaMetadataRetriever/OkHttp, existing Go integration tests and Android Robolectric/MockWebServer. No new dependencies.
**Spec:** `docs/superpowers/specs/2026-12-03-mounvix-m3-video-previews-design.md`, approved by owner in session round61. This plan supersedes the earlier phone-only draft.

## Global Constraints
- Preserve immutable v0.2.0–v0.2.2 releases, app data, stored profiles and unrelated planning files. No live deployment as part of implementation.
- Original success is independent of preview scheduling, extraction, upload, selection and cancellation.
- Generic WebDAV/SMB/SFTP receive no preview/discovery calls. Discovery is allowed only for a matching explicitly configured Mounvix profile/account/root; refuse redirects and cross-origin credential forwarding.
- AI toggle defaults OFF; send exactly two small JPEGs only when enabled. No original video, photos or generated fake imagery.
- Maximum uploaded JPEG512KiB, dimensions1024 per side, pixels1,000,000. Selector input exactly2 JPEGs, each256KiB maximum and256px per side; total JSON body768KiB maximum. Enforce body limits before full decode; reject malformed/truncated images.
- One server AI selection request in flight per server; reject excess with429 rather than spawning unbounded work. Upstream deadline90s; generic errors without upstream content/secrets.
- Never promise hard cancellation of an in-progress native decoder call. Check cancellation/deadline before and after each call, at most3 calls, stop launching new calls after10s elapsed; one Android extraction job at a time. Document possible single-call overrun.
- JPEG upload default width300, existing image GET default512 remains. Video GET returns cached poster regardless of requested width; never enlarge it. Preserve HEAD and authenticated existing image generation.

## Review Focus
1. Source replaced during AI request: revision mismatch rejects late poster, retaining new original identity.
2. Job runs after source permission/profile/account changes: skip rather than using unrelated credentials or exporting different media.
3. All-dark, truncated, rotated and HDR input: safe fallback; preserve rotation; HDR tone mapping is not claimed supported without explicit tests.
4. Model returns prose/invalid index, redirects, hangs or fails: preserve phone poster; no original retry.
5. Cache publication/cancellation/concurrent uploads: unique temporary files, atomic publication, source stat check, bounded concurrency and authenticated reads.

## Task 1 — protected server poster contract
**Files:** `server/internal/app/media.go`, new `media_preview.go`, `media_preview_test.go`; `app.go` route registration; `dav.go` invalidation; `panel.go` video image/fallback markup; `internal/media` new poster helper/tests; `security_origin.go` write protections.
**Interfaces:** GET `/api/v1/media/capabilities?root=...` returns `{video_preview_upload:true,ai_video_selection:bool}` only to authorized account. Basic auth for explicit Android API calls, cookie auth for panel reads. PUT `/api/v1/thumbs?root=...&path=...&w=300&source_size=...&source_mtime_ns=...` uploads poster. Source revision is obtained from authenticated capability/meta response or existing stat endpoint extended for size and exact mtime string; JSON encodes nanoseconds as string to avoid precision loss. GET `/api/v1/thumbs` reads revision-keyed private video poster; missing/stale=>404. No unauthorized metadata exposure.
- [ ] Write `TestVideoPreviewRoundTrip`, `TestVideoPreviewRejectsUnauthorizedWrites`, `TestVideoPreviewRejectsInvalidImages`, `TestVideoPreviewRevisionChange`, `TestVideoPreviewHead`, `TestMediaVideoPosterFallback`; exercise auth, root read-only, write ACL, wrong origin, method405, unknown root/nonvideo/directory/missing original, traversal/app-data, JPEG limits, truncated decode, overwrite and GET/HEAD.
- [ ] Run focused tests; verify missing behavior fails before implementation.
- [ ] Implement JPEG validation, revision-keyed cache path and atomic unique-temp publication; stat original before/after, reject changed revision409. Implement protected capability and metadata contract. Keep legacy raster image cache behavior unchanged.
- [ ] Render lazy video poster with icon fallback on missing image without inline unsafe script; add small same-origin static handler if needed. Invalidate video posters on successful WebDAV replacement and verify revision keys prevent stale results even after direct filesystem changes.
- [ ] Run `go test ./internal/media ./internal/app -count=1`; require all pass.

## Task 2 — optional server AI selector
**Files:** `server/internal/ai/ai.go`, `ai_test.go`; new `selection.go`, `selection_test.go`; `app/media_preview.go` and tests.
**Interfaces:** `Client.SelectFrame(ctx context.Context, candidates [][]byte) (int,error)` accepts exactly2 JPEGs; response contract `{index:0}` or `{index:1}`, parsed strictly, never image bytes. POST `/api/v1/thumbs/select` JSON `{root,path,source_size,source_mtime_ns,candidates:[base64JPEG,base64JPEG]}` uses same write auth/origin/revision checks; response `{index:int}`. This endpoint chooses only; Android uploads chosen frame after rechecking consent/source identity.
- [x] URL compatibility bug independently fixed locally: root and `/v1` base forms, trailing slash and proxy prefixes covered by6 subtests. Observed RED404 before fix, GREEN plus full Go race/vet/build after fix. Changes not yet committed/released.
- [ ] Write failing tests `TestSelectFrameChoosesCandidate`, `TestSelectFrameRejectsInvalidChoice`, `TestSelectFrameCancellation`, `TestSelectFrameUpstreamFailure`, plus endpoint limits/auth/revision/concurrency tests. Verify candidates remain real JPEG inputs and errors omit media/upstream secret-bearing text.
- [ ] Implement strict structured choice parsing,90s deadline, one-slot semaphore with429, body/image validation and generic failure response. Do not retry upstream requests automatically.
- [ ] Run AI/app suites and race checks; verify malformed choices preserve phone cache unchanged.

## Task 3 — Android matched-profile client and local extraction
**Files:** new `data/media/VideoPreviewClient.kt`, `VideoFrameSelector.kt`, `VideoFrameExtractor.kt` under existing `android/app/src/main/java/com/filebox/app`; corresponding tests under `src/test/java/com/filebox/app/data/media/`; reuse existing secure profile stores, no changes to generic storage adapter protocols.
**Interfaces:** `VideoFrameExtractor.extract(uri, signal): List<ByteArray>` produces0–3 JPEGs ≤256px per side and≤256KiB each; retriever injected behind testable boundary. `VideoFrameSelector.rank(...)` rejects mean luminance<10 and orders remaining frames by sampled variance-of-Laplacian, stable timestamp tie break; no universal semantic quality claim. Sample10/50/90% duration via closest sync, deduplicate timestamps. `VideoPreviewClient` exposes capability/meta, upload and selection using explicit matching profile; redirects disabled, Origin exact scheme/authority including port.
- [ ] Write failing extractor/ranking/client tests: rotated dimensions, no upscaling, black/dark/blur pairs, unknown duration, short clip timestamp dedup, resource release, cancellation/deadline boundaries, JPEG caps, profile mismatch=>zero requests, redirect refusal, encoded paths/base prefix, six URL forms and strict choice validation.
- [ ] Implement bounded native extraction and bulk-pixel scoring, holding one bitmap at a time and at most3 JPEGs. Use best-effort fallback for unsupported codecs/HDR rather than claiming fidelity.
- [ ] Implement authenticated matched-profile API client and source revision transfer. Test same-origin and no credential forwarding.
- [ ] Run focused Android tests, then full unit suite.

## Task 4 — separate preview work and opt-in
**Files:** new `data/media/VideoPreviewWorker.kt`, `VideoPreviewScheduler.kt`, tests; modify `data/autoupload/AutouploadWorker.kt` and tests; existing Servers/AutoUpload settings UI plus preference tests. Add Room schema migration only if durable job lookup requires it; never destructive migration.
**Interfaces:** Scheduler queues unique per receipt/revision/profile job after `recordSuccess` succeeds. WorkManager input holds an opaque lookup ID, not credentials/raw SAF document IDs or media bytes. Durable lookup record in app-private storage maps ID to source grant/profile/destination revision; delete records on completion/expiry. Preview work requires Wi-Fi and checks current profile/grant/source before each network boundary. AI consent read at execution AND immediately before selection and replacement.
- [ ] Write failing tests proving original receipt persists even when enqueue/extract/API/model fails, no original reupload, no photo preview jobs, no generic adapter requests, duplicate scheduling coalesces, profile/grant/source changes skip safely.
- [ ] Write consent tests: defaultsOFF; OFF=>no selector call; ON sends exactly2 valid distinct frames; revoked before selection/replacement=>no export/replacement; only1 valid frame=>phone poster only.
- [ ] Implement separate worker and cleanup. After local ranking upload phone poster; optional AI call stays inside preview work, never original AutoUpload loop. Cancellation propagates for preview transport without touching original receipt; no duplicate foreground/background decoder jobs.
- [ ] Add clearly labelled OFF-by-default toggle describing transmission of2 reduced frames to configured AI. Persist no model credentials in preference UI.
- [ ] Run full Android unit/lintDebug/lintRelease/assembleDebug. Preserve signed app; isolated debug package for integration.

## Task 5 — integrated acceptance
- [ ] Run `go test -race ./...`, `go vet ./...`, `go build ./...`, existing signed catalog verifier and packaging QA; resolve failures before readiness claims.
- [ ] On existing isolated local QA server and preserved AVD, test unique valid/dark-intro/rotated/all-dark videos: original hashes match; receipt precedes preview; rendered poster is valid; no shared-folder sidecars; AI OFF makes zero model requests; ON replaces only with one submitted actual frame; timeout/invalid choice retains fallback.
- [ ] Test original replacement during pending selection, profile/consent change, loss of Wi-Fi, cancelled job and retry; no stale poster, credential forwarding or duplicate originals.
- [ ] Stop task-owned processes, restore settings and remove exact synthetic outputs; preserve user data and recovery packages.
- [ ] Physical-phone latency/quality/energy and signed-patch PackageInstaller QA remain explicit release gates; do not infer them from emulator/debug testing. Ship only a new immutable version after required gates, never overwrite releases.
