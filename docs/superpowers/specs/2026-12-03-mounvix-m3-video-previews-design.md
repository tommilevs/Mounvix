# Mounvix M3 Video Preview Design

**Status:** Conversational design approved by the owner on 2026-12-03; written spec is awaiting owner review. No production code, Mounvix configuration, staging service, or Keenetic state has been changed for this feature.

## Goal

After AutoUpload successfully transfers a video to a Mounvix server, show a small, faithful frame preview in the server media gallery. Use phone-generated frames as the immediate/fallback preview. When the user explicitly opts in, let the server-configured vision model choose between two phone-generated candidate frames asynchronously; it selects a real frame and does not synthesize or alter imagery.

## Owner-approved understanding

- The original video upload succeeds independently of preview generation or AI review.
- The phone can create an immediate preview locally; preview failures never invalidate a successful original-file upload or its AutoUpload receipt.
- AI selection is optional, asynchronous, explicitly enabled by the user, and receives only two small candidate frames, never the original video or photos.
- The phone preview remains visible unless the server returns a valid AI candidate choice and that image successfully replaces the cached preview.
- No-preview fallback is the existing video icon. Standard WebDAV, SMB, and SFTP destinations must not receive Mounvix-specific API calls unless a protected capability response positively identifies the Mounvix API.
- Preview images are private server cache entries, not extra files in the user's share.

## Evidence and current constraints (2026-12-03)

- A disposable API 34 x86_64 Android emulator probe used synthetic H.264 clips only. Three 256-pixel-capped sync-frame samples selected a visible frame after a black intro, preserved a 90° rotation as portrait 144×256 output, and rejected an all-black clip. Latest per-clip elapsed measurements were 5.92 s, 4.79 s, and 1.51 s; the largest measured individual bitmap allocation was 73,728 bytes. No physical phone has been tested.
- A paired synthetic 256×144 sharp/blurred JPEG test produced variance-of-Laplacian scores 358.00 versus 7.88 on Android. `Bitmap.getPixels()` bulk copy followed by a sampled scan took 26 ms and 2 ms in the two runs; per-pixel access took 555 ms and 187 ms. This validates only the same synthetic scene, not a universal sharpness threshold.
- The configured vision model at `192.168.165.33:8080` chose the visible frame over a black one in 57.9 s (4,253 tokens) and the sharper image from a 256×144 synthetic pair in 54.5 s (4,179 tokens). It returns text naming a candidate, not an image. Smaller input images did not materially reduce prompt-token count or latency.
- Read-only router config shows `ai_base_url` ending in `/v1` and the selected vision model. The current Go AI client appends `/v1/chat/completions`, so the configured URL produces a duplicate `/v1` path; an exact-path probe returned 404. Direct use of the endpoint's single `/v1/chat/completions` path succeeded. The router has neither `ffmpeg` nor `ffprobe`; frames must be extracted on the phone. No config value or secret was changed or exposed.
- Therefore AI selection is not currently reachable through the deployed Mounvix configuration and would be substantially slower than local selection. The implementation must normalize both accepted base URL forms, retain the phone preview on any AI error, and never wait for AI before completing original upload.

## Architecture

### Android client

1. The existing AutoUpload worker completes the original video PUT and records its receipt using the existing M4 semantics. It then queues a separate, unique video-preview WorkManager job. The preview job must not serialize or block subsequent original transfers.
2. The preview job reconstructs the source from the user's persisted SAF grant and stored profile; it does not put credentials, video bytes, or raw document IDs in WorkManager input. Discovery is attempted only for an explicitly configured Mounvix server profile whose origin/account and WebDAV root match this upload destination; generic WebDAV profiles, SMB and SFTP are skipped without discovery requests. Within that matched profile it positively discovers capabilities using authenticated API access, refuses redirects, and never forwards credentials to another origin. If the receiver does not advertise preview upload, the job exits without further requests.
3. For supported video, a native `MediaMetadataRetriever` extracts at most three small sync-frame candidates near 10%, 50%, and 90% of duration, deduplicating timestamps for short clips. Each bitmap is scaled before allocation, honors retriever rotation, is recycled, and the retriever is always released. Extraction is bounded and best-effort.
4. A phone-side score rejects nearly all-black candidates, then ranks remaining same-video candidates by a sampled variance-of-Laplacian sharpness score using bulk pixel access. The exact luminance/sharpness thresholds must be calibrated against black, dark, blurred, and real-device fixtures before release. If no usable frame remains, retain the video icon and finish normally.
5. The phone JPEG-encodes and uploads its selected real frame immediately to the Mounvix preview API. This is the fallback shown while AI is unavailable or still running.
6. An Android AutoUpload setting `AI-выбор видеопревью` is off by default. When on, and only when capability discovery reports an available AI selector, the preview job submits the two best distinct non-black candidates to the selector. The original video and photos are never sent. The preview job uses the existing Wi-Fi-only guard and a bounded request timeout; invalid, timed-out, cancelled, or unavailable AI selection leaves the phone preview untouched.
7. On a valid AI response containing exactly candidate index 0 or 1, the phone uploads that candidate as a replacement preview. AI review runs separately from M4 file-upload receipts and cannot create an upload retry or duplicate video transfer.

### Go server API and cache

1. Add an authenticated capability response. It advertises video-preview upload support and advertises AI selection only when the server has usable AI configuration. A path that merely resembles `/dav/<root>` is not capability proof.
2. Extend the existing protected thumbnail API with `PUT /api/v1/thumbs?root=<root>&path=<relative-video>&w=300`. The request uses authenticated Mounvix credentials and a same-origin `Origin` from the Android caller. The handler rejects unknown roots, unsafe/app-data paths, non-video paths, read-only roots, users without `rw` ACL, invalid JPEG, oversized bodies, invalid dimensions, and unsupported methods before writing.
3. Validate JPEG content by decoding it, not by trusting the extension or MIME header. Set a small fixed pixel/byte ceiling suitable for previews. Publish atomically under the existing private `DataDir/cache/thumbs` only. Never write preview sidecars next to user files or expose them outside authenticated file/thumbnail routes.
4. Add a bounded AI selection endpoint, `POST /api/v1/thumbs/select`, accepting at most two validated, small JPEG candidates for an authorized writable video path. The server calls the configured OpenAI-compatible vision client and returns only a strict candidate index. Invalid model output or any upstream error returns a generic failure; no candidate content, credentials, or raw upstream error is logged.
5. Normalize the AI base URL in `server/internal/ai` so both `http://host:port` and `http://host:port/v1` resolve to exactly one `/v1/chat/completions` suffix. Keep current image-description behavior intact and cover both URL forms with tests.
6. The existing `/media` page serves a cached video thumbnail when one exists and otherwise retains the 🎬 placeholder. Supported raster-image GET generation remains unchanged. When a Mounvix WebDAV PUT replaces a video at the same path, invalidate its cached preview so stale thumbnails do not represent a new original.

## Security, privacy, and failure behavior

- AI preview selection is opt-in in Android AutoUpload settings and off by default. Only the two chosen candidate JPEGs are sent; no original video, still photo, credentials, SAF document identifier, or unnecessary metadata is sent to the vision model.
- Both preview endpoints authenticate the Mounvix account, enforce root ACL and read-only state, and require same-origin writes. Android uses only the saved WebDAV credential for the Mounvix API it has positively discovered.
- Preview generation/upload and AI review are best-effort. If generation, storage, network, authorization, AI URL, AI response parsing, or process execution fails, the original-file receipt and bytes remain successful; a previously saved phone preview remains unchanged.
- AI-selected media is always an actual frame from the source video. The model may only choose an index; it cannot return or create image bytes.
- Keep the existing app-data path protection: no thumbnail API may expose or write inside the Mounvix `DataDir` through a user root.

## Acceptance criteria

1. A phone-generated thumbnail from a valid MP4 displays in `/media` after refresh; a video without a thumbnail still displays the current play icon.
2. Android-generated preview candidate extraction respects rotation, bounds allocations and candidate count, rejects all-black fixtures, prefers a sharp candidate over its blurred counterpart, recycles bitmaps/retrievers, and can be cancelled between candidates.
3. Original upload receipt is recorded before optional preview jobs; preview/AI failures never cause a duplicate original transfer or make a successful M4 receipt fail.
4. AutoUpload preview AI toggle defaults off. With it off, there is no selection API call and no candidate frame sent to the model. With it on, only two candidate JPEGs are submitted; valid selection replaces the cache, invalid output/failure preserves the phone preview.
5. Non-Mounvix WebDAV, SMB, and SFTP destinations receive no capability or thumbnail requests.
6. Go rejects unauthenticated, read-only, wrong-ACL, non-video, unsafe/app-data, invalid, oversized, and wrong-origin writes without creating cache artifacts. Successful `PUT` is returned by authenticated `GET`; replacing an original through Mounvix WebDAV invalidates its old preview.
7. AI URL base forms with and without `/v1` both generate one valid endpoint; vision tests verify candidate-choice response parsing and fallback on empty/malformed/upstream errors.
8. CI and an isolated local end-to-end QA verify Android worker→Mounvix API→private cache→rendered `/media`, with matching source-path identity and no sidecar in the shared folder. No production deployment until a new immutable patch release, physical-device QA, and all open security/owner gates are reviewed.

## Out of scope

- Generative image synthesis, AI-based edits, analysis of still photos, or uploading original video to an AI model.
- Router-side FFmpeg installation or binary/dependency changes.
- Changes to signed releases v0.2.0–v0.2.2, live staging/router configuration, network security policy, Mounvix admin credentials, or user media.
- Claiming physical-phone speed/quality based on emulator measurements.
