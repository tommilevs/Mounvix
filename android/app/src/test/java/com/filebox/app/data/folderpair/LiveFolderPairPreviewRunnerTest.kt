package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.util.Base64

class LiveFolderPairPreviewRunnerTest {
    @get:Rule val temp = TemporaryFolder()
    private val profile = LiveProfileIdentity("a".repeat(64), "https://fixture.invalid/app/")
    private val tree = "content://com.android.externalstorage.documents/tree/primary%3AGranted"
    private val remote = "https://fixture.invalid/app/dav/share/"
    private val root = "verified-remote-root"
    private val pin get() = Base64.getEncoder().encodeToString(key.public.encoded)
    private fun config(pinValue: String = pin, uri: String = remote, saf: String = tree,
                       active: LiveProfileIdentity = profile) =
        LiveFolderPairConfig.enroll(active, saf, uri, root, pinValue, PairDirection.BIDIRECTIONAL)
    private fun admit(c: LiveFolderPairConfig, now: Long = 1000) =
        LivePreviewAdmission.issue(c, true, true, now)!!

    @Test fun explicitPublicPinPemDerAndExactScope() {
        val c = config()
        val pem = "-----BEGIN PUBLIC KEY-----\n" + pin.chunked(64).joinToString("\n") + "\n-----END PUBLIC KEY-----"
        assertEquals(pin, config(pem).publicPinBase64)
        assertArrayEquals(key.public.encoded, c.pinBytes())
        assertEquals("primary:Granted", c.localBinding.rootDocumentId)
        assertEquals(root, c.identity.rightRootId)
        assertFalse(c.policy.allowPreviewTrash)
        assertFalse(c.matchesProfile(profile.copy(key = "b".repeat(64))))
        assertFalse(c.matchesProfile(profile.copy(normalizedBaseUrl = "http://fixture.invalid/app/")))
        assertFalse(c.matchesProfile(profile.copy(normalizedBaseUrl = "https://fixture.invalid/another/")))
        for (uri in listOf("http://fixture.invalid/app/dav/share/","https://foreign.invalid/app/dav/share/",
            "https://fixture.invalid/app2/dav/share/","https://fixture.invalid/app/dav/share",
            "https://fixture.invalid/app/dav/%73hare/","https://fixture.invalid/app/dav/share/?x=1",
            "https://user@fixture.invalid/app/dav/share/","https://fixture.invalid/app/../dav/share/",
            "https://fixture.invalid/app/dav/a%252Fb/")) {
            assertThrows(Exception::class.java) { config(uri = uri) }
        }
        for (uri in listOf("content://foreign/tree/primary%3AGranted",
            "content://com.android.externalstorage.documents/tree/primary%3aGranted",
            tree+"/document/primary%3AGranted",tree+"?x=1","file:///tmp/x")) {
            assertThrows(Exception::class.java) { config(saf = uri) }
        }
    }

    @Test fun malformedWeakAndPrivatePinsRejectedWithoutNetwork() {
        val invalid = listOf("", "not-a-public-key", pin + "=", pin + "\n" + pin,
            "-----BEGIN PRIVATE KEY-----\n" + pin + "\n-----END PRIVATE KEY-----",
            Base64.getEncoder().encodeToString(key.private.encoded),
            Base64.getEncoder().encodeToString(key.public.encoded + byteArrayOf(1)),
            Base64.getEncoder().encodeToString(weakKey.public.encoded))
        invalid.forEach { value -> assertThrows(Exception::class.java) { config(pinValue = value) } }
    }

    @Test fun privateStoreRestartCasAndExplicitReenrollmentNewPair() {
        val dir = temp.newFolder()
        val s = LiveFolderPairConfigStore(dir)
        val c = config()
        assertTrue(s.save(c, profile, LiveConfigRead.Missing))
        assertEquals(LiveConfigRead.Saved(c), LiveFolderPairConfigStore(dir).load(profile.key))
        assertEquals(LiveConfigRead.Missing, s.load("b".repeat(64)))
        assertFalse(s.save(c, profile.copy(key = "b".repeat(64)), LiveConfigRead.Saved(c)))
        val rekey = config(Base64.getEncoder().encodeToString(otherKey.public.encoded))
        assertFalse(s.save(rekey, profile, LiveConfigRead.Saved(c)))
        assertFalse(s.save(rekey.copy(pairId = c.pairId), profile, LiveConfigRead.Saved(c), replaceEnrollment = true))
        assertTrue(s.save(rekey, profile, LiveConfigRead.Saved(c), replaceEnrollment = true))
        assertNotEquals(c.identity.pairId, rekey.identity.pairId)
        val bytes = dir.listFiles()!!.single().readBytes()
        assertFalse(bytes.toString(Charsets.ISO_8859_1).contains("PRIVATE KEY"))
        val file = dir.listFiles()!!.single()
        bytes[10] = (bytes[10].toInt() xor 1).toByte()
        file.writeBytes(bytes)
        assertEquals(LiveConfigRead.Unavailable, s.load(profile.key))
        assertFalse(s.save(rekey, profile, LiveConfigRead.Unavailable, replaceEnrollment = true))
        assertArrayEquals(bytes, file.readBytes())
    }

    private class Endpoint(override val rootId: String, private val rows: Map<String, FileVersion>,
                           private val missing: Set<String> = emptySet()) : FolderPairInventoryEndpoint {
        var opens = 0
        override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
            opens++
            var remaining = rows.keys.sorted()
            return object : FolderPairInventoryCursor {
                override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
                    val page = remaining.take(maxEntries)
                    remaining = remaining.drop(page.size)
                    return InventoryListingPage(rootId, page.map { InventoryListedEntry(it, PairEntryKind.FILE) },
                        if (remaining.isEmpty()) InventoryListingStatus.COMPLETE else InventoryListingStatus.MORE)
                }
                override fun close() = Unit
            }
        }
        override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
            val state = rows[relativePath]?.let { PathObservation.Present(PairEntryKind.FILE, it) }
                ?: if (relativePath in missing) PathObservation.Missing else PathObservation.Unknown
            return InventoryPathObservation(relativePath,
                SideEvidence(rootId, if (state == PathObservation.Unknown) EvidenceQuality.UNAVAILABLE else EvidenceQuality.VERIFIED, state))
        }
    }

    private fun endpoints(c: LiveFolderPairConfig): LivePreviewEndpoints {
        val a = FileVersion(9, sha256 = "a".repeat(64))
        val b = FileVersion(9, sha256 = "b".repeat(64))
        return LivePreviewEndpoints(Endpoint(c.identity.leftRootId, mapOf("conflict.txt" to a, "unknown.txt" to a, "upload.zip" to a)),
            Endpoint(c.remoteRootId, mapOf("conflict.txt" to b), setOf("upload.zip")))
    }

    private fun run(c: LiveFolderPairConfig, admission: LivePreviewAdmission?, factory: () -> LivePreviewEndpoints?,
                    active: () -> LiveProfileIdentity? = { profile },
                    saved: () -> LiveConfigRead = { LiveConfigRead.Saved(c) },
                    clock: () -> Long = { 1000 },
                    cancel: InventoryCancellation = InventoryCancellation.NONE) =
        LiveFolderPairPreviewRunner.run(c, admission, active, saved, factory, clock = clock, cancellation = cancel)

    @Test fun noEndpointFactoryWithoutExplicitBothConditionsCurrentProfileAndConfig() {
        val c = config()
        var calls = 0
        val factory = { calls++; endpoints(c) }
        assertNull(LivePreviewAdmission.issue(c, false, true, 1000))
        assertNull(LivePreviewAdmission.issue(c, true, false, 1000))
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.ADMISSION_REQUIRED), run(c, null, factory))
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.PROFILE_CHANGED), run(c, admit(c), factory, active = { null }))
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.CONFIG_CHANGED), run(c, admit(c), factory, saved = { LiveConfigRead.Missing }))
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.ADMISSION_REQUIRED), run(c, admit(c), factory, clock = { 121001 }))
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.CANCELLED), run(c, admit(c), factory, cancel = InventoryCancellation { true }))
        val changed = c.copy(direction = PairDirection.LEFT_TO_RIGHT)
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.ADMISSION_REQUIRED), run(changed, admit(c), factory))
        assertEquals(0, calls)
    }

    @Test fun admittedDryRunUsesExistingPlannerAndGateIsSingleUse() {
        val c = config()
        val token = admit(c)
        val e = endpoints(c)
        val result = run(c, token, { e }) as LiveFolderPairResult.Ready
        assertEquals(1, result.preview.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(1, result.preview.summary.count(PreviewCategory.CONFLICT))
        assertEquals(1, result.preview.summary.count(PreviewCategory.BLOCKED))
        assertEquals(0, result.preview.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.ADMISSION_REQUIRED), run(c, token, { error("reused gate") }))
        val wrong = Endpoint("wrong", emptyMap())
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.ENDPOINT_UNAVAILABLE),
            run(c, admit(c), { LivePreviewEndpoints(e.local, wrong) }))
        assertEquals(0, wrong.opens)
    }

    @Test fun staleProfileOrConfigAfterInventoryDiscardsResult() {
        val c = config()
        var reads = 0
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.PROFILE_CHANGED),
            run(c, admit(c), { endpoints(c) }, active = { if (++reads < 3) profile else null }))
        var states = 0
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.CONFIG_CHANGED),
            run(c, admit(c), { endpoints(c) }, saved = { if (++states < 3) LiveConfigRead.Saved(c) else LiveConfigRead.Missing }))
    }

    @Test fun liveDisplayBindsActualResultToExactProfileEnrollmentGrantHistoryAndExpiry() {
        val c = config()
        val r = run(c, admit(c), { endpoints(c) }) as LiveFolderPairResult.Ready
        val history = FolderPairState(c.identity, 0, emptyMap(), null)
        fun display(result: LiveFolderPairResult = r, p: LiveProfileIdentity? = profile,
                    saved: LiveConfigRead = LiveConfigRead.Saved(c), grant: Boolean = true,
                    state: FolderPairState? = history, now: Long = 1000, limit: Int = PREVIEW_DISPLAY_MAX_ROWS) =
            LivePreviewDisplay.project(result, p, saved, grant, state, now, limit)
        fun blocked(reason: LivePreviewDisplayBlock, outcome: LivePreviewDisplayResult) =
            assertEquals(LivePreviewDisplayResult.Unavailable(reason), outcome)
        val ready = display() as LivePreviewDisplayResult.Ready
        assertEquals(3, ready.overview.rowCount)
        assertEquals(1, ready.overview.count(PairAction.CREATE_RIGHT))
        assertEquals(1, ready.overview.count(PreviewCategory.CONFLICT))
        assertEquals(1, ready.overview.count(PreviewCategory.BLOCKED))
        assertEquals(0, ready.overview.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(9L, ready.overview.estimatedTransferBytes)
        assertEquals(0, ready.overview.candidatesNeedingStrongEvidence)
        assertEquals(r.preview.createdAtMs, ready.observedAtMs)
        assertEquals(r.preview.expiresAtMs, ready.expiresAtMs)
        blocked(LivePreviewDisplayBlock.BINDING_REQUIRED, display(result = LiveFolderPairResult.Ready(r.preview)))
        blocked(LivePreviewDisplayBlock.PROFILE_CHANGED, display(p = null))
        blocked(LivePreviewDisplayBlock.PROFILE_CHANGED, display(p = profile.copy(normalizedBaseUrl = "https://fixture.invalid/")))
        blocked(LivePreviewDisplayBlock.ENROLLMENT_CHANGED, display(saved = LiveConfigRead.Unavailable))
        for (changed in listOf(c.copy(remoteRootUri = "https://fixture.invalid/app/dav/changed/"),
            c.copy(publicPinBase64 = Base64.getEncoder().encodeToString(otherKey.public.encoded)))) {
            assertEquals(c.identity, changed.identity)
            blocked(LivePreviewDisplayBlock.ENROLLMENT_CHANGED, display(saved = LiveConfigRead.Saved(changed)))
        }
        blocked(LivePreviewDisplayBlock.LOCAL_GRANT_UNVERIFIED, display(grant = false))
        blocked(LivePreviewDisplayBlock.HISTORY_UNVERIFIED, display(state = null))
        blocked(LivePreviewDisplayBlock.HISTORY_CHANGED, display(state = history.copy(revision = 1)))
        blocked(LivePreviewDisplayBlock.HISTORY_CHANGED, display(state = history.copy(identity = c.identity.copy(rightRootId = "other"))))
        blocked(LivePreviewDisplayBlock.EXPIRED, display(now = 999))
        blocked(LivePreviewDisplayBlock.EXPIRED, display(now = r.preview.expiresAtMs))
        blocked(LivePreviewDisplayBlock.DISPLAY_LIMIT, display(limit = 2))
        blocked(LivePreviewDisplayBlock.DISPLAY_LIMIT, display(limit = PREVIEW_DISPLAY_MAX_ROWS + 1))
        val another = run(c, admit(c), { endpoints(c) }) as LiveFolderPairResult.Ready
        blocked(LivePreviewDisplayBlock.PREVIEW_MISMATCH, display(result = r.copy(preview = another.preview)))
        assertEquals(LivePreviewDisplayResult.Unavailable(LivePreviewDisplayBlock.RESULT_UNAVAILABLE, LivePreviewFailure.ADMISSION_REQUIRED),
            display(result = LiveFolderPairResult.Blocked(LivePreviewFailure.ADMISSION_REQUIRED)))
    }

    @Test fun exactProfileSnapshotCannotChangeWithinAdmittedRunEvenWithSameKey() {
        val c = config()
        var reads = 0
        val changed = profile.copy(normalizedBaseUrl = "https://fixture.invalid/")
        assertTrue(c.matchesProfile(changed)) // old broad scope comparison alone passed
        val result = run(c, admit(c), { endpoints(c) },
            active = { if (++reads == 1) profile else changed })
        assertEquals(LiveFolderPairResult.Blocked(LivePreviewFailure.PROFILE_CHANGED), result)
    }

    @Test fun completeMultiPageDisplayUsesOnlyImmutableResultAndHardCap() {
        val c = config()
        val history = FolderPairState(c.identity, 0, emptyMap(), null)
        val files = (1..65).associate { "fixture-$it.txt" to FileVersion(1, sha256 = "a".repeat(64)) }
        val left = Endpoint(c.identity.leftRootId, files)
        val right = Endpoint(c.identity.rightRootId, emptyMap(), files.keys)
        val r = run(c, admit(c), { LivePreviewEndpoints(left, right) }) as LiveFolderPairResult.Ready
        val before = left.opens to right.opens
        val ready = LivePreviewDisplay.project(r, profile, LiveConfigRead.Saved(c), true, history, 1000)
            as LivePreviewDisplayResult.Ready
        assertEquals(65, ready.overview.rowCount)
        assertEquals(65, ready.overview.count(PairAction.CREATE_RIGHT))
        assertEquals(65L, ready.overview.estimatedTransferBytes)
        assertEquals(before, left.opens to right.opens) // projection has no endpoint access
        assertEquals(LivePreviewDisplayResult.Unavailable(LivePreviewDisplayBlock.DISPLAY_LIMIT),
            LivePreviewDisplay.project(r, profile, LiveConfigRead.Saved(c), true, history, 1000, maxRows = 64))
        assertEquals(before, left.opens to right.opens)
    }

    @Test fun liveDisplayRejectsCorruptSummaryAndUnverifiedNonzeroHistory() {
        val c = config()
        val state = FolderPairState(c.identity, 2, emptyMap(), null)
        val result = LiveFolderPairPreviewRunner.run(c, admit(c), { profile }, { LiveConfigRead.Saved(c) },
            { endpoints(c) }, history = state, clock = { 1000 }) as LiveFolderPairResult.Ready
        assertTrue(LivePreviewDisplay.project(result, profile, LiveConfigRead.Saved(c), true, state, 1000)
            is LivePreviewDisplayResult.Ready)
        assertEquals(LivePreviewDisplayResult.Unavailable(LivePreviewDisplayBlock.HISTORY_CHANGED),
            LivePreviewDisplay.project(result, profile, LiveConfigRead.Saved(c), true, state.copy(revision = 0), 1000))
        val p = result.preview
        val corrupt = FolderPairPreview(p.policy, p.limits, p.historyRevision, p.createdAtMs, p.expiresAtMs,
            p.summary.copy(estimatedTransferBytes = 1), p.page().rows.map { PreviewRecord(it, null) })
        val binding = LivePreviewDisplayBinding.capture(c, profile, corrupt, state)!!
        assertEquals(LivePreviewDisplayResult.Unavailable(LivePreviewDisplayBlock.INCONSISTENT),
            LivePreviewDisplay.project(LiveFolderPairResult.Ready(corrupt, binding), profile, LiveConfigRead.Saved(c), true, state, 1000))
    }

    @Test fun foregroundReviewRequiresSeparateConfirmationAdmissionAndOneUse() {
        val c = config()
        val state = FolderPairState(c.identity, 0, emptyMap(), null)
        val current = LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, state)
        fun review() = (LiveForegroundReview.review(profile, c, current, true, 1000)
            as LiveForegroundReviewResult.Reviewed).review
        assertEquals(LiveForegroundReviewResult.Blocked(LiveForegroundBlock.REVIEW_REQUIRED),
            LiveForegroundReview.review(profile, c, current, false, 1000))
        var calls = 0
        val port = ForegroundReadOnlyPreviewPort { config, admission, history, cancellation ->
            calls++
            assertEquals(c, config)
            assertEquals(state, history)
            LiveFolderPairPreviewRunner.run(config, admission, { profile }, { LiveConfigRead.Saved(c) },
                { endpoints(c) }, history, clock = { 1000 }, cancellation = cancellation)
        }
        fun confirm(r: LiveForegroundReview?, explicit: Boolean, admission: LivePreviewAdmission?) =
            LiveForegroundPreview.confirm(r, explicit, admission, { current }, { 1000 }, port)
        val r = review()
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.CONFIRMATION_REQUIRED), confirm(r, false, admit(c)))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.CONFIRMATION_REQUIRED), confirm(null, true, admit(c)))
        val token = admit(c)
        val rendered = confirm(r, true, token) as LiveForegroundPreviewResult.Ready
        assertEquals(1, rendered.display.overview.count(PairAction.CREATE_RIGHT))
        assertEquals(1, rendered.display.overview.count(PreviewCategory.BLOCKED))
        assertEquals(1, calls)
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.REVIEW_USED), confirm(r, true, admit(c)))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.ADMISSION_REQUIRED), confirm(review(), true, token))
        val denied = review()
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.ADMISSION_REQUIRED), confirm(denied, true, null))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.REVIEW_USED), confirm(denied, true, admit(c)))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.ADMISSION_REQUIRED),
            confirm(review(), true, admit(c.copy(remoteRootUri = "https://fixture.invalid/app/dav/changed/"))))
        assertEquals(1, calls)
    }

    @Test fun foregroundReviewFreshSnapshotDenialsNeverCallInjectedFacade() {
        val c = config()
        val state = FolderPairState(c.identity, 0, emptyMap(), null)
        val current = LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, state)
        fun review() = (LiveForegroundReview.review(profile, c, current, true, 1000)
            as LiveForegroundReviewResult.Reviewed).review
        val port = ForegroundReadOnlyPreviewPort { _, _, _, _ -> error("must not invoke preview") }
        val cases = listOf(
            LiveForegroundBlock.PROFILE_CHANGED to LiveForegroundCurrent(profile.copy(normalizedBaseUrl = "https://fixture.invalid/"), LiveConfigRead.Saved(c), true, state),
            LiveForegroundBlock.ENROLLMENT_UNAVAILABLE to LiveForegroundCurrent(profile, LiveConfigRead.Unavailable, true, state),
            LiveForegroundBlock.ENROLLMENT_CHANGED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c.copy(remoteRootUri = "https://fixture.invalid/app/dav/other/")), true, state),
            LiveForegroundBlock.LOCAL_GRANT_UNVERIFIED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), false, state),
            LiveForegroundBlock.HISTORY_UNVERIFIED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, null),
            LiveForegroundBlock.HISTORY_CHANGED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, state.copy(identity = c.identity.copy(rightRootId = "other")))
        )
        for ((reason, changed) in cases) {
            assertEquals(LiveForegroundReviewResult.Blocked(reason),
                LiveForegroundReview.review(profile, c, changed, true, 1000))
            assertEquals(LiveForegroundPreviewResult.Blocked(reason),
                LiveForegroundPreview.confirm(review(), true, admit(c), { changed }, { 1000 }, port))
        }
        val changedHistory = LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, state.copy(revision = 1))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.HISTORY_CHANGED),
            LiveForegroundPreview.confirm(review(), true, admit(c), { changedHistory }, { 1000 }, port))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.REVIEW_EXPIRED),
            LiveForegroundPreview.confirm(review(), true, admit(c, 121000), { current }, { 121000 }, port))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.CANCELLED),
            LiveForegroundPreview.confirm(review(), true, admit(c), { error("must not read") }, { 1000 }, port,
                cancellation = InventoryCancellation { true }))
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.METADATA_UNAVAILABLE),
            LiveForegroundPreview.confirm(review(), true, admit(c), { throw SecurityException() }, { 1000 }, port))
    }

    @Test fun foregroundReviewDiscardsStaleOrReplayedResultAfterInvocation() {
        val c = config()
        val history = FolderPairState(c.identity, 0, emptyMap(), null)
        val good = LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, history)
        fun review() = (LiveForegroundReview.review(profile, c, good, true, 1000)
            as LiveForegroundReviewResult.Reviewed).review
        fun actual(config: LiveFolderPairConfig, admission: LivePreviewAdmission, state: FolderPairState,
                   cancellation: InventoryCancellation, at: Long = 1000) =
            LiveFolderPairPreviewRunner.run(config, admission, { profile }, { LiveConfigRead.Saved(c) },
                { endpoints(c) }, state, clock = { at }, cancellation = cancellation)
        for ((reason, stale) in listOf(
            LiveForegroundBlock.PROFILE_CHANGED to LiveForegroundCurrent(profile.copy(normalizedBaseUrl = "https://fixture.invalid/"), LiveConfigRead.Saved(c), true, history),
            LiveForegroundBlock.LOCAL_GRANT_UNVERIFIED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), false, history),
            LiveForegroundBlock.HISTORY_CHANGED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c), true, history.copy(revision = 1)),
            LiveForegroundBlock.ENROLLMENT_CHANGED to LiveForegroundCurrent(profile, LiveConfigRead.Saved(c.copy(remoteRootUri = "https://fixture.invalid/app/dav/other/")), true, history))) {
            var reads = 0
            val port = ForegroundReadOnlyPreviewPort { cfg, admission, state, cancel -> actual(cfg, admission, state, cancel) }
            assertEquals(LiveForegroundPreviewResult.Blocked(reason),
                LiveForegroundPreview.confirm(review(), true, admit(c), { if (++reads == 1) good else stale }, { 1000 }, port))
        }
        var cancelled = false
        val cancelPort = ForegroundReadOnlyPreviewPort { cfg, admission, state, cancel ->
            actual(cfg, admission, state, cancel).also { cancelled = true }
        }
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.CANCELLED),
            LiveForegroundPreview.confirm(review(), true, admit(c), { good }, { 1000 }, cancelPort,
                cancellation = InventoryCancellation { cancelled }))
        val realPort = ForegroundReadOnlyPreviewPort { cfg, admission, state, cancel -> actual(cfg, admission, state, cancel) }
        var clockReads = 0
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.ADMISSION_REQUIRED),
            LiveForegroundPreview.confirm(review(), true, admit(c, 0), { good },
                { if (++clockReads == 1) 1000 else 120001 }, realPort))
        clockReads = 0
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.REVIEW_EXPIRED),
            LiveForegroundPreview.confirm(review(), true, admit(c), { good },
                { if (++clockReads == 1) 1000 else 121000 }, realPort))
        val old = actual(c, admit(c, 900), history, InventoryCancellation.NONE, 900) as LiveFolderPairResult.Ready
        val skipsConsume = ForegroundReadOnlyPreviewPort { _, _, _, _ -> old }
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.ADMISSION_NOT_CONSUMED),
            LiveForegroundPreview.confirm(review(), true, admit(c), { good }, { 1000 }, skipsConsume))
        val stalePort = ForegroundReadOnlyPreviewPort { cfg, admission, state, cancel ->
            actual(cfg, admission, state, cancel)
            old
        }
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.RESULT_STALE),
            LiveForegroundPreview.confirm(review(), true, admit(c), { good }, { 1000 }, stalePort))
        val unboundPort = ForegroundReadOnlyPreviewPort { cfg, admission, state, cancel ->
            val observed = actual(cfg, admission, state, cancel) as LiveFolderPairResult.Ready
            LiveFolderPairResult.Ready(observed.preview)
        }
        assertEquals(LiveForegroundPreviewResult.Blocked(LiveForegroundBlock.DISPLAY_UNAVAILABLE, LivePreviewDisplayBlock.BINDING_REQUIRED),
            LiveForegroundPreview.confirm(review(), true, admit(c), { good }, { 1000 }, unboundPort))
    }

    companion object {
        private fun generate(bits: Int): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()
        private val key by lazy { generate(2048) }
        private val otherKey by lazy { generate(2048) }
        private val weakKey by lazy { generate(1024) }
    }
}
