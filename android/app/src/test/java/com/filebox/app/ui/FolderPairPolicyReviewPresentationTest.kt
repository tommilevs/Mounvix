package com.mounvix.app.ui

import com.mounvix.app.data.folderpair.*
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.util.Base64

class FolderPairPolicyReviewPresentationTest {
    private val profile = LiveProfileIdentity("a".repeat(64), "https://fixture.invalid/app/")
    private val config = LiveFolderPairConfig.enroll(profile,
        "content://com.android.externalstorage.documents/tree/primary%3AGranted",
        "https://fixture.invalid/app/dav/share/", "fixture-root",
        Base64.getEncoder().encodeToString(key.public.encoded), PairDirection.BIDIRECTIONAL)
    private fun review(draft: PreviewPolicyDraft) = reviewPolicyDraft(profile, config, PolicyReviewCurrent(profile, LiveConfigRead.Saved(config), true), draft)

    @Test fun summaryUsesRealValidatedSpecAndNeverRawSsidOrHash() {
        val raw = " Exact fixture "
        val result = review(PreviewPolicyDraft(optIn = true, requireCharging = true, restrictSsids = true,
            ssidNames = policyReviewNames(raw + "\nSecond"), restrictUtcWindow = true,
            utcDaysMask = 65, utcStart = "09:00", utcEnd = "24:00"))
        assertEquals(PreviewPolicyDraftStatus.READY_FOR_REVIEW, result.status)
        val lines = result.lines.joinToString("\n")
        assertTrue(lines.contains("Пн, Вс 09:00–24:00"))
        assertTrue(lines.contains("SSID: 2"))
        assertTrue(lines.contains("не зарегистрирован"))
        assertTrue(lines.contains("Зарядка: требуется"))
        assertFalse(lines.contains(raw))
        assertFalse(lines.contains(SsidFingerprint.fromExactBytes(raw.toByteArray()).sha256))
        assertFalse(lines.contains(config.remoteRootUri))
    }

    @Test fun exactWhitespaceAndInvalidInputsNeverProduceSummary() {
        assertEquals(listOf(" A ", "B", ""), policyReviewNames(" A \nB\n"))
        assertEquals(emptyList<String>(), policyReviewNames(""))
        val invalid = review(PreviewPolicyDraft(optIn = true, restrictSsids = true, ssidNames = policyReviewNames("A\n")))
        assertEquals(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID, invalid.status)
        assertFalse(invalid.lines.joinToString().contains("Черновик проверен"))
        assertEquals(PreviewPolicyDraftStatus.OPT_IN_REQUIRED, review(PreviewPolicyDraft()).status)
        assertEquals(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID,
            review(PreviewPolicyDraft(optIn = true, restrictUtcWindow = true, utcDaysMask = 1,
                utcStart = "22:00", utcEnd = "01:00")).status)
    }

    @Test fun staleExactProfileAndEnrollmentNeverReturnReviewedDisplay() {
        val draft = PreviewPolicyDraft(optIn = true)
        val changedProfile = profile.copy(key = "b".repeat(64))
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED,
            reviewPolicyDraft(profile, config, PolicyReviewCurrent(changedProfile, LiveConfigRead.Saved(config), false), draft).status)
        val changedPair = config.copy(direction = PairDirection.LEFT_TO_RIGHT)
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED,
            reviewPolicyDraft(profile, config, PolicyReviewCurrent(profile, LiveConfigRead.Saved(changedPair), false), draft).status)
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE,
            reviewPolicyDraft(profile, config, PolicyReviewCurrent(profile, LiveConfigRead.Unavailable, false), draft).status)
        assertEquals(PreviewPolicyDraftStatus.PROFILE_REQUIRED,
            reviewPolicyDraft(profile, config, PolicyReviewCurrent(null, LiveConfigRead.Missing, false), draft).status)
    }
    @Test fun revokedOrUnknownGrantInvalidatesEvenInvalidDraftAndNoPositiveSummary() {
        for (draft in listOf(PreviewPolicyDraft(optIn = true), PreviewPolicyDraft(optIn = true, restrictSsids = true))) {
            val result = reviewPolicyDraft(profile, config, PolicyReviewCurrent(profile, LiveConfigRead.Saved(config), false), draft)
            assertEquals(PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED, result.status)
            assertTrue(result.resetsDraft)
            assertTrue(result.lines.single().contains("разрешение на чтение"))
            assertFalse(result.lines.joinToString().contains("Черновик проверен"))
        }
        assertFalse(review(PreviewPolicyDraft(optIn = true)).resetsDraft)
        assertFalse(review(PreviewPolicyDraft(optIn = true, restrictSsids = true)).resetsDraft)
    }

    @Test fun freshGrantChecksExactPairBetweenIdentityReadsAndNeverOtherProfileOrPair() {
        val calls = mutableListOf<String>()
        val record = LiveConfigRead.Saved(config)
        val ready = readPolicyReviewCurrent(profile, config,
            { calls += "profile"; profile }, { calls += "config"; record },
            { checked -> assertEquals(config, checked); calls += "grant"; true },
            { pairId -> assertEquals(config.pairId, pairId); calls += "registry"; PreviewRegistrationRead.Missing })
        assertEquals(listOf("profile", "config", "grant", "profile", "config", "profile", "registry", "profile", "config", "profile"), calls)
        assertTrue(ready.localReadGrantVerified)
        assertEquals(PreviewPolicyDraftStatus.READY_FOR_REVIEW,
            reviewPolicyDraft(profile, config, ready, PreviewPolicyDraft(optIn = true)).status)
        for (check in listOf<() -> Boolean>({ false }, { throw SecurityException() })) {
            val unknown = readPolicyReviewCurrent(profile, config, { profile }, { record }, { check() }, { error("must not read registry after unverified grant") })
            assertEquals(PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED,
                reviewPolicyDraft(profile, config, unknown, PreviewPolicyDraft(optIn = true)).status)
        }
        val other = profile.copy(key = "b".repeat(64))
        val wrongProfile = readPolicyReviewCurrent(profile, config, { other },
            { error("must not read unrelated profile") }, { error("must not check unrelated grant") }, { error("must not read unrelated registry") })
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED,
            reviewPolicyDraft(profile, config, wrongProfile, PreviewPolicyDraft(optIn = true)).status)
        val changed = LiveConfigRead.Saved(config.copy(direction = PairDirection.LEFT_TO_RIGHT))
        val wrongPair = readPolicyReviewCurrent(profile, config, { profile }, { changed }, { error("must not check changed pair") }, { error("must not read changed pair registry") })
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED,
            reviewPolicyDraft(profile, config, wrongPair, PreviewPolicyDraft(optIn = true)).status)
    }

    @Test fun pairOrProfileChangedDuringGrantedReadStillInvalidates() {
        val original = LiveConfigRead.Saved(config)
        val changed = LiveConfigRead.Saved(config.copy(remoteRootUri = "https://fixture.invalid/app/dav/changed/"))
        var configReads = 0
        val changedPair = readPolicyReviewCurrent(profile, config, { profile },
            { if (configReads++ == 0) original else changed }, { true }, { error("must not read changed pair registry") })
        assertFalse(changedPair.localReadGrantVerified)
        val candidate = reviewPolicyDraft(profile, config, changedPair, PreviewPolicyDraft(optIn = true))
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED, candidate.status)
        assertTrue(candidate.resetsDraft)
        var profileReads = 0
        val changedProfile = readPolicyReviewCurrent(profile, config,
            { if (profileReads++ == 0) profile else profile.copy(key = "b".repeat(64)) },
            { original }, { true }, { error("must not read changed profile registry") })
        assertFalse(changedProfile.localReadGrantVerified)
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED,
            reviewPolicyDraft(profile, config, changedProfile, PreviewPolicyDraft(optIn = true)).status)
    }

    @Test fun exactRegistryComparisonDistinguishesFourAdvisoryStatesWithoutActiveClaim() {
        val draft = PreviewPolicyDraft(optIn = true, restrictSsids = true, ssidNames = listOf("private fixture"))
        val spec = PreviewPolicyDraftEditor.assess(profile, LiveConfigRead.Saved(config), config, draft).candidate!!.spec
        val reg = PreviewWorkRegistration(profile.key, enrollmentFingerprint(config), spec,
            "ab0399f1-0fb1-45ab-8d24-0f4390ce2789", true, 0, 1000)
        fun display(read: PreviewRegistrationRead) = reviewPolicyDraft(profile, config,
            PolicyReviewCurrent(profile, LiveConfigRead.Saved(config), true, read), draft)
        val missing = display(PreviewRegistrationRead.Missing)
        assertEquals(PreviewRegistrationCompatibility.NO_RECORD, missing.registrationCompatibility)
        assertTrue(missing.lines.any { it.contains("отсутствует") })
        for (active in listOf(true, false)) {
            val same = display(PreviewRegistrationRead.Saved(reg.copy(active = active)))
            assertEquals(PreviewRegistrationCompatibility.MATCHES, same.registrationCompatibility)
            assertTrue(same.lines.any { it.contains("не статус фоновой задачи") })
        }
        // Equal SSID count is not equal exact policy.
        val changedSpec = spec.copy(ssids = setOf(SsidFingerprint.fromExactBytes(byteArrayOf(2))))
        val changed = display(PreviewRegistrationRead.Saved(reg.copy(spec = changedSpec)))
        assertEquals(PreviewRegistrationCompatibility.DIFFERENT, changed.registrationCompatibility)
        assertTrue(changed.lines.any { it.contains("Автоматическая замена запрещена") })
        val changedRoot = display(PreviewRegistrationRead.Saved(reg.copy(enrollmentDigest =
            enrollmentFingerprint(config.copy(remoteRootUri = "https://fixture.invalid/app/dav/other/")))))
        assertEquals(PreviewRegistrationCompatibility.DIFFERENT, changedRoot.registrationCompatibility)
        val unknown = display(PreviewRegistrationRead.Unavailable)
        assertEquals(PreviewRegistrationCompatibility.UNAVAILABLE, unknown.registrationCompatibility)
        assertTrue(unknown.lines.any { it.contains("Состояние неизвестно") })
        for (shown in listOf(missing, changed, changedRoot, unknown)) {
            assertEquals(PreviewPolicyDraftStatus.READY_FOR_REVIEW, shown.status) // input validation only
            val joined = shown.lines.joinToString()
            assertFalse(joined.contains("private fixture"))
            assertFalse(joined.contains(reg.registrationId))
            assertFalse(joined.contains(spec.ssids.single().sha256))
            assertFalse(joined.contains(reg.enrollmentDigest))
        }
    }

    @Test fun registryReadIsExactOnceAfterGrantAndStalenessSuppressesComparison() {
        val record = LiveConfigRead.Saved(config)
        var reads = 0
        val unknown = readPolicyReviewCurrent(profile, config, { profile }, { record }, { true },
            { pairId -> assertEquals(config.pairId, pairId); reads++; throw SecurityException() })
        assertEquals(1, reads)
        assertEquals(PreviewRegistrationCompatibility.UNAVAILABLE,
            reviewPolicyDraft(profile, config, unknown, PreviewPolicyDraft(optIn = true)).registrationCompatibility)
        var current = record
        val changed = readPolicyReviewCurrent(profile, config, { profile }, { current }, { true },
            { pairId -> assertEquals(config.pairId, pairId); current = LiveConfigRead.Saved(config.copy(direction = PairDirection.LEFT_TO_RIGHT)); PreviewRegistrationRead.Missing })
        val blocked = reviewPolicyDraft(profile, config, changed, PreviewPolicyDraft(optIn = true))
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED, blocked.status)
        assertNull(blocked.registrationCompatibility)
        assertTrue(blocked.resetsDraft)
    }

    companion object {
        private val key by lazy { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }
    }
}
