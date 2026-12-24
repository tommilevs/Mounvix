package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.util.Base64

class PreviewPolicyDraftEditorTest {
    private val profile = LiveProfileIdentity("a".repeat(64), "https://fixture.invalid/app/")
    private val config = LiveFolderPairConfig.enroll(profile,
        "content://com.android.externalstorage.documents/tree/primary%3AGranted",
        "https://fixture.invalid/app/dav/share/", "fixture-root",
        Base64.getEncoder().encodeToString(key.public.encoded), PairDirection.BIDIRECTIONAL)
    private fun assess(draft: PreviewPolicyDraft) =
        PreviewPolicyDraftEditor.assess(profile, LiveConfigRead.Saved(config), config, draft)

    @Test fun explicitReviewOnlyAndExactLegacyDefaults() {
        assertEquals(PreviewPolicyDraftStatus.OPT_IN_REQUIRED, assess(PreviewPolicyDraft()).status)
        assertNull(assess(PreviewPolicyDraft()).candidate)
        val ready = assess(PreviewPolicyDraft(optIn = true))
        assertEquals(PreviewPolicyDraftStatus.READY_FOR_REVIEW, ready.status)
        val candidate = ready.candidate!!
        val old = FolderPairPreviewSchedulePolicy(config.identity, config.direction,
            FolderPairRuleSettings.create(config.identity), enabled = true)
        assertEquals(old.fingerprint, candidate.spec.policy().fingerprint)
        assertTrue(candidate.matches(profile, LiveConfigRead.Saved(config)))
        assertFalse(candidate.matches(profile, LiveConfigRead.Missing))
        assertFalse(candidate.matches(profile, LiveConfigRead.Saved(config.copy(direction = PairDirection.LEFT_TO_RIGHT))))
        assertFalse(candidate.matches(profile.copy(key = "b".repeat(64)), LiveConfigRead.Saved(config)))
    }

    @Test fun staleEnrollmentAndUnavailableFailClosed() {
        val draft = PreviewPolicyDraft(optIn = true)
        for (read in listOf(LiveConfigRead.Unavailable, LiveConfigRead.Missing)) {
            val blocked = PreviewPolicyDraftEditor.assess(profile, read, config, draft)
            assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE, blocked.status)
            assertNull(blocked.candidate)
        }
        val blocked = PreviewPolicyDraftEditor.assess(profile, LiveConfigRead.Saved(config.copy(remoteRootId = "changed")), config, draft)
        assertEquals(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED, blocked.status)
        assertNull(blocked.candidate)
        assertEquals(PreviewPolicyDraftStatus.PROFILE_REQUIRED,
            PreviewPolicyDraftEditor.assess(null, LiveConfigRead.Saved(config), config, draft).status)
    }

    @Test fun strictUtcWindowAndNoImplicitWidening() {
        val valid = assess(PreviewPolicyDraft(optIn = true, requireCharging = true, restrictUtcWindow = true,
            utcDaysMask = 127, utcStart = "00:00", utcEnd = "24:00")).candidate!!.spec.policy()
        assertTrue(valid.requireCharging)
        assertEquals(PreviewUtcWindow(127, 0, 1440), valid.utcWindow)
        for ((start, end) in listOf("24:00" to "24:00", "23:59" to "00:00", "12:00" to "12:00",
            "9:00" to "10:00", "09:00" to "10:60", "09:00 " to "10:00", "09:00" to "24:01")) {
            val blocked = assess(PreviewPolicyDraft(optIn = true, restrictUtcWindow = true,
                utcDaysMask = 1, utcStart = start, utcEnd = end))
            assertEquals(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID, blocked.status)
            assertNull(blocked.candidate)
        }
        for (days in listOf(-1, 0, 128)) assertEquals(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID,
            assess(PreviewPolicyDraft(optIn = true, restrictUtcWindow = true, utcDaysMask = days,
                utcStart = "00:00", utcEnd = "00:01")).status)
        assertEquals(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID,
            assess(PreviewPolicyDraft(optIn = true, utcDaysMask = 1)).status)
    }

    @Test fun exactSsidBytesAndRejectedRestrictionNeverBecomesUnrestricted() {
        val names = listOf(" Lab ", "lab", "\u00e9".repeat(16))
        val policy = assess(PreviewPolicyDraft(optIn = true, restrictSsids = true, ssidNames = names)).candidate!!.spec.policy()
        assertEquals(names.map { SsidFingerprint.fromExactBytes(it.toByteArray(Charsets.UTF_8)) }.toSet(), policy.allowedSsids)
        assertTrue(policy.requireWifi)
        for (invalid in listOf(emptyList(), listOf(""), listOf(" "), listOf("<unknown ssid>"),
            listOf("\"Lab\""), listOf("bad\n"), listOf("\uD800"), listOf("\u00e9".repeat(17)),
            listOf("Lab", "Lab"), (1..17).map { it.toString() })) {
            val blocked = assess(PreviewPolicyDraft(optIn = true, restrictSsids = true, ssidNames = invalid))
            assertEquals(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID, blocked.status)
            assertNull(blocked.candidate)
        }
        assertEquals(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID,
            assess(PreviewPolicyDraft(optIn = true, restrictSsids = true, requireWifi = false, ssidNames = listOf("Lab"))).status)
        assertEquals(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID,
            assess(PreviewPolicyDraft(optIn = true, ssidNames = listOf("Lab"))).status)
    }

    companion object {
        private val key by lazy { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }
    }
}
