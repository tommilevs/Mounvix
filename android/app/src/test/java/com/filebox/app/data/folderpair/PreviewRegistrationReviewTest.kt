package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.util.Base64

class PreviewRegistrationReviewTest {
    private val profile = LiveProfileIdentity("a".repeat(64), "https://fixture.invalid/app/")
    private val config = LiveFolderPairConfig.enroll(profile,
        "content://com.android.externalstorage.documents/tree/primary%3AGranted",
        "https://fixture.invalid/app/dav/share/", "fixture-root",
        Base64.getEncoder().encodeToString(keys.first.public.encoded), PairDirection.BIDIRECTIONAL)
    private fun assessment(c: LiveFolderPairConfig = config, draft: PreviewPolicyDraft = PreviewPolicyDraft(optIn = true)) =
        PreviewPolicyDraftEditor.assess(profile, LiveConfigRead.Saved(c), c, draft)
    private fun stamp(c: PreviewPolicyDraftCandidate, reviewedConfig: LiveFolderPairConfig = config) =
        PreviewRegistrationReviewStamp.capture(PreviewPolicyDraftAssessment(PreviewPolicyDraftStatus.READY_FOR_REVIEW, c),
            profile, LiveConfigRead.Saved(reviewedConfig))!!
    private fun prepare(c: PreviewPolicyDraftCandidate, reviewed: PreviewRegistrationReviewStamp? = stamp(c),
        confirmed: Boolean = true, p: LiveProfileIdentity? = profile, read: LiveConfigRead = LiveConfigRead.Saved(config),
        grant: Boolean = true) = PreviewRegistrationReview.prepare(reviewed, c, confirmed, p, read, grant)
    private fun blocked(result: PreviewRegistrationPreparation, reason: PreviewRegistrationReviewBlock) =
        assertEquals(PreviewRegistrationPreparation.Blocked(reason), result)

    @Test fun explicitSeparateConfirmationFreshProfileConfigAndGrantRequired() {
        val a = assessment()
        val c = a.candidate!!
        val reviewed = PreviewRegistrationReviewStamp.capture(a, profile, LiveConfigRead.Saved(config))!!
        assertNull(PreviewRegistrationReviewStamp.capture(assessment(draft = PreviewPolicyDraft()), profile, LiveConfigRead.Saved(config)))
        blocked(prepare(c, reviewed, confirmed = false), PreviewRegistrationReviewBlock.CONFIRMATION_REQUIRED)
        blocked(prepare(c, null), PreviewRegistrationReviewBlock.CONFIRMATION_REQUIRED)
        blocked(prepare(c, reviewed, p = null), PreviewRegistrationReviewBlock.PROFILE_REQUIRED)
        for (read in listOf(LiveConfigRead.Unavailable, LiveConfigRead.Missing))
            blocked(prepare(c, reviewed, read = read), PreviewRegistrationReviewBlock.ENROLLMENT_UNAVAILABLE)
        blocked(prepare(c, reviewed, p = profile.copy(key = "b".repeat(64))), PreviewRegistrationReviewBlock.ENROLLMENT_CHANGED)
        blocked(prepare(c, reviewed, p = profile.copy(normalizedBaseUrl = "https://fixture.invalid/")), PreviewRegistrationReviewBlock.ENROLLMENT_CHANGED)
        blocked(prepare(c, reviewed, grant = false), PreviewRegistrationReviewBlock.LOCAL_GRANT_UNVERIFIED)
        val ready = prepare(c, reviewed) as PreviewRegistrationPreparation.ReadyForReview
        assertEquals(c, ready.candidate)
        assertEquals(c.spec.policy().fingerprint, ready.candidate.spec.policy().fingerprint)
    }

    @Test fun sameIdentityDirectionButRotatedUriOrPublicPinRequiresNewReview() {
        val c = assessment().candidate!!
        val reviewed = stamp(c)
        val rotated = listOf(config.copy(remoteRootUri = "https://fixture.invalid/app/dav/other/"),
            config.copy(publicPinBase64 = Base64.getEncoder().encodeToString(keys.second.public.encoded)))
        for (changed in rotated) {
            assertEquals(config.identity, changed.identity)
            assertEquals(config.direction, changed.direction)
            blocked(prepare(c, reviewed, read = LiveConfigRead.Saved(changed)), PreviewRegistrationReviewBlock.ENROLLMENT_CHANGED)
            // Even a freshly rebuilt candidate with the same policy fingerprint
            // cannot be confirmed using the old reviewed enrollment identity.
            val replacement = assessment(changed).candidate!!
            assertEquals(c.spec.policy().fingerprint, replacement.spec.policy().fingerprint)
            blocked(prepare(replacement, reviewed, read = LiveConfigRead.Saved(changed)), PreviewRegistrationReviewBlock.REVIEW_CHANGED)
            assertTrue(prepare(replacement, stamp(replacement, changed), read = LiveConfigRead.Saved(changed)) is
                PreviewRegistrationPreparation.ReadyForReview)
        }
    }

    @Test fun validButChangedPolicyCannotReuseReviewedStampAndInvalidSpecsFailClosed() {
        val c = assessment().candidate!!
        val reviewed = stamp(c)
        val changed = listOf(c.spec.copy(requireCharging = true), c.spec.copy(requireWifi = false),
            c.spec.copy(utcWindow = PreviewUtcWindow(1, 0, 1)))
        for (spec in changed)
            blocked(prepare(c.copy(spec = spec), reviewed), PreviewRegistrationReviewBlock.REVIEW_CHANGED)
        val invalid = c.copy(spec = c.spec.copy(debounceMs = 0))
        assertNull(PreviewRegistrationReviewStamp.capture(
            PreviewPolicyDraftAssessment(PreviewPolicyDraftStatus.READY_FOR_REVIEW, invalid), profile, LiveConfigRead.Saved(config)))
        blocked(prepare(invalid, reviewed), PreviewRegistrationReviewBlock.POLICY_INVALID)
        val invalidFilter = c.copy(spec = c.spec.copy(filter = PairFilter(minBytes = 1)))
        blocked(prepare(invalidFilter, reviewed), PreviewRegistrationReviewBlock.POLICY_INVALID)
    }

    @Test fun mutablePolicyInputCannotChangeReviewedIdentityOrReturnedSnapshot() {
        val source = linkedSetOf(SsidFingerprint.fromExactBytes(byteArrayOf(1)))
        val c = assessment().candidate!!.let { it.copy(spec = it.spec.copy(ssids = source)) }
        val stamp = stamp(c)
        val ready = prepare(c, stamp) as PreviewRegistrationPreparation.ReadyForReview
        val exact = ready.candidate.spec.policy().fingerprint
        source.add(SsidFingerprint.fromExactBytes(byteArrayOf(2)))
        assertEquals(1, ready.candidate.spec.ssids.size)
        assertEquals(exact, ready.candidate.spec.policy().fingerprint)
        blocked(prepare(c, stamp), PreviewRegistrationReviewBlock.REVIEW_CHANGED)
        source.clear() // removing the restriction is also a changed review
        blocked(prepare(c, stamp), PreviewRegistrationReviewBlock.REVIEW_CHANGED)
    }

    companion object {
        private val keys by lazy {
            val generator = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
            generator.generateKeyPair() to generator.generateKeyPair()
        }
    }
}
