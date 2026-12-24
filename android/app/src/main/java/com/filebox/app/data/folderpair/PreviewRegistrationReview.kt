package com.mounvix.app.data.folderpair

/** Non-authoritative, ephemeral identity of the exact reviewed candidate.
 * Capture once when showing the validated draft, never regenerate to accept
 * changed inputs. Neither the stamp nor a successful decision grants access,
 * registers work, or substitutes for the coordinator's fresh registry checks.
 */
internal class PreviewRegistrationReviewStamp private constructor(
    private val profile: LiveProfileIdentity,
    private val enrollmentDigest: String,
    private val policyFingerprint: String
) {
    internal fun matchesProfile(current: LiveProfileIdentity) = current == profile

    internal fun matches(candidate: PreviewPolicyDraftCandidate, fingerprint: String) =
        candidate.profileKey == profile.key && candidate.enrollmentDigest == enrollmentDigest &&
            fingerprint == policyFingerprint

    companion object {
        fun capture(assessment: PreviewPolicyDraftAssessment, profile: LiveProfileIdentity,
                    current: LiveConfigRead): PreviewRegistrationReviewStamp? {
            if (assessment.status != PreviewPolicyDraftStatus.READY_FOR_REVIEW) return null
            val candidate = assessment.candidate ?: return null
            if (!candidate.matches(profile, current)) return null
            val exact = canonicalReviewedPolicy(candidate) ?: return null
            return PreviewRegistrationReviewStamp(profile, candidate.enrollmentDigest, exact.second)
        }
    }
}

internal enum class PreviewRegistrationReviewBlock {
    CONFIRMATION_REQUIRED, PROFILE_REQUIRED, ENROLLMENT_UNAVAILABLE,
    ENROLLMENT_CHANGED, LOCAL_GRANT_UNVERIFIED, POLICY_INVALID, REVIEW_CHANGED
}

internal sealed interface PreviewRegistrationPreparation {
    data class Blocked(val reason: PreviewRegistrationReviewBlock) : PreviewRegistrationPreparation
    /** Exact detached snapshot for further review only, not a work token. */
    data class ReadyForReview(val candidate: PreviewPolicyDraftCandidate) : PreviewRegistrationPreparation
}

internal object PreviewRegistrationReview {
    /** Pure decision. All current inputs must come from a fresh local read at
     * the separately explicit confirmation; there is no platform/registry/
     * journal port here. A later caller must still revalidate before any real
     * registration, and the existing coordinator never migrates policy.
     */
    fun prepare(
        reviewed: PreviewRegistrationReviewStamp?,
        candidate: PreviewPolicyDraftCandidate,
        explicitConfirmation: Boolean,
        currentProfile: LiveProfileIdentity?,
        currentConfig: LiveConfigRead,
        localReadGrantVerified: Boolean
    ): PreviewRegistrationPreparation {
        fun blocked(reason: PreviewRegistrationReviewBlock) = PreviewRegistrationPreparation.Blocked(reason)
        if (!explicitConfirmation || reviewed == null)
            return blocked(PreviewRegistrationReviewBlock.CONFIRMATION_REQUIRED)
        if (currentProfile == null) return blocked(PreviewRegistrationReviewBlock.PROFILE_REQUIRED)
        if (currentConfig !is LiveConfigRead.Saved)
            return blocked(PreviewRegistrationReviewBlock.ENROLLMENT_UNAVAILABLE)
        if (!reviewed.matchesProfile(currentProfile) || !candidate.matches(currentProfile, currentConfig))
            return blocked(PreviewRegistrationReviewBlock.ENROLLMENT_CHANGED)
        if (!localReadGrantVerified) return blocked(PreviewRegistrationReviewBlock.LOCAL_GRANT_UNVERIFIED)
        val (spec, fingerprint) = canonicalReviewedPolicy(candidate)
            ?: return blocked(PreviewRegistrationReviewBlock.POLICY_INVALID)
        if (!reviewed.matches(candidate, fingerprint))
            return blocked(PreviewRegistrationReviewBlock.REVIEW_CHANGED)
        return PreviewRegistrationPreparation.ReadyForReview(candidate.copy(spec = spec))
    }
}

/** Reuse the coordinator's canonical reconstruction, not another policy parser.
 * Copy the bounded collections into a new spec so mutable caller inputs cannot
 * change the returned snapshot or the review stamp after preparation.
 */
private fun canonicalReviewedPolicy(candidate: PreviewPolicyDraftCandidate): Pair<PreviewWorkPolicySpec, String>? {
    return try {
        if (!FolderPairDemoConfig.validProfileKey(candidate.profileKey) ||
            !FolderPairDemoConfig.validProfileKey(candidate.enrollmentDigest) ||
            !validWorkId(candidate.spec.identity.pairId)) return null
        val policy = candidate.spec.policy()
        val canonical = PreviewWorkPolicySpec.from(policy)
        if (canonical != candidate.spec) return null
        canonical to policy.fingerprint
    } catch (_: RuntimeException) { null }
}
