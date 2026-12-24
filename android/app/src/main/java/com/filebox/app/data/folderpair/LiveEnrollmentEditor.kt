package com.mounvix.app.data.folderpair

import java.security.MessageDigest
import java.util.Base64

internal enum class EnrollmentGrant {
    NONE, PICKED_READ_PERSISTABLE, PERSISTED_READ
}

internal data class LiveEnrollmentDraft(
    val treeUri: String = "",
    val grant: EnrollmentGrant = EnrollmentGrant.NONE,
    val remoteRootUri: String = "",
    val remoteRootId: String = "",
    val publicPin: String = "",
    val direction: PairDirection = PairDirection.BIDIRECTIONAL,
    val pinConfirmedOutOfBand: Boolean = false,
    val replacementConfirmed: Boolean = false
) {
    companion object {
        fun from(saved: LiveConfigRead, grant: EnrollmentGrant): LiveEnrollmentDraft =
            (saved as? LiveConfigRead.Saved)?.config?.let {
                LiveEnrollmentDraft(it.safTreeUri, grant, it.remoteRootUri, it.remoteRootId, it.publicPinBase64, it.direction)
            } ?: LiveEnrollmentDraft()
    }
}

internal enum class EnrollmentValidation {
    PROFILE_REQUIRED, RECORD_UNAVAILABLE, TREE_REQUIRED, TREE_INVALID, READ_GRANT_REQUIRED,
    ROOT_URI_INVALID, ROOT_ID_INVALID, PUBLIC_PIN_INVALID, ROOT_OUTSIDE_PROFILE,
    PIN_CONFIRMATION_REQUIRED, REPLACEMENT_CONFIRMATION_REQUIRED, READY
}

internal data class LiveEnrollmentAssessment(
    val status: EnrollmentValidation,
    val publicFingerprint: String? = null,
    val candidate: LiveFolderPairConfig? = null,
    val replacesEnrollment: Boolean = false
)

/** Pure form validation: does not acquire a grant, write config, mint a live
 * preview admission, probe a server, or use credentials. A positive result
 * allows only subsequent explicit metadata Save (rechecked against profile/grant).
 */
internal object LiveEnrollmentEditor {
    fun assess(profile: LiveProfileIdentity?, saved: LiveConfigRead, draft: LiveEnrollmentDraft): LiveEnrollmentAssessment {
        fun blocked(status: EnrollmentValidation, fingerprint: String? = null, replaces: Boolean = false) =
            LiveEnrollmentAssessment(status, fingerprint, replacesEnrollment = replaces)
        if (profile == null) return blocked(EnrollmentValidation.PROFILE_REQUIRED)
        val old = (saved as? LiveConfigRead.Saved)?.config
        if (saved == LiveConfigRead.Unavailable || old?.profileKey?.let { it != profile.key } == true)
            return blocked(EnrollmentValidation.RECORD_UNAVAILABLE)
        if (draft.treeUri.isBlank()) return blocked(EnrollmentValidation.TREE_REQUIRED)
        try { LiveFolderPairConfig.parseSafTree(draft.treeUri) }
        catch (_: Exception) { return blocked(EnrollmentValidation.TREE_INVALID) }
        if (draft.grant == EnrollmentGrant.NONE) return blocked(EnrollmentValidation.READ_GRANT_REQUIRED)
        try { LiveFolderPairConfig.canonicalHttpsRoot(draft.remoteRootUri) }
        catch (_: Exception) { return blocked(EnrollmentValidation.ROOT_URI_INVALID) }
        if (draft.remoteRootId.isBlank() || draft.remoteRootId.length > 512 || draft.remoteRootId.any { it.isISOControl() })
            return blocked(EnrollmentValidation.ROOT_ID_INVALID)
        val pin = try { LiveFolderPairConfig.importPublicPin(draft.publicPin) }
        catch (_: Exception) { return blocked(EnrollmentValidation.PUBLIC_PIN_INVALID) }
        val fingerprint = MessageDigest.getInstance("SHA-256").digest(Base64.getDecoder().decode(pin))
            .joinToString(":") { "%02X".format(it.toInt() and 255) }
        val same = old != null && old.safTreeUri == draft.treeUri && old.remoteRootUri == draft.remoteRootUri &&
            old.remoteRootId == draft.remoteRootId && old.publicPinBase64 == pin
        val candidate = try {
            if (same) old!!.copy(direction = draft.direction)
            else LiveFolderPairConfig.enroll(profile, draft.treeUri, draft.remoteRootUri, draft.remoteRootId, pin, draft.direction)
        } catch (_: Exception) { return blocked(EnrollmentValidation.ROOT_OUTSIDE_PROFILE, fingerprint) }
        if (!candidate.matchesProfile(profile)) return blocked(EnrollmentValidation.ROOT_OUTSIDE_PROFILE, fingerprint)
        val replaces = old != null && !same
        if (!same && !draft.pinConfirmedOutOfBand)
            return blocked(EnrollmentValidation.PIN_CONFIRMATION_REQUIRED, fingerprint, replaces)
        if (replaces && !draft.replacementConfirmed)
            return blocked(EnrollmentValidation.REPLACEMENT_CONFIRMATION_REQUIRED, fingerprint, true)
        return LiveEnrollmentAssessment(EnrollmentValidation.READY, fingerprint, candidate, replaces)
    }
}
