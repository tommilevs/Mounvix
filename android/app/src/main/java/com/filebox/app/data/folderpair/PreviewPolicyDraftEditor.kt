package com.mounvix.app.data.folderpair

import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction

/** Ephemeral inputs for a proposed preview-only schedule, never a registration.
 * SSID text represents exact UTF-8 bytes, not an observed network or a platform
 * display string. Do not log or persist the draft.
 */
internal class PreviewPolicyDraft(
    val optIn: Boolean = false,
    val requireWifi: Boolean = true,
    val requireCharging: Boolean = false,
    val restrictSsids: Boolean = false,
    val ssidNames: List<String> = emptyList(),
    val restrictUtcWindow: Boolean = false,
    val utcDaysMask: Int = 0,
    val utcStart: String = "",
    val utcEnd: String = ""
)

internal enum class PreviewPolicyDraftStatus {
    OPT_IN_REQUIRED, PROFILE_REQUIRED, ENROLLMENT_UNAVAILABLE, ENROLLMENT_CHANGED,
    SSID_RESTRICTION_INVALID, UTC_WINDOW_INVALID, READY_FOR_REVIEW,
    LOCAL_GRANT_UNVERIFIED // explicit saved-pair review context; not a provider probe
}

/** A candidate is bound to the exact reviewed enrollment. It conveys neither
 * environmental proof nor route admission, and does not schedule anything.
 */
internal data class PreviewPolicyDraftCandidate(
    val profileKey: String,
    val enrollmentDigest: String,
    val spec: PreviewWorkPolicySpec
) {
    fun matches(profile: LiveProfileIdentity, current: LiveConfigRead): Boolean {
        val config = (current as? LiveConfigRead.Saved)?.config ?: return false
        return profile.key == profileKey && config.matchesProfile(profile) &&
            spec.identity == config.identity && spec.direction == config.direction &&
            enrollmentFingerprint(config) == enrollmentDigest
    }
}

internal data class PreviewPolicyDraftAssessment(
    val status: PreviewPolicyDraftStatus,
    val candidate: PreviewPolicyDraftCandidate? = null
)

internal object PreviewPolicyDraftEditor {
    fun assess(
        profile: LiveProfileIdentity?,
        current: LiveConfigRead,
        reviewed: LiveFolderPairConfig,
        draft: PreviewPolicyDraft
    ): PreviewPolicyDraftAssessment {
        fun blocked(status: PreviewPolicyDraftStatus) = PreviewPolicyDraftAssessment(status)
        if (!draft.optIn) return blocked(PreviewPolicyDraftStatus.OPT_IN_REQUIRED)
        if (profile == null) return blocked(PreviewPolicyDraftStatus.PROFILE_REQUIRED)
        val config = (current as? LiveConfigRead.Saved)?.config
            ?: return blocked(PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE)
        if (config != reviewed || !config.matchesProfile(profile))
            return blocked(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED)
        val ssids = if (!draft.restrictSsids) {
            if (draft.ssidNames.isNotEmpty()) return blocked(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID)
            emptySet()
        } else {
            if (!draft.requireWifi || draft.ssidNames.size !in 1..16)
                return blocked(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID)
            val parsed = draft.ssidNames.map {
                parseSsid(it) ?: return blocked(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID)
            }.toSet()
            if (parsed.size != draft.ssidNames.size)
                return blocked(PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID)
            parsed
        }
        val window = if (!draft.restrictUtcWindow) {
            if (draft.utcDaysMask != 0 || draft.utcStart.isNotEmpty() || draft.utcEnd.isNotEmpty())
                return blocked(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID)
            null
        } else {
            val start = parseMinute(draft.utcStart, false)
                ?: return blocked(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID)
            val end = parseMinute(draft.utcEnd, true)
                ?: return blocked(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID)
            if (draft.utcDaysMask !in 1..127 || end <= start)
                return blocked(PreviewPolicyDraftStatus.UTC_WINDOW_INVALID)
            PreviewUtcWindow(draft.utcDaysMask, start, end)
        }
        val policy = FolderPairPreviewSchedulePolicy(config.identity, config.direction,
            FolderPairRuleSettings.create(config.identity), enabled = true,
            requireWifi = draft.requireWifi, requireCharging = draft.requireCharging,
            allowedSsids = ssids, utcWindow = window)
        return PreviewPolicyDraftAssessment(PreviewPolicyDraftStatus.READY_FOR_REVIEW,
            PreviewPolicyDraftCandidate(profile.key, enrollmentFingerprint(config), PreviewWorkPolicySpec.from(policy)))
    }

    private fun parseMinute(text: String, end: Boolean): Int? {
        if (end && text == "24:00") return 1440
        if (text.length != 5 || text[2] != ':' ||
            listOf(0, 1, 3, 4).any { text[it] !in '0'..'9' }) return null
        val h = text.substring(0, 2).toInt()
        val m = text.substring(3, 5).toInt()
        return if (h in 0..23 && m in 0..59) h * 60 + m else null
    }

    private fun parseSsid(text: String): SsidFingerprint? {
        if (text.length !in 1..32 || text.isBlank() || text.any { it.isISOControl() } ||
            text.startsWith('"') || text.endsWith('"') ||
            text.equals("<unknown ssid>", ignoreCase = true)) return null
        return try {
            val buffer = Charsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(text))
            if (buffer.remaining() !in 1..32) return null
            val bytes = ByteArray(buffer.remaining())
            buffer.get(bytes)
            SsidFingerprint.fromExactBytes(bytes)
        } catch (_: java.nio.charset.CharacterCodingException) { null }
    }
}
