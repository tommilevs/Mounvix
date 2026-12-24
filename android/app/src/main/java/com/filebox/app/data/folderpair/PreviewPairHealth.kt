package com.mounvix.app.data.folderpair

/** Advisory snapshot of existing private registration/journal metadata only.
 * Never a scheduler/platform status, live endpoint health, or sync receipt.
 * Safe to read for the exact saved enrollment even if registration is inactive.
 */
internal sealed interface PreviewPairHealth {
    data object NoRegistration : PreviewPairHealth
    data object Unavailable : PreviewPairHealth
    data class Recorded(
        val registrationActive: Boolean,
        val snapshotAtMs: Long,
        val lastCompletedAtMs: Long?,
        val unfinishedCheckpoint: Boolean,
        val retainedEntries: Int,
        val droppedEntries: Long,
        val recent: List<PreviewHealthEvent>,
        val constraints: PreviewHealthConstraints
    ) : PreviewPairHealth
}

/** Minimal policy projection, without SSID names or fingerprints. Wi-Fi
 * requirement reflects the actual evaluator, including a nonempty allowlist.
 */
internal data class PreviewHealthConstraints(
    val wifiRequired: Boolean,
    val chargingRequired: Boolean,
    val allowedSsidCount: Int,
    val utcWindow: PreviewUtcWindow?
)

internal data class PreviewHealthEvent(
    val outcome: PreviewHistoryOutcome,
    val endedAtMs: Long,
    val rowsObserved: Int,
    val skipReason: ScheduleReason?
)

internal object PreviewPairHealthReader {
    private const val RECENT_LIMIT = 3

    fun read(
        profile: LiveProfileIdentity,
        config: LiveFolderPairConfig,
        currentProfile: () -> LiveProfileIdentity?,
        currentConfig: () -> LiveConfigRead,
        loadRegistration: (String) -> PreviewRegistrationRead,
        loadJournal: (FolderPairPreviewSchedulePolicy) -> ScheduleLoad
    ): PreviewPairHealth {
        val unavailable = PreviewPairHealth.Unavailable
        fun stillCurrent() = currentProfile() == profile &&
            currentConfig() == LiveConfigRead.Saved(config) && currentProfile() == profile
        return try {
            if (!config.matchesProfile(profile) || !stillCurrent()) return unavailable
            val read = loadRegistration(config.pairId)
            val snapshot = when (read) {
                PreviewRegistrationRead.Missing -> PreviewPairHealth.NoRegistration
                PreviewRegistrationRead.Unavailable -> return unavailable
                is PreviewRegistrationRead.Saved -> {
                    val registration = read.registration
                    if (!registration.matches(config, profile)) return unavailable
                    val policy = registration.spec.policy()
                    val state = (loadJournal(policy) as? ScheduleLoad.Saved)?.state ?: return unavailable
                    if (!policy.matches(state)) return unavailable
                    // A missing retained completion is valid after bounded
                    // eviction, but contradictory claims are not shown.
                    val lastRetainedComplete = state.history.lastOrNull {
                        it.outcome == PreviewHistoryOutcome.COMPLETE
                    }?.endedAtMs
                    if (lastRetainedComplete != null && lastRetainedComplete != state.lastCompletedPreviewAtMs)
                        return unavailable
                    if (lastRetainedComplete == null && state.lastCompletedPreviewAtMs != null &&
                        (state.droppedHistoryEntries == 0L || state.history.firstOrNull()?.let {
                            state.lastCompletedPreviewAtMs > it.endedAtMs
                        } != false)) return unavailable
                    PreviewPairHealth.Recorded(
                        registration.active, state.updatedAtMs, state.lastCompletedPreviewAtMs,
                        state.active != null, state.history.size, state.droppedHistoryEntries,
                        state.history.takeLast(RECENT_LIMIT).asReversed().map {
                            PreviewHealthEvent(it.outcome, it.endedAtMs, it.rowsObserved, it.skipReason)
                        },
                        PreviewHealthConstraints(
                            policy.requireWifi || policy.allowedSsids.isNotEmpty(),
                            policy.requireCharging, policy.allowedSsids.size, policy.utcWindow
                        )
                    )
                }
            }
            // Registration can change while the journal is being read.
            // Recheck identity after the snapshot; do not reconcile or write.
            if (loadRegistration(config.pairId) != read || !stillCurrent()) unavailable else snapshot
        } catch (_: Exception) { unavailable }
    }
}
