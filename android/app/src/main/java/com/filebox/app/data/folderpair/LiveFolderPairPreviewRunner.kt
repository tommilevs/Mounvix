package com.mounvix.app.data.folderpair

import java.util.concurrent.atomic.AtomicBoolean

/**
 * In-memory, single-use, exact-config-bound gate. Only a trusted future UI
 * may issue this after explicit foreground user request AND out-of-band
 * signed-route provisioning. No persisted enable bit or generic HTTP probe
 * can mint this gate. No production route/UI uses it yet.
 */
internal class LivePreviewAdmission private constructor(
    private val config: LiveFolderPairConfig,
    private val issuedAtMs: Long
) {
    private val used = AtomicBoolean(false)
    internal fun valid(configNow: LiveFolderPairConfig, nowMs: Long) =
        configNow == config && nowMs >= issuedAtMs && nowMs - issuedAtMs <= 120_000L
    // Read-only observation; the existing runner remains the only consumer.
    internal fun available(configNow: LiveFolderPairConfig, nowMs: Long) = !used.get() && valid(configNow, nowMs)
    internal fun wasConsumed() = used.get()
    internal fun consume(configNow: LiveFolderPairConfig, nowMs: Long) =
        used.compareAndSet(false, true) && valid(configNow, nowMs)

    companion object {
        fun issue(config: LiveFolderPairConfig, explicitForegroundPreview: Boolean,
                  signedRouteProvisioned: Boolean, nowMs: Long): LivePreviewAdmission? =
            if (explicitForegroundPreview && signedRouteProvisioned && nowMs >= 0)
                LivePreviewAdmission(config, nowMs) else null
    }
}

internal data class LivePreviewEndpoints(val local: FolderPairInventoryEndpoint, val remote: FolderPairInventoryEndpoint)
internal enum class LivePreviewFailure { ADMISSION_REQUIRED, PROFILE_CHANGED, CONFIG_CHANGED, ENDPOINT_UNAVAILABLE, EXPIRED, CANCELLED, INVENTORY_BLOCKED }
internal sealed interface LiveFolderPairResult {
    data class Ready(val preview: FolderPairPreview, val displayBinding: LivePreviewDisplayBinding? = null) : LiveFolderPairResult
    data class Blocked(val reason: LivePreviewFailure, val inventoryFailure: PreviewFailure? = null) : LiveFolderPairResult
}

/** Read-only orchestration only. The injected endpoint factory is never
 * called until explicit provisioning/foreground consent, current profile and
 * the exact saved enrollment are checked. Cancellation, changed config or
 * changed profile discards any result. No writes/receipts/WorkManager.
 */
internal object LiveFolderPairPreviewRunner {
    fun run(
        config: LiveFolderPairConfig,
        admission: LivePreviewAdmission?,
        currentProfile: () -> LiveProfileIdentity?,
        currentConfig: () -> LiveConfigRead,
        endpoints: () -> LivePreviewEndpoints?,
        history: FolderPairState? = null,
        clock: () -> Long = { System.currentTimeMillis() },
        limits: PreviewLimits = PreviewLimits(),
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): LiveFolderPairResult {
        fun blocked(reason: LivePreviewFailure) = LiveFolderPairResult.Blocked(reason)
        var requestProfile: LiveProfileIdentity? = null
        fun check(): LivePreviewFailure? {
            if (cancellation.isCancelled()) return LivePreviewFailure.CANCELLED
            val profile = currentProfile() ?: return LivePreviewFailure.PROFILE_CHANGED
            if (!config.matchesProfile(profile) || requestProfile?.let { it != profile } == true)
                return LivePreviewFailure.PROFILE_CHANGED
            if (requestProfile == null) requestProfile = profile
            if (currentConfig() != LiveConfigRead.Saved(config)) return LivePreviewFailure.CONFIG_CHANGED
            if (admission?.valid(config, clock()) != true) return LivePreviewFailure.EXPIRED
            return null
        }
        return try {
            if (admission?.consume(config, clock()) != true) return blocked(LivePreviewFailure.ADMISSION_REQUIRED)
            check()?.let { return blocked(it) }
            val pair = endpoints() ?: return blocked(LivePreviewFailure.ENDPOINT_UNAVAILABLE)
            if (pair.local.rootId != config.identity.leftRootId || pair.remote.rootId != config.remoteRootId)
                return blocked(LivePreviewFailure.ENDPOINT_UNAVAILABLE)
            check()?.let { return blocked(it) }
            val preview = FolderPairPreviewCoordinator.build(config.policy, pair.local, pair.remote, history, clock(), limits,
                InventoryCancellation { cancellation.isCancelled() || admission.valid(config, clock()) != true })
            check()?.let { return blocked(it) }
            when (preview) {
                is PreviewBuildResult.Ready -> LiveFolderPairResult.Ready(preview.preview,
                    requestProfile?.let { LivePreviewDisplayBinding.capture(config, it, preview.preview, history) })
                is PreviewBuildResult.Blocked -> LiveFolderPairResult.Blocked(LivePreviewFailure.INVENTORY_BLOCKED, preview.reason)
            }
        } catch (_: Exception) { blocked(LivePreviewFailure.ENDPOINT_UNAVAILABLE) }
    }
}
