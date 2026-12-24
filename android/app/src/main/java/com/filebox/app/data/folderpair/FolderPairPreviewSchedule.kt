package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import java.util.UUID

/** Advisory preview-only timing/constraints. No alarms, WorkManager, live
 * admission, polling, file operations or network. A future Android adapter
 * must attest current active Wi-Fi and SSID (permission/hidden/unknown => no
 * verified SSID), charging and observation time; never use cached SSID as truth.
 */
internal enum class ObservedTruth { YES, NO, UNKNOWN }
internal data class SsidFingerprint(val sha256: String) {
    init { require(sha256.length == 64 && sha256.all { it in '0'..'9' || it in 'a'..'f' }) }
    companion object {
        // Exact SSID bytes, not a quoted Android string/"<unknown ssid>" or
        // case-normalized name. No plaintext SSID in journal or fingerprint.
        fun fromExactBytes(bytes: ByteArray): SsidFingerprint {
            require(bytes.size in 1..32)
            return SsidFingerprint(scheduleSha(bytes))
        }
    }
}
internal sealed interface SsidObservation {
    data class Verified(val fingerprint: SsidFingerprint) : SsidObservation
    data object Unknown : SsidObservation
}

internal data class PreviewEnvironment(
    val observedAtMs: Long,
    val wifi: ObservedTruth,
    val charging: ObservedTruth,
    val ssid: SsidObservation = SsidObservation.Unknown
) {
    init { require(validScheduleTime(observedAtMs)) }
}
/** Explicit weekly UTC admission window for previews. Monday bit 0 through
 * Sunday bit 6. One same-day minute interval [start,end); no overnight or
 * implicit local-zone/DST interpretation. This is not an alarm schedule.
 */
internal data class PreviewUtcWindow(val daysMask: Int, val startMinute: Int, val endMinuteExclusive: Int) {
    init {
        require(daysMask in 1..127 && startMinute in 0..1439 && endMinuteExclusive in (startMinute+1)..1440)
    }
    fun allows(nowMs: Long): Boolean {
        if (!validScheduleTime(nowMs)) return false
        // Epoch day zero (1970-01-01 UTC) was Thursday, Monday-based index 3.
        val day = ((nowMs / 86_400_000L + 3) % 7).toInt()
        val minute = ((nowMs % 86_400_000L) / 60_000L).toInt()
        return (daysMask and (1 shl day)) != 0 && minute in startMinute until endMinuteExclusive
    }
}

internal enum class PreviewTrigger { CHANGE_HINT, SCHEDULED_FALLBACK }
internal enum class ScheduleReason {
    NOT_DUE, DISABLED, CANCELLED, POLICY_CHANGED, CLOCK_STALE, RUN_ACTIVE, RECOVERY_REQUIRED,
    ENVIRONMENT_STALE, WIFI_REQUIRED, CHARGING_REQUIRED, SSID_UNVERIFIED, SSID_NOT_ALLOWED, ADMISSION_UNAVAILABLE,
    TIME_WINDOW_BLOCKED
}
internal sealed interface PreviewScheduleDecision {
    /** Advisory eligibility only, not a network/write/scheduler permission. */
    data class Eligible(val trigger: PreviewTrigger, val dueAtMs: Long) : PreviewScheduleDecision
    data class Wait(val reason: ScheduleReason, val nextAtMs: Long? = null,
                    val dueTrigger: PreviewTrigger? = null) : PreviewScheduleDecision
    data class Blocked(val reason: ScheduleReason) : PreviewScheduleDecision
}

internal class FolderPairPreviewSchedulePolicy(
    val identity: PairIdentity,
    val direction: PairDirection,
    val rules: FolderPairRuleSettings,
    val enabled: Boolean = false,
    val requireWifi: Boolean = true,
    val requireCharging: Boolean = false,
    allowedSsids: Set<SsidFingerprint> = emptySet(),
    val debounceMs: Long = 30_000,
    val fallbackIntervalMs: Long = 30L*60*1000,
    val minAttemptGapMs: Long = 60_000,
    val maxHintAgeMs: Long = 24L*60*60*1000,
    val maxEnvironmentAgeMs: Long = 30_000,
    val maxRunMs: Long = 10L*60*1000,
    val utcWindow: PreviewUtcWindow? = null
) {
    val allowedSsids: Set<SsidFingerprint> = allowedSsids.toSet()
    init {
        require(rules.identity == identity && allowedSsids.size <= 16)
        require(debounceMs in 1_000L..15L*60*1000)
        require(fallbackIntervalMs in 15L*60*1000..24L*60*60*1000)
        require(minAttemptGapMs in 1_000L..fallbackIntervalMs)
        require(maxHintAgeMs in debounceMs..7L*24*60*60*1000)
        require(maxEnvironmentAgeMs in 1_000L..5L*60*1000)
        require(maxRunMs in 60_000L..30L*60*1000)
    }

    /** Exact policy identity, including rules/direction, no raw SSID. A
     * changed policy must not silently reuse the old schedule checkpoint.
     */
    val fingerprint: String get() {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeUTF("Mounvix-FolderPair-preview-schedule-v1")
            listOf(identity.pairId, identity.leftRootId, identity.rightRootId, direction.name, rules.grouping.name)
                .forEach(d::writeUTF)
            listOf(enabled, requireWifi, requireCharging).forEach(d::writeBoolean)
            listOf(debounceMs, fallbackIntervalMs, minAttemptGapMs, maxHintAgeMs, maxEnvironmentAgeMs, maxRunMs)
                .forEach(d::writeLong)
            fun strings(values: Set<String>) {
                d.writeInt(values.size)
                values.sorted().forEach(d::writeUTF)
            }
            strings(allowedSsids.map { it.sha256 }.toSet())
            val f = rules.filter
            for (set in listOf(f.includeExtensions, f.excludeExtensions, f.includeMasks, f.excludeMasks)) strings(set)
            listOf(f.minBytes, f.maxBytes, f.minAgeMs, f.maxAgeMs).forEach { d.writeLong(it ?: -1L) }
            // No-window policy fingerprint remains byte-for-byte legacy.
            utcWindow?.let {
                d.writeUTF("Mounvix-preview-utc-window-v1")
                d.writeInt(it.daysMask); d.writeInt(it.startMinute); d.writeInt(it.endMinuteExclusive)
            }
        }
        return scheduleSha(out.toByteArray())
    }

    fun evaluate(state: PreviewScheduleState, environment: PreviewEnvironment?, nowMs: Long,
                 cancellation: InventoryCancellation = InventoryCancellation.NONE): PreviewScheduleDecision {
        if (cancellation.isCancelled()) return PreviewScheduleDecision.Blocked(ScheduleReason.CANCELLED)
        if (!matches(state)) return PreviewScheduleDecision.Blocked(ScheduleReason.POLICY_CHANGED)
        if (!validScheduleTime(nowMs) || nowMs < state.updatedAtMs)
            return PreviewScheduleDecision.Blocked(ScheduleReason.CLOCK_STALE)
        if (!enabled) return PreviewScheduleDecision.Blocked(ScheduleReason.DISABLED)
        state.active?.let {
            return PreviewScheduleDecision.Blocked(if (nowMs - it.startedAtMs > maxRunMs) ScheduleReason.RECOVERY_REQUIRED else ScheduleReason.RUN_ACTIVE)
        }
        // A completed preview, not a skipped/aborted/filtered hint, advances
        // periodic fallback. Attempts throttle retries without claiming success.
        val fallbackAt = scheduleAdd(state.lastCompletedPreviewAtMs ?: state.createdAtMs, fallbackIntervalMs)
        val changeAt = state.pendingEligibleAtMs?.takeIf { nowMs - it <= maxHintAgeMs }
            ?.let { scheduleAdd(it, debounceMs) }
        val trigger = if (changeAt != null && changeAt <= fallbackAt) PreviewTrigger.CHANGE_HINT else PreviewTrigger.SCHEDULED_FALLBACK
        val triggerAt = if (trigger == PreviewTrigger.CHANGE_HINT) changeAt!! else fallbackAt
        val dueAt = maxOf(triggerAt, state.lastAttemptAtMs?.let { scheduleAdd(it, minAttemptGapMs) } ?: 0L)
        if (nowMs < dueAt) return PreviewScheduleDecision.Wait(ScheduleReason.NOT_DUE, dueAt)
        fun wait(reason: ScheduleReason) = PreviewScheduleDecision.Wait(reason, null, trigger)
        if (utcWindow?.allows(nowMs) == false) return wait(ScheduleReason.TIME_WINDOW_BLOCKED)
        if (environment == null || environment.observedAtMs > nowMs || nowMs - environment.observedAtMs > maxEnvironmentAgeMs)
            return wait(ScheduleReason.ENVIRONMENT_STALE)
        if ((requireWifi || allowedSsids.isNotEmpty()) && environment.wifi != ObservedTruth.YES)
            return wait(ScheduleReason.WIFI_REQUIRED)
        if (requireCharging && environment.charging != ObservedTruth.YES) return wait(ScheduleReason.CHARGING_REQUIRED)
        if (allowedSsids.isNotEmpty()) {
            val ssid = (environment.ssid as? SsidObservation.Verified)?.fingerprint ?: return wait(ScheduleReason.SSID_UNVERIFIED)
            if (ssid !in allowedSsids) return wait(ScheduleReason.SSID_NOT_ALLOWED)
        }
        return PreviewScheduleDecision.Eligible(trigger, dueAt)
    }

    fun matches(state: PreviewScheduleState) = state.identity == identity && state.policyFingerprint == fingerprint
}

internal const val SCHEDULE_MAX_TIME = 4_102_444_800_000L // 2100, bounded epoch arithmetic
internal const val SCHEDULE_HISTORY_LIMIT = 64
internal const val SCHEDULE_ROWS_LIMIT = 16_384
internal fun validScheduleTime(value: Long) = value in 0L..SCHEDULE_MAX_TIME
internal fun scheduleAdd(value: Long, delta: Long) = minOf(SCHEDULE_MAX_TIME, value + delta)
internal fun scheduleSha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it.toInt() and 255) }

internal enum class PreviewHistoryOutcome { COMPLETE, BLOCKED, CANCELLED, INTERRUPTED, SKIPPED }

internal data class ActivePreviewCheckpoint(
    val runId: String,
    val trigger: PreviewTrigger,
    val startedAtMs: Long,
    val updatedAtMs: Long,
    val rowsObserved: Int = 0
) {
    init {
        require(UUID.fromString(runId).toString() == runId)
        require(validScheduleTime(startedAtMs) && updatedAtMs in startedAtMs..SCHEDULE_MAX_TIME)
        require(rowsObserved in 0..SCHEDULE_ROWS_LIMIT)
    }
}

internal data class PreviewHistoryEntry(
    val runId: String?,
    val trigger: PreviewTrigger,
    val outcome: PreviewHistoryOutcome,
    val startedAtMs: Long,
    val endedAtMs: Long,
    val rowsObserved: Int,
    val skipReason: ScheduleReason? = null
) {
    init {
        require(validScheduleTime(startedAtMs) && endedAtMs in startedAtMs..SCHEDULE_MAX_TIME)
        require(rowsObserved in 0..SCHEDULE_ROWS_LIMIT)
        if (outcome == PreviewHistoryOutcome.SKIPPED) {
            require(runId == null && skipReason in setOf(ScheduleReason.ENVIRONMENT_STALE, ScheduleReason.WIFI_REQUIRED,
                ScheduleReason.CHARGING_REQUIRED, ScheduleReason.SSID_UNVERIFIED, ScheduleReason.SSID_NOT_ALLOWED,
                ScheduleReason.ADMISSION_UNAVAILABLE, ScheduleReason.TIME_WINDOW_BLOCKED))
            require(startedAtMs == endedAtMs && rowsObserved == 0)
        } else {
            require(runId != null && UUID.fromString(runId).toString() == runId && skipReason == null)
        }
    }
}

/** Private preview-only metadata. No file paths, versions, receipts, hashes of
 * content, operations, acknowledgments or tombstones. Never feeds planner history.
 */
internal data class PreviewScheduleState(
    val identity: PairIdentity,
    val policyFingerprint: String,
    val revision: Long,
    val createdAtMs: Long,
    val updatedAtMs: Long,
    val lastHintAtMs: Long? = null,
    val lastHintEligibility: RuleEligibility? = null,
    val pendingEligibleAtMs: Long? = null,
    val lastAttemptAtMs: Long? = null,
    val lastCompletedPreviewAtMs: Long? = null,
    val active: ActivePreviewCheckpoint? = null,
    val history: List<PreviewHistoryEntry> = emptyList(),
    val droppedHistoryEntries: Long = 0
) {
    init {
        require(policyFingerprint.length == 64 && policyFingerprint.all { it in '0'..'9' || it in 'a'..'f' })
        require(revision >= 0 && validScheduleTime(createdAtMs) && updatedAtMs in createdAtMs..SCHEDULE_MAX_TIME)
        require(listOfNotNull(lastHintAtMs, pendingEligibleAtMs, lastAttemptAtMs, lastCompletedPreviewAtMs)
            .all { it in createdAtMs..updatedAtMs })
        require((lastHintAtMs == null) == (lastHintEligibility == null))
        require(pendingEligibleAtMs == null || lastHintAtMs != null && pendingEligibleAtMs <= lastHintAtMs)
        require(lastCompletedPreviewAtMs == null || lastAttemptAtMs != null)
        require(active == null || active.startedAtMs == lastAttemptAtMs && active.updatedAtMs <= updatedAtMs)
        require(history.size <= SCHEDULE_HISTORY_LIMIT && droppedHistoryEntries >= 0)
        require(history.all { it.startedAtMs >= createdAtMs && it.endedAtMs <= updatedAtMs })
        require(history.zipWithNext().all { (a,b) -> a.endedAtMs <= b.endedAtMs })
        require(history.mapNotNull { it.runId }.distinct().size == history.count { it.runId != null })
    }
}

internal sealed interface PreviewScheduleStart {
    data class Started(val state: PreviewScheduleState, val runId: String) : PreviewScheduleStart
    data class Denied(val decision: PreviewScheduleDecision) : PreviewScheduleStart
}

/** Pure lifecycle transitions. Journal recovery always finalizes an old active
 * preview as interrupted; it can never resume a scan cursor or authorize writes.
 */
internal object PreviewScheduleLifecycle {
    fun initialize(policy: FolderPairPreviewSchedulePolicy, nowMs: Long): PreviewScheduleState =
        PreviewScheduleState(policy.identity, policy.fingerprint, 0, nowMs, nowMs)

    private fun valid(policy: FolderPairPreviewSchedulePolicy, state: PreviewScheduleState, nowMs: Long) =
        policy.matches(state) && validScheduleTime(nowMs) && nowMs >= state.updatedAtMs && state.revision < Long.MAX_VALUE

    /** Hints are non-authoritative; age/size/type/unknown rules only decide
     * whether this hint triggers an earlier preview, never absence/deletion.
     * An excluded/unknown hint cannot clear a previous eligible pending hint.
     */
    fun hint(policy: FolderPairPreviewSchedulePolicy, state: PreviewScheduleState,
             input: PairPathInput?, nowMs: Long): PreviewScheduleState? {
        if (!valid(policy,state,nowMs) || !policy.enabled) return null
        val eligibility = input?.let { policy.rules.eligibility(it,nowMs) } ?: RuleEligibility.UNVERIFIED
        return state.copy(revision = state.revision+1, updatedAtMs = nowMs,
            lastHintAtMs = nowMs, lastHintEligibility = eligibility,
            pendingEligibleAtMs = if (eligibility == RuleEligibility.ELIGIBLE) nowMs else state.pendingEligibleAtMs)
    }

    fun begin(policy: FolderPairPreviewSchedulePolicy, state: PreviewScheduleState, env: PreviewEnvironment?,
              nowMs: Long, cancellation: InventoryCancellation = InventoryCancellation.NONE): PreviewScheduleStart {
        val decision = policy.evaluate(state,env,nowMs,cancellation)
        if (decision !is PreviewScheduleDecision.Eligible || !valid(policy,state,nowMs))
            return PreviewScheduleStart.Denied(if (decision is PreviewScheduleDecision.Eligible)
                PreviewScheduleDecision.Blocked(ScheduleReason.CLOCK_STALE) else decision)
        val run = ActivePreviewCheckpoint(UUID.randomUUID().toString(),decision.trigger,nowMs,nowMs)
        return PreviewScheduleStart.Started(state.copy(revision=state.revision+1,updatedAtMs=nowMs,
            lastAttemptAtMs=nowMs,active=run),run.runId)
    }

    fun progress(policy: FolderPairPreviewSchedulePolicy, state: PreviewScheduleState, runId: String,
                 rowsObserved: Int, nowMs: Long): PreviewScheduleState? {
        val run = state.active ?: return null
        if (!valid(policy,state,nowMs) || runId != run.runId ||
            nowMs-run.startedAtMs>policy.maxRunMs || rowsObserved !in run.rowsObserved..SCHEDULE_ROWS_LIMIT) return null
        return state.copy(revision=state.revision+1,updatedAtMs=nowMs,active=run.copy(updatedAtMs=nowMs,rowsObserved=rowsObserved))
    }

    fun finish(policy: FolderPairPreviewSchedulePolicy,state: PreviewScheduleState,runId: String,
               outcome: PreviewHistoryOutcome,nowMs: Long): PreviewScheduleState? {
        val run = state.active ?: return null
        if (!valid(policy,state,nowMs)||run.runId!=runId||nowMs-run.startedAtMs>policy.maxRunMs||
            outcome !in setOf(PreviewHistoryOutcome.BLOCKED,PreviewHistoryOutcome.CANCELLED)) return null
        return close(state,run,outcome,nowMs)
    }

    /** Only the existing complete immutable preview can advance fallback.
     * A caller's arbitrary COMPLETE label, partial scan or progress count
     * cannot claim completion. This is still only read-only preview history.
     */
    fun complete(policy: FolderPairPreviewSchedulePolicy,state: PreviewScheduleState,runId: String,
                 preview: FolderPairPreview,nowMs: Long): PreviewScheduleState? {
        val run = state.active ?: return null
        val expected = policy.rules.policyFor(FolderPairPolicy(policy.identity,policy.direction))
        if (!valid(policy,state,nowMs) || runId!=run.runId || nowMs-run.startedAtMs>policy.maxRunMs ||
            preview.policy!=expected || preview.createdAtMs<run.startedAtMs || preview.createdAtMs>nowMs ||
            nowMs>=preview.expiresAtMs || preview.size<run.rowsObserved || preview.size>SCHEDULE_ROWS_LIMIT) return null
        return close(state,run.copy(rowsObserved=preview.size),PreviewHistoryOutcome.COMPLETE,nowMs)
    }

    fun recoverAfterRestart(policy: FolderPairPreviewSchedulePolicy,state: PreviewScheduleState,nowMs: Long): PreviewScheduleState? {
        if (!valid(policy,state,nowMs)) return null
        val run = state.active ?: return state
        return close(state,run,PreviewHistoryOutcome.INTERRUPTED,nowMs)
    }

    /** Record a due-but-blocked constraint skip, deduplicated for min gap.
     * Does not touch lastAttempt, lastCompleted, pending hints or receipt state.
     */
    fun recordSkip(policy: FolderPairPreviewSchedulePolicy,state: PreviewScheduleState,env: PreviewEnvironment?,nowMs: Long): PreviewScheduleState? {
        if (!valid(policy,state,nowMs)) return null
        val wait = policy.evaluate(state,env,nowMs) as? PreviewScheduleDecision.Wait ?: return null
        val trigger = wait.dueTrigger ?: return null
        val last = state.history.lastOrNull()
        if (last?.outcome == PreviewHistoryOutcome.SKIPPED && last.trigger == trigger &&
            last.skipReason == wait.reason && nowMs-last.endedAtMs < policy.minAttemptGapMs) return state
        return append(state.copy(revision=state.revision+1,updatedAtMs=nowMs),
            PreviewHistoryEntry(null,trigger,PreviewHistoryOutcome.SKIPPED,nowMs,nowMs,0,wait.reason))
    }

    /** Due preview cannot be admitted across process restart without a trusted
     * signed-route authority. Record an explicit non-completing skip, not a run.
     */
    fun recordAdmissionUnavailable(policy: FolderPairPreviewSchedulePolicy,state: PreviewScheduleState,
                                   env: PreviewEnvironment?,nowMs: Long): PreviewScheduleState? {
        if (!valid(policy,state,nowMs)) return null
        val due=policy.evaluate(state,env,nowMs) as? PreviewScheduleDecision.Eligible ?: return null
        val last=state.history.lastOrNull()
        if(last?.outcome==PreviewHistoryOutcome.SKIPPED && last.trigger==due.trigger &&
            last.skipReason==ScheduleReason.ADMISSION_UNAVAILABLE && nowMs-last.endedAtMs<policy.minAttemptGapMs) return state
        return append(state.copy(revision=state.revision+1,updatedAtMs=nowMs),
            PreviewHistoryEntry(null,due.trigger,PreviewHistoryOutcome.SKIPPED,nowMs,nowMs,0,ScheduleReason.ADMISSION_UNAVAILABLE))
    }

    private fun close(state: PreviewScheduleState,run: ActivePreviewCheckpoint,outcome: PreviewHistoryOutcome,nowMs: Long): PreviewScheduleState? {
        val complete = outcome == PreviewHistoryOutcome.COMPLETE
        return append(state.copy(revision=state.revision+1,updatedAtMs=nowMs,active=null,
            lastCompletedPreviewAtMs=if(complete)nowMs else state.lastCompletedPreviewAtMs,
            pendingEligibleAtMs=if(complete && state.pendingEligibleAtMs?.let { it<=run.startedAtMs }==true)null else state.pendingEligibleAtMs),
            PreviewHistoryEntry(run.runId,run.trigger,outcome,run.startedAtMs,nowMs,run.rowsObserved))
    }

    private fun append(state: PreviewScheduleState,entry: PreviewHistoryEntry): PreviewScheduleState? {
        val full = state.history.size==SCHEDULE_HISTORY_LIMIT
        if (full&&state.droppedHistoryEntries==Long.MAX_VALUE)return null
        return state.copy(history=(if(full)state.history.drop(1)else state.history)+entry,
            droppedHistoryEntries=state.droppedHistoryEntries+(if(full)1 else 0))
    }
}
