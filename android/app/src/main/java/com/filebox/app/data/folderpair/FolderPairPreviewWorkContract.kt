package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.UUID

/** Restart-reconstructable schedule policy, not a persisted route/admission.
 * Exact effective PairFilter is preserved; no raw SSID, credentials or URLs.
 */
internal data class PreviewWorkPolicySpec(
    val identity: PairIdentity,
    val direction: PairDirection,
    val filter: PairFilter,
    val grouping: PairDateGrouping,
    val requireWifi: Boolean,
    val requireCharging: Boolean,
    val ssids: Set<SsidFingerprint>,
    val debounceMs: Long,
    val fallbackIntervalMs: Long,
    val minAttemptGapMs: Long,
    val maxHintAgeMs: Long,
    val maxEnvironmentAgeMs: Long,
    val maxRunMs: Long,
    val utcWindow: PreviewUtcWindow? = null
) {
    fun policy(): FolderPairPreviewSchedulePolicy {
        fun kib(n: Long?) = n?.let { require(it % 1024 == 0L); it/1024 }
        fun days(n: Long?) = n?.let { require(it % 86_400_000 == 0L); it/86_400_000 }
        val rules = FolderPairRuleSettings.create(identity,
            includeExtensions=filter.includeExtensions.sorted().joinToString(","),
            excludeExtensions=filter.excludeExtensions.sorted().joinToString(","),
            includeMasks=filter.includeMasks.sorted().joinToString(","),
            excludeMasks=filter.excludeMasks.sorted().joinToString(","),
            minKiB=kib(filter.minBytes),maxKiB=kib(filter.maxBytes),
            minAgeDays=days(filter.minAgeMs),maxAgeDays=days(filter.maxAgeMs),grouping=grouping)
        require(rules.filter == filter)
        return FolderPairPreviewSchedulePolicy(identity,direction,rules,true,requireWifi,requireCharging,ssids,
            debounceMs,fallbackIntervalMs,minAttemptGapMs,maxHintAgeMs,maxEnvironmentAgeMs,maxRunMs,utcWindow)
    }
    companion object {
        fun from(p: FolderPairPreviewSchedulePolicy): PreviewWorkPolicySpec {
            require(p.enabled)
            return PreviewWorkPolicySpec(p.identity,p.direction,p.rules.filter.snapshot(),p.rules.grouping,
                p.requireWifi,p.requireCharging,p.allowedSsids.toSet(),p.debounceMs,p.fallbackIntervalMs,
                p.minAttemptGapMs,p.maxHintAgeMs,p.maxEnvironmentAgeMs,p.maxRunMs,p.utcWindow).also { require(it.policy().fingerprint==p.fingerprint) }
        }
    }
}

internal data class PreviewWorkInput(val pairId: String,val registrationId: String) {
    init { require(validWorkId(pairId)&&validWorkId(registrationId)) }
}
internal fun validWorkId(value:String):Boolean = try { UUID.fromString(value).toString()==value } catch(_:Exception){false}
internal fun previewWorkName(pairId:String):String {
    require(validWorkId(pairId))
    return "mounvix-folderpair-preview-"+scheduleSha(pairId.toByteArray(Charsets.UTF_8))
}
internal fun enrollmentFingerprint(config:LiveFolderPairConfig):String {
    val out=ByteArrayOutputStream()
    DataOutputStream(out).use { d ->
        listOf("Mounvix-preview-work-enrollment-v1",config.profileKey,config.pairId,config.safTreeUri,
            config.remoteRootUri,config.remoteRootId,config.publicPinBase64,config.direction.name).forEach(d::writeUTF)
    }
    return scheduleSha(out.toByteArray())
}

internal data class PreviewWorkRegistration(
    val profileKey:String,
    val enrollmentDigest:String,
    val spec:PreviewWorkPolicySpec,
    val registrationId:String,
    val active:Boolean,
    val revision:Long,
    val createdAtMs:Long
) {
    init {
        require(FolderPairDemoConfig.validProfileKey(profileKey)&&FolderPairDemoConfig.validProfileKey(enrollmentDigest))
        require(validWorkId(spec.identity.pairId)&&validWorkId(registrationId))
        require(revision>=0&&validScheduleTime(createdAtMs))
        spec.policy() // validate reconstructed exact bounded policy
    }
    val input get()=PreviewWorkInput(spec.identity.pairId,registrationId)
    val workName get()=previewWorkName(spec.identity.pairId)
    fun matches(config:LiveFolderPairConfig,profile:LiveProfileIdentity)=
        config.matchesProfile(profile)&&profile.key==profileKey&&config.identity==spec.identity&&
            config.direction==spec.direction&&enrollmentFingerprint(config)==enrollmentDigest
}

internal sealed interface PreviewRegistrationRead {
    data object Missing:PreviewRegistrationRead
    data class Saved(val registration:PreviewWorkRegistration):PreviewRegistrationRead
    data object Unavailable:PreviewRegistrationRead
}
/** Advisory comparison of the exact saved descriptor, not platform status.
 * The registration coordinator and read-only review share the identical
 * no-migration check; active/inactive are intentionally irrelevant here.
 */
internal enum class PreviewRegistrationCompatibility { NO_RECORD, MATCHES, DIFFERENT, UNAVAILABLE }

internal fun previewRegistrationCompatibility(
    read: PreviewRegistrationRead,
    config: LiveFolderPairConfig,
    profile: LiveProfileIdentity,
    spec: PreviewWorkPolicySpec
): PreviewRegistrationCompatibility = when (read) {
    PreviewRegistrationRead.Missing -> PreviewRegistrationCompatibility.NO_RECORD
    PreviewRegistrationRead.Unavailable -> PreviewRegistrationCompatibility.UNAVAILABLE
    is PreviewRegistrationRead.Saved -> if (read.registration.matches(config, profile) && read.registration.spec == spec)
        PreviewRegistrationCompatibility.MATCHES else PreviewRegistrationCompatibility.DIFFERENT
}

internal interface PreviewWorkRegistry {
    fun load(pairId:String):PreviewRegistrationRead
    fun save(registration:PreviewWorkRegistration,expected:PreviewRegistrationRead):Boolean
}

/** No default registration. Port operations must be idempotent on unique
 * work name and return true only when the platform confirms the operation.
 */
internal interface PreviewWorkPort {
    fun upsert(registration:PreviewWorkRegistration):Boolean
    fun cancel(uniqueName:String):Boolean
}
internal enum class WorkRegistrationOutcome { REGISTERED, CANCELLED, PENDING_PLATFORM, DENIED, UNAVAILABLE }

internal class FolderPairPreviewWorkCoordinator(
    private val registry:PreviewWorkRegistry,
    private val journal:PreviewScheduleStore,
    private val work:PreviewWorkPort
) {
    fun register(config:LiveFolderPairConfig,profile:LiveProfileIdentity,current:LiveConfigRead,
                 policy:FolderPairPreviewSchedulePolicy,explicitOptIn:Boolean,nowMs:Long):WorkRegistrationOutcome {
        if(!explicitOptIn||!policy.enabled||!validScheduleTime(nowMs)||current!=LiveConfigRead.Saved(config)||
            !config.matchesProfile(profile)||config.identity!=policy.identity||config.direction!=policy.direction)
            return WorkRegistrationOutcome.DENIED
        return try {
            val spec=PreviewWorkPolicySpec.from(policy)
            val read=registry.load(config.pairId)
            when (previewRegistrationCompatibility(read, config, profile, spec)) {
                PreviewRegistrationCompatibility.UNAVAILABLE -> return WorkRegistrationOutcome.UNAVAILABLE
                PreviewRegistrationCompatibility.DIFFERENT -> return WorkRegistrationOutcome.DENIED // no implicit migration
                PreviewRegistrationCompatibility.NO_RECORD, PreviewRegistrationCompatibility.MATCHES -> Unit
            }
            val previous=(read as? PreviewRegistrationRead.Saved)?.registration
            when(val state=journal.load(policy)){
                ScheduleLoad.Missing -> if(journal.save(policy,PreviewScheduleLifecycle.initialize(policy,nowMs),state)==null)
                    return WorkRegistrationOutcome.UNAVAILABLE
                is ScheduleLoad.Saved -> if(nowMs<state.state.updatedAtMs)return WorkRegistrationOutcome.DENIED
                else -> return WorkRegistrationOutcome.UNAVAILABLE
            }
            val registration=if(previous?.active==true)previous else {
                if(previous?.revision==Long.MAX_VALUE)return WorkRegistrationOutcome.UNAVAILABLE
                PreviewWorkRegistration(profile.key,enrollmentFingerprint(config),spec,UUID.randomUUID().toString(),
                    true,if(previous==null)0 else previous.revision+1,nowMs)
            }
            if(registration!=previous&&!registry.save(registration,read))return WorkRegistrationOutcome.UNAVAILABLE
            if(work.upsert(registration))WorkRegistrationOutcome.REGISTERED else WorkRegistrationOutcome.PENDING_PLATFORM
        } catch(_:Exception){WorkRegistrationOutcome.UNAVAILABLE}
    }

    /** Persist inactive first so an already queued worker cannot use the old
     * token even if platform cancellation is delayed. No journal deletion.
     */
    fun cancel(pairId:String):WorkRegistrationOutcome {
        if(!validWorkId(pairId))return WorkRegistrationOutcome.DENIED
        return try {
            val read=registry.load(pairId)
            val previous=(read as? PreviewRegistrationRead.Saved)?.registration
            val durable=when {
                read==PreviewRegistrationRead.Unavailable -> false
                previous?.active==true -> previous.revision<Long.MAX_VALUE&&registry.save(previous.copy(active=false,revision=previous.revision+1),read)
                else -> true
            }
            val cancelled=work.cancel(previewWorkName(pairId))
            if(!durable)WorkRegistrationOutcome.UNAVAILABLE
            else if(cancelled)WorkRegistrationOutcome.CANCELLED else WorkRegistrationOutcome.PENDING_PLATFORM
        } catch(_:Exception){WorkRegistrationOutcome.UNAVAILABLE}
    }
}

internal enum class PreviewWorkStatus {
    STALE_REGISTRATION, PROFILE_CHANGED, CONFIG_CHANGED, LOCAL_GRANT_UNKNOWN, JOURNAL_UNAVAILABLE,
    NOT_DUE, CONSTRAINT_BLOCKED, POLICY_BLOCKED, ADMISSION_UNAVAILABLE, CANCELLED
}
internal data class PreviewWorkResult(val status:PreviewWorkStatus,val reason:ScheduleReason?=null)

/**
 * Deliberately NO endpoint factory or network capability. There is currently
 * no trusted signed-route/background admission provider across process restart.
 * A registered wake can only recheck local profile/enrollment/grant/environment
 * and record advisory skip/recovery metadata. Do NOT mint a foreground
 * LivePreviewAdmission from this worker, even if route configuration exists.
 */
internal class FolderPairPreviewWorkRunner(private val registry:PreviewWorkRegistry,private val journal:PreviewScheduleStore) {
    fun run(input:PreviewWorkInput,currentProfile:()->LiveProfileIdentity?,currentConfig:()->LiveConfigRead,
            localReadGrant:(LiveFolderPairConfig)->Boolean,environment:()->PreviewEnvironment?,
            clock:()->Long,cancellation:InventoryCancellation=InventoryCancellation.NONE):PreviewWorkResult {
        fun result(status:PreviewWorkStatus,reason:ScheduleReason?=null)=PreviewWorkResult(status,reason)
        return try {
            if(cancellation.isCancelled())return result(PreviewWorkStatus.CANCELLED)
            val reg=(registry.load(input.pairId) as? PreviewRegistrationRead.Saved)?.registration
                ?:return result(PreviewWorkStatus.STALE_REGISTRATION)
            if(!reg.active||reg.input!=input)return result(PreviewWorkStatus.STALE_REGISTRATION)
            val profile=currentProfile()?:return result(PreviewWorkStatus.PROFILE_CHANGED)
            if(profile.key!=reg.profileKey)return result(PreviewWorkStatus.PROFILE_CHANGED)
            val config=(currentConfig() as? LiveConfigRead.Saved)?.config?:return result(PreviewWorkStatus.CONFIG_CHANGED)
            if(!reg.matches(config,profile))return result(PreviewWorkStatus.CONFIG_CHANGED)
            if(!localReadGrant(config))return result(PreviewWorkStatus.LOCAL_GRANT_UNKNOWN)
            val policy=reg.spec.policy()
            var stored=journal.load(policy) as? ScheduleLoad.Saved?:return result(PreviewWorkStatus.JOURNAL_UNAVAILABLE)
            val env=environment()
            val now=clock()
            fun current() = registry.load(input.pairId)==PreviewRegistrationRead.Saved(reg) &&
                currentProfile()==profile && currentConfig()==LiveConfigRead.Saved(config) && localReadGrant(config)
            if(cancellation.isCancelled())return result(PreviewWorkStatus.CANCELLED)
            if(!current())return result(PreviewWorkStatus.STALE_REGISTRATION)
            if(stored.state.active!=null){
                val recovered=PreviewScheduleLifecycle.recoverAfterRestart(policy,stored.state,now)
                    ?:return result(PreviewWorkStatus.POLICY_BLOCKED,ScheduleReason.RECOVERY_REQUIRED)
                if(journal.save(policy,recovered,stored)==null)return result(PreviewWorkStatus.JOURNAL_UNAVAILABLE)
                stored=ScheduleLoad.Saved(recovered)
            }
            val decision=policy.evaluate(stored.state,env,now,cancellation)
            val next=when(decision){
                is PreviewScheduleDecision.Blocked -> return result(if(decision.reason==ScheduleReason.CANCELLED)
                    PreviewWorkStatus.CANCELLED else PreviewWorkStatus.POLICY_BLOCKED,decision.reason)
                is PreviewScheduleDecision.Wait -> {
                    if(decision.dueTrigger==null)return result(PreviewWorkStatus.NOT_DUE,decision.reason)
                    PreviewScheduleLifecycle.recordSkip(policy,stored.state,env,now)
                }
                is PreviewScheduleDecision.Eligible ->
                    PreviewScheduleLifecycle.recordAdmissionUnavailable(policy,stored.state,env,now)
            }?:return result(PreviewWorkStatus.JOURNAL_UNAVAILABLE)
            if(cancellation.isCancelled())return result(PreviewWorkStatus.CANCELLED)
            if(!current())return result(PreviewWorkStatus.STALE_REGISTRATION)
            if(next!=stored.state&&journal.save(policy,next,stored)==null)return result(PreviewWorkStatus.JOURNAL_UNAVAILABLE)
            if(decision is PreviewScheduleDecision.Eligible)result(PreviewWorkStatus.ADMISSION_UNAVAILABLE,ScheduleReason.ADMISSION_UNAVAILABLE)
            else result(PreviewWorkStatus.CONSTRAINT_BLOCKED,(decision as PreviewScheduleDecision.Wait).reason)
        }catch(_:Exception){result(PreviewWorkStatus.JOURNAL_UNAVAILABLE)}
    }
}
