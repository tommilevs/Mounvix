package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class FolderPairPreviewScheduleTest {
    @get:Rule val temp = TemporaryFolder()
    private val id = PairIdentity("pair","left-root","right-root")
    private val start = 10L*86_400_000
    private val ssid = SsidFingerprint.fromExactBytes("trusted-fixture".toByteArray())
    private val other = SsidFingerprint.fromExactBytes("other-fixture".toByteArray())
    private val rules = FolderPairRuleSettings.create(id,includeTypes=setOf(PairFileType.PHOTO),minKiB=1,maxKiB=3,minAgeDays=1)
    private fun policy(enabled:Boolean=true, charging:Boolean=true, maxHintAge:Long=60_000,
                       ssids:Set<SsidFingerprint> = setOf(ssid), identity:PairIdentity=id) =
        FolderPairPreviewSchedulePolicy(identity,PairDirection.BIDIRECTIONAL,
            if(identity==id)rules else FolderPairRuleSettings.create(identity),enabled=enabled,
            requireCharging=charging,allowedSsids=ssids,debounceMs=30_000,fallbackIntervalMs=900_000,
            minAttemptGapMs=60_000,maxHintAgeMs=maxHintAge,maxEnvironmentAgeMs=10_000,maxRunMs=300_000)
    private fun env(at:Long) = PreviewEnvironment(at,ObservedTruth.YES,ObservedTruth.YES,SsidObservation.Verified(ssid))
    private fun initial(p:FolderPairPreviewSchedulePolicy=policy())=PreviewScheduleLifecycle.initialize(p,start)
    private fun hint(path:String="photo.jpg",size:Long=2048,modified:Long?=start-2*86_400_000) = PairPathInput(path,
        SideEvidence(id.leftRootId,EvidenceQuality.VERIFIED,PathObservation.Present(PairEntryKind.FILE,FileVersion(size,modified))),
        SideEvidence(id.rightRootId,EvidenceQuality.VERIFIED,PathObservation.Missing))

    @Test fun scheduleNeedsFreshVerifiedWifiChargingAndExactSsid() {
        val p=policy();val s=initial(p);val due=start+900_000
        assertEquals(PreviewScheduleDecision.Wait(ScheduleReason.NOT_DUE,due),p.evaluate(s,env(start),start))
        assertEquals(ScheduleReason.ENVIRONMENT_STALE,(p.evaluate(s,env(start),due) as PreviewScheduleDecision.Wait).reason)
        assertEquals(ScheduleReason.ENVIRONMENT_STALE,(p.evaluate(s,env(due+1),due) as PreviewScheduleDecision.Wait).reason)
        assertEquals(ScheduleReason.WIFI_REQUIRED,(p.evaluate(s,env(due).copy(wifi=ObservedTruth.UNKNOWN),due) as PreviewScheduleDecision.Wait).reason)
        assertEquals(ScheduleReason.CHARGING_REQUIRED,(p.evaluate(s,env(due).copy(charging=ObservedTruth.UNKNOWN),due) as PreviewScheduleDecision.Wait).reason)
        assertEquals(ScheduleReason.SSID_UNVERIFIED,(p.evaluate(s,env(due).copy(ssid=SsidObservation.Unknown),due) as PreviewScheduleDecision.Wait).reason)
        assertEquals(ScheduleReason.SSID_NOT_ALLOWED,(p.evaluate(s,env(due).copy(ssid=SsidObservation.Verified(other)),due) as PreviewScheduleDecision.Wait).reason)
        assertEquals(PreviewScheduleDecision.Eligible(PreviewTrigger.SCHEDULED_FALLBACK,due),p.evaluate(s,env(due),due))
        assertNotEquals(ssid,SsidFingerprint.fromExactBytes("Trusted-fixture".toByteArray()))
        assertEquals(PreviewScheduleDecision.Blocked(ScheduleReason.CANCELLED),p.evaluate(s,env(due),due,InventoryCancellation{true}))
        val disabled=policy(enabled=false)
        assertEquals(PreviewScheduleDecision.Blocked(ScheduleReason.DISABLED),disabled.evaluate(initial(disabled),env(due),due))
    }

    @Test fun verifiedEligibleHintsDebounceButUnknownExcludedAndStaleHintsNeverSuppressFallback() {
        val p=policy();var s=initial(p);val t=start+1
        s=PreviewScheduleLifecycle.hint(p,s,hint(),t)!!
        assertEquals(t,s.pendingEligibleAtMs)
        assertEquals(PreviewScheduleDecision.Wait(ScheduleReason.NOT_DUE,t+30_000),p.evaluate(s,env(t),t))
        val next=t+10_000;s=PreviewScheduleLifecycle.hint(p,s,hint(),next)!!
        val excluded=next+1;s=PreviewScheduleLifecycle.hint(p,s,hint(size=10),excluded)!!
        assertEquals(RuleEligibility.EXCLUDED,s.lastHintEligibility)
        assertEquals(next,s.pendingEligibleAtMs)
        s=PreviewScheduleLifecycle.hint(p,s,hint(modified=null),excluded+1)!!
        assertEquals(RuleEligibility.UNKNOWN_METADATA,s.lastHintEligibility)
        assertEquals(next,s.pendingEligibleAtMs)
        s=PreviewScheduleLifecycle.hint(p,s,null,excluded+2)!!
        assertEquals(RuleEligibility.UNVERIFIED,s.lastHintEligibility)
        assertEquals(PreviewScheduleDecision.Eligible(PreviewTrigger.CHANGE_HINT,next+30_000),p.evaluate(s,env(next+30_000),next+30_000))
        assertEquals(PreviewScheduleDecision.Wait(ScheduleReason.NOT_DUE,start+900_000),p.evaluate(s,env(next+60_001),next+60_001))
        assertEquals(PreviewScheduleDecision.Eligible(PreviewTrigger.SCHEDULED_FALLBACK,start+900_000),p.evaluate(s,env(start+900_000),start+900_000))
        assertNull(s.lastCompletedPreviewAtMs)
    }

    private fun emptyPreview(p:FolderPairPreviewSchedulePolicy, at:Long):FolderPairPreview {
        fun endpoint(root:String)=object:FolderPairInventoryEndpoint{
            override val rootId=root
            override fun openInventory(cancellation:InventoryCancellation)=object:FolderPairInventoryCursor{
                override fun nextPage(maxEntries:Int,cancellation:InventoryCancellation)=InventoryListingPage(rootId,emptyList(),InventoryListingStatus.COMPLETE)
                override fun close()=Unit
            }
            override fun observe(relativePath:String,cancellation:InventoryCancellation):InventoryPathObservation=error("empty fixture")
        }
        return (FolderPairPreviewCoordinator.build(p.rules.policyFor(FolderPairPolicy(p.identity,p.direction)),
            endpoint(p.identity.leftRootId),endpoint(p.identity.rightRootId),null,at) as PreviewBuildResult.Ready).preview
    }

    @Test fun onlyActualCompletePreviewAdvancesFallbackAndNewerHintsSurvive() {
        val p=policy();val t=start+900_000
        val begun=PreviewScheduleLifecycle.begin(p,initial(p),env(t),t) as PreviewScheduleStart.Started
        var s=begun.state
        assertEquals(PreviewScheduleDecision.Blocked(ScheduleReason.RUN_ACTIVE),p.evaluate(s,env(t),t))
        assertNull(PreviewScheduleLifecycle.finish(p,s,begun.runId,PreviewHistoryOutcome.COMPLETE,t+1))
        assertNull(PreviewScheduleLifecycle.complete(p,s,begun.runId,emptyPreview(p,t-1),t+1))
        assertNull(PreviewScheduleLifecycle.progress(p,s,"foreign",1,t+1))
        s=PreviewScheduleLifecycle.hint(p,s,hint(),t+1)!!
        s=PreviewScheduleLifecycle.complete(p,s,begun.runId,emptyPreview(p,t+2),t+3)!!
        assertEquals(t+3,s.lastCompletedPreviewAtMs)
        assertEquals(t+1,s.pendingEligibleAtMs)
        assertEquals(PreviewHistoryOutcome.COMPLETE,s.history.last().outcome)
        assertEquals(PreviewScheduleDecision.Wait(ScheduleReason.NOT_DUE,t+60_000),p.evaluate(s,env(t+3),t+3))
        assertEquals(PreviewScheduleDecision.Eligible(PreviewTrigger.CHANGE_HINT,t+60_000),p.evaluate(s,env(t+60_000),t+60_000))
    }

    @Test fun restartRecoveryAndFailedRunNeverClaimCompletion() {
        val p=policy();val t=start+900_000
        val begun=PreviewScheduleLifecycle.begin(p,initial(p),env(t),t) as PreviewScheduleStart.Started
        val progressed=PreviewScheduleLifecycle.progress(p,begun.state,begun.runId,12,t+1)!!
        assertNull(PreviewScheduleLifecycle.progress(p,progressed,begun.runId,11,t+2))
        assertEquals(PreviewScheduleDecision.Blocked(ScheduleReason.RECOVERY_REQUIRED),p.evaluate(progressed,env(t+300_001),t+300_001))
        val recovered=PreviewScheduleLifecycle.recoverAfterRestart(p,progressed,t+2)!!
        assertNull(recovered.active);assertNull(recovered.lastCompletedPreviewAtMs)
        assertEquals(PreviewHistoryOutcome.INTERRUPTED,recovered.history.last().outcome)
        assertEquals(12,recovered.history.last().rowsObserved)
        assertEquals(PreviewScheduleDecision.Wait(ScheduleReason.NOT_DUE,t+60_000),p.evaluate(recovered,env(t+2),t+2))
        val retry=PreviewScheduleLifecycle.begin(p,recovered,env(t+60_000),t+60_000) as PreviewScheduleStart.Started
        val failed=PreviewScheduleLifecycle.finish(p,retry.state,retry.runId,PreviewHistoryOutcome.BLOCKED,t+60_001)!!
        assertNull(failed.lastCompletedPreviewAtMs)
        assertEquals(PreviewHistoryOutcome.BLOCKED,failed.history.last().outcome)
        assertNull(PreviewScheduleLifecycle.recoverAfterRestart(p,failed,t-1))
        assertEquals(PreviewScheduleDecision.Blocked(ScheduleReason.CLOCK_STALE),p.evaluate(failed,env(t),t))
    }

    @Test fun skippedRunsAreDeduplicatedAndHistoryRetentionExplicit() {
        val p=policy();var s=initial(p);val t=start+900_000
        val first=PreviewScheduleLifecycle.recordSkip(p,s,null,t)!!
        assertEquals(first,PreviewScheduleLifecycle.recordSkip(p,first,null,t+1))
        s=first
        repeat(70){i->s=PreviewScheduleLifecycle.recordSkip(p,s,null,t+(i+1)*60_000L)!!}
        assertEquals(SCHEDULE_HISTORY_LIMIT,s.history.size)
        assertEquals(7L,s.droppedHistoryEntries)
        assertTrue(s.history.all { it.outcome==PreviewHistoryOutcome.SKIPPED && it.runId==null })
        assertNull(s.lastAttemptAtMs);assertNull(s.lastCompletedPreviewAtMs)
        assertEquals(PreviewTrigger.SCHEDULED_FALLBACK,(p.evaluate(s,env(s.updatedAtMs),s.updatedAtMs) as PreviewScheduleDecision.Eligible).trigger)
    }

    @Test fun atomicStoreRestartCasMismatchCorruptionAndCap() {
        val p=policy();val dir=temp.newFolder();val store=PreviewScheduleStore(dir,maxPairs=1)
        val s=initial(p)
        assertEquals(ScheduleLoad.Missing,store.load(p))
        assertNotNull(store.save(p,s,ScheduleLoad.Missing))
        val t=start+900_000
        val active=(PreviewScheduleLifecycle.begin(p,s,env(t),t) as PreviewScheduleStart.Started).state
        assertNotNull(store.save(p,active,ScheduleLoad.Saved(s)))
        val reopened=PreviewScheduleStore(dir,maxPairs=1)
        assertEquals(ScheduleLoad.Saved(active),reopened.load(p))
        val recovered=PreviewScheduleLifecycle.recoverAfterRestart(p,active,t+1)!!
        assertNull(reopened.save(p,recovered,ScheduleLoad.Saved(s)))
        assertNotNull(reopened.save(p,recovered,ScheduleLoad.Saved(active)))
        val changed=policy(charging=false)
        assertEquals(ScheduleLoad.PolicyMismatch,reopened.load(changed))
        assertNull(reopened.save(changed,initial(changed),ScheduleLoad.PolicyMismatch))
        val second=policy(identity=PairIdentity("other","left","right"))
        assertNull(reopened.save(second,initial(second),ScheduleLoad.Missing))
        val file=dir.listFiles()!!.single { it.name.endsWith(".state") }
        val bytes=file.readBytes()
        assertFalse(bytes.toString(Charsets.ISO_8859_1).contains("trusted-fixture"))
        bytes[10]=(bytes[10].toInt() xor 1).toByte();file.writeBytes(bytes)
        assertEquals(ScheduleLoad.Unavailable,reopened.load(p))
        assertNull(reopened.save(p,recovered,ScheduleLoad.Unavailable))
        assertArrayEquals(bytes,file.readBytes())
    }

    @Test fun rulePolicyChangeBoundsAndSsidFingerprintValidated() {
        val p=policy();val changed=policy(ssids=setOf(other))
        assertNotEquals(p.fingerprint,changed.fingerprint)
        assertEquals(PreviewScheduleDecision.Blocked(ScheduleReason.POLICY_CHANGED),changed.evaluate(initial(p),env(start),start))
        assertThrows(IllegalArgumentException::class.java){SsidFingerprint.fromExactBytes(ByteArray(0))}
        assertThrows(IllegalArgumentException::class.java){SsidFingerprint.fromExactBytes(ByteArray(33))}
        assertThrows(IllegalArgumentException::class.java){FolderPairPreviewSchedulePolicy(id,PairDirection.BIDIRECTIONAL,rules,fallbackIntervalMs=1)}
        assertThrows(IllegalArgumentException::class.java){FolderPairPreviewSchedulePolicy(id,PairDirection.BIDIRECTIONAL,rules,allowedSsids=(0..16).map { SsidFingerprint.fromExactBytes(byteArrayOf(it.toByte())) }.toSet())}
    }
}
