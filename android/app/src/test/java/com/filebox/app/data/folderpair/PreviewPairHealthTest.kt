package com.mounvix.app.data.folderpair

import com.mounvix.app.ui.previewConstraintLines
import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.util.Base64

class PreviewPairHealthTest {
    private val profile=LiveProfileIdentity("a".repeat(64),"https://fixture.invalid/app/")
    private val config=LiveFolderPairConfig.enroll(profile,
        "content://com.android.externalstorage.documents/tree/primary%3AGranted",
        "https://fixture.invalid/app/dav/share/","fixture-root",pin,PairDirection.BIDIRECTIONAL)
    private val policy=FolderPairPreviewSchedulePolicy(config.identity,config.direction,
        FolderPairRuleSettings.create(config.identity),enabled=true)
    private val reg=PreviewWorkRegistration(profile.key,enrollmentFingerprint(config),PreviewWorkPolicySpec.from(policy),
        "ab0399f1-0fb1-45ab-8d24-0f4390ce2789",true,0,1000)
    private val state=PreviewScheduleLifecycle.initialize(policy,1000)

    @Test fun missingOrForeignRegistrationNeverReadsJournal() {
        var calls=0
        fun get(r:PreviewRegistrationRead,current:()->LiveProfileIdentity?={profile},
                record:()->LiveConfigRead={LiveConfigRead.Saved(config)}) =
            PreviewPairHealthReader.read(profile,config,current,record,{r},{calls++;error("not admitted")})
        assertEquals(PreviewPairHealth.NoRegistration,get(PreviewRegistrationRead.Missing))
        assertEquals(PreviewPairHealth.Unavailable,get(PreviewRegistrationRead.Unavailable))
        assertEquals(PreviewPairHealth.Unavailable,get(PreviewRegistrationRead.Missing,{null}))
        assertEquals(PreviewPairHealth.Unavailable,get(PreviewRegistrationRead.Missing,record={LiveConfigRead.Missing}))
        assertEquals(PreviewPairHealth.Unavailable,get(PreviewRegistrationRead.Saved(reg.copy(enrollmentDigest="b".repeat(64)))))
        assertEquals(0,calls)
    }

    @Test fun boundedNewestAdvisoryHistoryAndUnfinishedCheckpointAreNotRuntimeStatus() {
        val entries=listOf(
            PreviewHistoryEntry("ab0399f1-0fb1-45ab-8d24-0f4390ce2790",PreviewTrigger.SCHEDULED_FALLBACK,
                PreviewHistoryOutcome.COMPLETE,2000,2001,7),
            PreviewHistoryEntry(null,PreviewTrigger.SCHEDULED_FALLBACK,PreviewHistoryOutcome.SKIPPED,2002,2002,0,ScheduleReason.WIFI_REQUIRED),
            PreviewHistoryEntry(null,PreviewTrigger.SCHEDULED_FALLBACK,PreviewHistoryOutcome.SKIPPED,2003,2003,0,ScheduleReason.CHARGING_REQUIRED),
            PreviewHistoryEntry(null,PreviewTrigger.SCHEDULED_FALLBACK,PreviewHistoryOutcome.SKIPPED,2004,2004,0,ScheduleReason.ADMISSION_UNAVAILABLE))
        val active=ActivePreviewCheckpoint("ab0399f1-0fb1-45ab-8d24-0f4390ce2791",PreviewTrigger.SCHEDULED_FALLBACK,2005,2006,3)
        val snapshot=state.copy(updatedAtMs=2006,lastAttemptAtMs=2005,lastCompletedPreviewAtMs=2001,
            history=entries,active=active,droppedHistoryEntries=11)
        fun get(r:PreviewWorkRegistration,s:PreviewScheduleState)=PreviewPairHealthReader.read(profile,config,{profile},
            {LiveConfigRead.Saved(config)},{PreviewRegistrationRead.Saved(r)},
            {assertEquals(policy.fingerprint,it.fingerprint);ScheduleLoad.Saved(s)}) as PreviewPairHealth.Recorded
        val result=get(reg,snapshot)
        assertTrue(result.registrationActive);assertEquals(2006L,result.snapshotAtMs)
        assertEquals(2001L,result.lastCompletedAtMs);assertTrue(result.unfinishedCheckpoint)
        assertEquals(4,result.retainedEntries);assertEquals(11L,result.droppedEntries)
        assertEquals(listOf(ScheduleReason.ADMISSION_UNAVAILABLE,ScheduleReason.CHARGING_REQUIRED,ScheduleReason.WIFI_REQUIRED),
            result.recent.map{it.skipReason})
        assertTrue(result.recent.all{it.outcome==PreviewHistoryOutcome.SKIPPED&&it.rowsObserved==0})
        val initial=get(reg.copy(active=false),state)
        assertFalse(initial.registrationActive);assertNull(initial.lastCompletedAtMs)
        assertFalse(initial.unfinishedCheckpoint);assertTrue(initial.recent.isEmpty())
    }

    @Test fun missingCorruptWrongPolicyAndRacesFailClosed() {
        fun read(journal:ScheduleLoad,rs:(String)->PreviewRegistrationRead={PreviewRegistrationRead.Saved(reg)},
                 current:()->LiveProfileIdentity?={profile},record:()->LiveConfigRead={LiveConfigRead.Saved(config)}) =
            PreviewPairHealthReader.read(profile,config,current,record,rs,{journal})
        for(j in listOf(ScheduleLoad.Unavailable,ScheduleLoad.Missing,ScheduleLoad.PolicyMismatch,
            ScheduleLoad.Saved(state.copy(policyFingerprint="b".repeat(64)))))
            assertEquals(PreviewPairHealth.Unavailable,read(j))
        var reads=0
        assertEquals(PreviewPairHealth.Unavailable,read(ScheduleLoad.Saved(state),rs={
            if(++reads==1)PreviewRegistrationRead.Saved(reg)else PreviewRegistrationRead.Missing
        }))
        reads=0
        assertEquals(PreviewPairHealth.Unavailable,read(ScheduleLoad.Saved(state),current={
            if(++reads<=2)profile else null
        }))
        reads=0
        assertEquals(PreviewPairHealth.Unavailable,read(ScheduleLoad.Saved(state),record={
            if(++reads==1)LiveConfigRead.Saved(config)else LiveConfigRead.Missing
        }))
        val fabricated=state.copy(updatedAtMs=1001,lastAttemptAtMs=1000,lastCompletedPreviewAtMs=1001)
        assertEquals(PreviewPairHealth.Unavailable,read(ScheduleLoad.Saved(fabricated)))
    }
    @Test fun exactPolicySummaryUsesEffectiveWifiAndOnlyNetworkCount() {
        fun get(p:FolderPairPreviewSchedulePolicy,active:Boolean=true):PreviewPairHealth.Recorded {
            val r=reg.copy(spec=PreviewWorkPolicySpec.from(p),active=active)
            return PreviewPairHealthReader.read(profile,config,{profile},{LiveConfigRead.Saved(config)},
                {PreviewRegistrationRead.Saved(r)},{ScheduleLoad.Saved(PreviewScheduleLifecycle.initialize(p,1000))})
                as PreviewPairHealth.Recorded
        }
        val original=get(policy)
        assertTrue(original.constraints.wifiRequired);assertFalse(original.constraints.chargingRequired)
        assertEquals(0,original.constraints.allowedSsidCount);assertNull(original.constraints.utcWindow)
        val allOpen=FolderPairPreviewSchedulePolicy(config.identity,config.direction,FolderPairRuleSettings.create(config.identity),
            enabled=true,requireWifi=false)
        assertFalse(get(allOpen).constraints.wifiRequired)
        val fingerprints=setOf(SsidFingerprint("a".repeat(64)),SsidFingerprint("b".repeat(64)))
        val window=PreviewUtcWindow(65,0,1440)
        val constrained=FolderPairPreviewSchedulePolicy(config.identity,config.direction,FolderPairRuleSettings.create(config.identity),
            enabled=true,requireWifi=false,requireCharging=true,allowedSsids=fingerprints,utcWindow=window)
        val result=get(constrained,active=false)
        assertFalse(result.registrationActive)
        assertTrue(result.constraints.wifiRequired) // allowlist also requires Wi-Fi
        assertTrue(result.constraints.chargingRequired)
        assertEquals(2,result.constraints.allowedSsidCount)
        assertEquals(window,result.constraints.utcWindow)
        val lines=previewConstraintLines(result.constraints)
        assertFalse(fingerprints.any { it.sha256 in lines.joinToString(" ") })
        assertTrue(lines.any { "00:00" in it && "24:00" in it && "UTC" in it })
        assertTrue(lines.any { "Пн, Вс" in it })
        assertTrue(lines.any { "SSID: 2" in it })
        assertTrue(previewConstraintLines(original.constraints).any { "окно UTC не задано" in it })
    }

    companion object {
        private val pin by lazy { Base64.getEncoder().encodeToString(KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public.encoded) }
    }
}
