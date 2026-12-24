package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.nio.ByteBuffer
import java.util.Base64

class FolderPairPreviewWorkContractTest {
    @get:Rule val temp=TemporaryFolder()
    private val now=1000L
    private val profile=LiveProfileIdentity("a".repeat(64),"https://fixture.invalid/app/")
    private fun config()=LiveFolderPairConfig.enroll(profile,
        "content://com.android.externalstorage.documents/tree/primary%3AGranted","https://fixture.invalid/app/dav/share/",
        "fixture-root",Base64.getEncoder().encodeToString(key.public.encoded),PairDirection.BIDIRECTIONAL)
    private fun policy(c:LiveFolderPairConfig,enabled:Boolean=true,ssids:Set<SsidFingerprint> = emptySet())=
        FolderPairPreviewSchedulePolicy(c.identity,c.direction,FolderPairRuleSettings.create(c.identity,includeTypes=setOf(PairFileType.PHOTO),
            excludeMasks="skip*",minKiB=1,maxAgeDays=30),enabled=enabled,requireCharging=true,allowedSsids=ssids,
            fallbackIntervalMs=900_000)
    private fun env(at:Long)=PreviewEnvironment(at,ObservedTruth.YES,ObservedTruth.YES)

    private class FakeWork:PreviewWorkPort{
        val jobs=LinkedHashMap<String,PreviewWorkRegistration>()
        var upserts=0
        var cancels=0
        var succeed=true
        var onCancel:(()->Unit)?=null
        override fun upsert(registration:PreviewWorkRegistration):Boolean{
            upserts++;if(succeed)jobs[registration.workName]=registration;return succeed
        }
        override fun cancel(uniqueName:String):Boolean{
            cancels++;onCancel?.invoke();if(succeed)jobs.remove(uniqueName);return succeed
        }
    }
    private inner class Fixture{
        val registryDir=temp.newFolder()
        val journalDir=temp.newFolder()
        val registry=PreviewWorkRegistrationStore(registryDir)
        val journal=PreviewScheduleStore(journalDir)
        val port=FakeWork()
        val coordinator=FolderPairPreviewWorkCoordinator(registry,journal,port)
        fun register(c:LiveFolderPairConfig,p:FolderPairPreviewSchedulePolicy=policy(c))=
            coordinator.register(c,profile,LiveConfigRead.Saved(c),p,true,now)
        fun reg(c:LiveFolderPairConfig)=(registry.load(c.pairId) as PreviewRegistrationRead.Saved).registration
        fun run(reg:PreviewWorkRegistration,c:LiveFolderPairConfig,at:Long=now+900_000,
                currentProfile:()->LiveProfileIdentity?={profile},currentConfig:()->LiveConfigRead={LiveConfigRead.Saved(c)},
                grant:(LiveFolderPairConfig)->Boolean={true},environment:()->PreviewEnvironment?={env(at)},
                cancellation:InventoryCancellation=InventoryCancellation.NONE)=
            FolderPairPreviewWorkRunner(registry,journal).run(reg.input,currentProfile,currentConfig,grant,environment,{at},cancellation)
    }

    @Test fun utcWindowCodecUsesV2OnlyForExplicitOptInAndPreservesLegacyV1Bytes(){
        val id=PairIdentity("d8b7b63d-54bb-44f8-9981-349bb3ad43ae","left-root","right-root")
        fun registration(window:PreviewUtcWindow?) : PreviewWorkRegistration {
            val p=FolderPairPreviewSchedulePolicy(id,PairDirection.BIDIRECTIONAL,
                FolderPairRuleSettings.create(id),enabled=true,utcWindow=window)
            return PreviewWorkRegistration("a".repeat(64),"b".repeat(64),PreviewWorkPolicySpec.from(p),
                "ab0399f1-0fb1-45ab-8d24-0f4390ce2789",true,0,now)
        }
        fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
        fun hex(bytes:ByteArray)=bytes.joinToString(""){ "%02x".format(it.toInt()and 255) }
        val legacy=registration(null)
        val oldDir=temp.newFolder()
        val oldStore=PreviewWorkRegistrationStore(oldDir)
        assertTrue(oldStore.save(legacy,PreviewRegistrationRead.Missing))
        val old=oldDir.listFiles()!!.single{it.name.endsWith(".registration")}.readBytes()
        assertEquals(411,old.size)
        assertEquals("c571b97cbd4b45cf7f482b2fa11a766c6d9cac46c578064b37e558f1c9e3e2cc",hex(hash(old)))
        assertEquals(1,ByteBuffer.wrap(old).getInt(4))
        assertEquals(PreviewRegistrationRead.Saved(legacy),PreviewWorkRegistrationStore(oldDir).load(id.pairId))
        val window=PreviewUtcWindow(1 shl 3,20,21)
        val current=registration(window)
        assertNotEquals(legacy.spec.policy().fingerprint,current.spec.policy().fingerprint)
        val dir=temp.newFolder()
        val store=PreviewWorkRegistrationStore(dir)
        assertTrue(store.save(current,PreviewRegistrationRead.Missing))
        val file=dir.listFiles()!!.single{it.name.endsWith(".registration")}
        val bytes=file.readBytes()
        assertEquals(2,ByteBuffer.wrap(bytes).getInt(4))
        assertEquals(PreviewRegistrationRead.Saved(current),PreviewWorkRegistrationStore(dir).load(id.pairId))
        assertEquals(window,(store.load(id.pairId) as PreviewRegistrationRead.Saved).registration.spec.policy().utcWindow)
        // Rechecksummed malformed window and unknown version must fail the codec,
        // not merely fail a checksum. No repair/overwrite of unavailable records.
        for (offset in listOf(4, bytes.size-32-12, bytes.size-32-4)) {
            val payload=bytes.copyOfRange(0,bytes.size-32)
            ByteBuffer.wrap(payload).putInt(offset,if(offset==4)99 else 0)
            val bad=payload+hash(payload)
            file.writeBytes(bad)
            assertEquals(PreviewRegistrationRead.Unavailable,store.load(id.pairId))
            assertFalse(store.save(current,PreviewRegistrationRead.Unavailable))
            assertArrayEquals(bad,file.readBytes())
        }
    }

    @Test fun utcWindowWorkerRecordsBlockedSkipNeverAttemptsAndDoesNotAutoMigrate(){
        val f=Fixture();val c=config()
        // Epoch day zero is Thursday; fallback 15 min, window 20-21 min.
        val window=PreviewUtcWindow(1 shl 3,20,21)
        val p=FolderPairPreviewSchedulePolicy(c.identity,c.direction,FolderPairRuleSettings.create(c.identity),
            enabled=true,fallbackIntervalMs=900_000,utcWindow=window)
        assertEquals(WorkRegistrationOutcome.REGISTERED,f.register(c,p))
        val reg=f.reg(c)
        assertEquals(WorkRegistrationOutcome.DENIED,f.register(c,FolderPairPreviewSchedulePolicy(c.identity,c.direction,
            FolderPairRuleSettings.create(c.identity),enabled=true,fallbackIntervalMs=900_000)))
        assertEquals(1,f.port.upserts)
        val due=now+900_000
        assertEquals(PreviewWorkResult(PreviewWorkStatus.CONSTRAINT_BLOCKED,ScheduleReason.TIME_WINDOW_BLOCKED),f.run(reg,c,due))
        val blocked=(f.journal.load(p) as ScheduleLoad.Saved).state
        assertEquals(ScheduleReason.TIME_WINDOW_BLOCKED,blocked.history.single().skipReason)
        assertNull(blocked.lastAttemptAtMs);assertNull(blocked.active);assertNull(blocked.lastCompletedPreviewAtMs)
        assertEquals(PreviewWorkResult(PreviewWorkStatus.CONSTRAINT_BLOCKED,ScheduleReason.TIME_WINDOW_BLOCKED),f.run(reg,c,due+1))
        assertEquals(blocked,(f.journal.load(p) as ScheduleLoad.Saved).state)
        val opening=20*60_000L
        assertEquals(PreviewWorkResult(PreviewWorkStatus.ADMISSION_UNAVAILABLE,ScheduleReason.ADMISSION_UNAVAILABLE),f.run(reg,c,opening))
        val after=(f.journal.load(p) as ScheduleLoad.Saved).state
        assertEquals(listOf(ScheduleReason.TIME_WINDOW_BLOCKED,ScheduleReason.ADMISSION_UNAVAILABLE),after.history.map{it.skipReason})
        assertNull(after.lastAttemptAtMs);assertNull(after.active);assertNull(after.lastCompletedPreviewAtMs)
    }

    @Test fun groupingNamesPersistExactlyWithoutImplicitMigrationOrScheduling(){
        val c=config()
        val modes=listOf(PairDateGrouping.NONE, PairDateGrouping.EXIF_YEAR_MONTH, PairDateGrouping.EXIF_YEAR_MONTH_DAY,
            PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH, PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH_DAY)
        val fingerprints=HashSet<String>()
        for(mode in modes){
            val p=FolderPairPreviewSchedulePolicy(c.identity,c.direction,FolderPairRuleSettings.create(c.identity,grouping=mode),enabled=true)
            assertTrue(fingerprints.add(p.fingerprint))
            val spec=PreviewWorkPolicySpec.from(p)
            val registration=PreviewWorkRegistration(profile.key,enrollmentFingerprint(c),spec,
                "ab0399f1-0fb1-45ab-8d24-0f4390ce2789",true,0,now)
            val dir=temp.newFolder()
            // Isolated codec fixture only: no WorkPort, coordinator, platform or scheduler.
            val store=PreviewWorkRegistrationStore(dir)
            assertTrue(store.save(registration,PreviewRegistrationRead.Missing))
            val loaded=(PreviewWorkRegistrationStore(dir).load(c.pairId) as PreviewRegistrationRead.Saved).registration
            assertEquals(mode,loaded.spec.grouping)
            assertEquals(p.fingerprint,loaded.spec.policy().fingerprint)
            assertEquals(registration,loaded)
        }
    }

    @Test fun noDefaultRegistrationAndOnlyExplicitCurrentEnrollmentUpsertsUniqueWork(){
        val f=Fixture();val c=config();val p=policy(c)
        assertEquals(WorkRegistrationOutcome.DENIED,f.coordinator.register(c,profile,LiveConfigRead.Saved(c),p,false,now))
        assertEquals(WorkRegistrationOutcome.DENIED,f.coordinator.register(c,profile,LiveConfigRead.Missing,p,true,now))
        assertEquals(WorkRegistrationOutcome.DENIED,f.coordinator.register(c,profile,LiveConfigRead.Saved(c),policy(c,false),true,now))
        assertEquals(0,f.port.upserts)
        assertEquals(ScheduleLoad.Missing,f.journal.load(p))
        assertEquals(WorkRegistrationOutcome.REGISTERED,f.register(c,p))
        val first=f.reg(c)
        assertEquals(WorkRegistrationOutcome.REGISTERED,f.register(c,p))
        assertEquals(first,f.reg(c))
        assertEquals(1,f.port.jobs.size)
        assertEquals(first.workName,previewWorkName(c.pairId))
        assertEquals(p.fingerprint,first.spec.policy().fingerprint)
        assertEquals(PreviewRegistrationRead.Saved(first),PreviewWorkRegistrationStore(f.registryDir).load(c.pairId))
        val bytes=f.registryDir.listFiles()!!.single{it.name.endsWith(".registration")}.readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(bytes.contains(c.remoteRootUri));assertFalse(bytes.contains(c.publicPinBase64));assertFalse(bytes.contains(c.safTreeUri))
    }

    @Test fun inactiveTombstoneBeforeCancelAndOldTokenNeverRunsAfterReenable(){
        val f=Fixture();val c=config();f.register(c)
        val old=f.reg(c)
        f.port.onCancel={assertFalse(f.reg(c).active)}
        f.port.succeed=false
        assertEquals(WorkRegistrationOutcome.PENDING_PLATFORM,f.coordinator.cancel(c.pairId))
        assertEquals(PreviewWorkStatus.STALE_REGISTRATION,f.run(old,c,environment={error("stale worker")}).status)
        f.port.succeed=true
        assertEquals(WorkRegistrationOutcome.CANCELLED,f.coordinator.cancel(c.pairId))
        assertEquals(WorkRegistrationOutcome.REGISTERED,f.register(c))
        val fresh=f.reg(c)
        assertNotEquals(old.registrationId,fresh.registrationId)
        assertEquals(old.workName,fresh.workName)
        assertEquals(1,f.port.jobs.size)
        assertEquals(PreviewWorkStatus.STALE_REGISTRATION,f.run(old,c).status)
    }

    @Test fun validWakeOnlyRecordsAdmissionUnavailableNeverCompletionOrEndpoint(){
        val f=Fixture();val c=config();val p=policy(c);f.register(c,p)
        val reg=f.reg(c)
        assertEquals(PreviewWorkStatus.NOT_DUE,f.run(reg,c,at=now).status)
        val at=now+900_000
        val blocked=f.run(reg,c,at=at,environment={env(at).copy(charging=ObservedTruth.UNKNOWN)})
        assertEquals(PreviewWorkResult(PreviewWorkStatus.CONSTRAINT_BLOCKED,ScheduleReason.CHARGING_REQUIRED),blocked)
        val result=f.run(reg,c,at=at+1)
        assertEquals(PreviewWorkResult(PreviewWorkStatus.ADMISSION_UNAVAILABLE,ScheduleReason.ADMISSION_UNAVAILABLE),result)
        val state=(f.journal.load(p) as ScheduleLoad.Saved).state
        assertNull(state.active);assertNull(state.lastAttemptAtMs);assertNull(state.lastCompletedPreviewAtMs)
        assertEquals(listOf(ScheduleReason.CHARGING_REQUIRED,ScheduleReason.ADMISSION_UNAVAILABLE),state.history.map{it.skipReason})
        assertTrue(state.history.all{it.outcome==PreviewHistoryOutcome.SKIPPED})
        assertEquals(result,f.run(reg,c,at=at+2))
        assertEquals(state,(f.journal.load(p) as ScheduleLoad.Saved).state)
    }

    @Test fun staleProfileConfigMissingGrantCancellationAndPolicyChangeStopBeforeEnvironment(){
        val f=Fixture();val c=config();val p=policy(c);f.register(c,p)
        val reg=f.reg(c)
        assertEquals(PreviewWorkStatus.PROFILE_CHANGED,f.run(reg,c,currentProfile={null},environment={error("no env")}).status)
        assertEquals(PreviewWorkStatus.CONFIG_CHANGED,f.run(reg,c,currentConfig={LiveConfigRead.Missing},environment={error("no env")}).status)
        assertEquals(PreviewWorkStatus.LOCAL_GRANT_UNKNOWN,f.run(reg,c,grant={false},environment={error("no env")}).status)
        assertEquals(PreviewWorkStatus.CANCELLED,f.run(reg,c,cancellation=InventoryCancellation{true},environment={error("no env")}).status)
        var reads=0
        assertEquals(PreviewWorkStatus.STALE_REGISTRATION,f.run(reg,c,currentProfile={if(++reads==1)profile else null}).status)
        assertEquals(WorkRegistrationOutcome.DENIED,f.register(c,policy(c,ssids=setOf(SsidFingerprint.fromExactBytes(byteArrayOf(1))))))
        assertTrue((f.journal.load(p) as ScheduleLoad.Saved).state.history.isEmpty())
    }

    @Test fun verifiedSsidConstraintCannotUseUnknownAndroidPermission(){
        val f=Fixture();val c=config();val ssid=SsidFingerprint.fromExactBytes("trusted".toByteArray())
        val p=policy(c,ssids=setOf(ssid));f.register(c,p)
        val reg=f.reg(c);val at=now+900_000
        assertEquals(PreviewWorkResult(PreviewWorkStatus.CONSTRAINT_BLOCKED,ScheduleReason.SSID_UNVERIFIED),f.run(reg,c,at=at))
        assertEquals(PreviewWorkStatus.ADMISSION_UNAVAILABLE,
            f.run(reg,c,at=at+1,environment={env(at+1).copy(ssid=SsidObservation.Verified(ssid))}).status)
    }

    @Test fun platformFailurePersistsOptInForIdempotentRetryAndCorruptionFailsClosed(){
        val f=Fixture();val c=config()
        f.port.succeed=false
        assertEquals(WorkRegistrationOutcome.PENDING_PLATFORM,f.register(c))
        val first=f.reg(c)
        f.port.succeed=true
        assertEquals(WorkRegistrationOutcome.REGISTERED,f.register(c))
        assertEquals(first,f.reg(c))
        val file=f.registryDir.listFiles()!!.single{it.name.endsWith(".registration")}
        val bytes=file.readBytes();bytes[10]=(bytes[10].toInt() xor 1).toByte();file.writeBytes(bytes)
        assertEquals(PreviewRegistrationRead.Unavailable,f.registry.load(c.pairId))
        assertEquals(WorkRegistrationOutcome.UNAVAILABLE,f.register(c))
        assertEquals(PreviewWorkStatus.STALE_REGISTRATION,f.run(first,c).status)
        assertArrayEquals(bytes,file.readBytes())
    }

    @Test fun restartFinalizesOldCheckpointWithoutResumingIt(){
        val f=Fixture();val c=config();val p=policy(c);f.register(c,p)
        val state=(f.journal.load(p) as ScheduleLoad.Saved).state
        val at=now+900_000
        val active=(PreviewScheduleLifecycle.begin(p,state,env(at),at) as PreviewScheduleStart.Started).state
        assertNotNull(f.journal.save(p,active,ScheduleLoad.Saved(state)))
        val out=f.run(f.reg(c),c,at=at+1)
        assertEquals(PreviewWorkStatus.NOT_DUE,out.status)
        val recovered=(f.journal.load(p) as ScheduleLoad.Saved).state
        assertNull(recovered.active);assertNull(recovered.lastCompletedPreviewAtMs)
        assertEquals(PreviewHistoryOutcome.INTERRUPTED,recovered.history.last().outcome)
    }

    companion object{
        private val key by lazy{KeyPairGenerator.getInstance("RSA").apply{initialize(2048)}.generateKeyPair()}
    }
}
