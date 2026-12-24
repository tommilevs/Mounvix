package com.mounvix.app.data.folderpair

import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.streamingaead.StreamingAeadConfig2026
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingParameters
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.util.UUID
import java.security.MessageDigest

class TinkSelectedFileEncryptionProviderTest {
    private val profile="a".repeat(64)
    private fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString(""){"%02x".format(it.toInt()and 255)}
    private fun intent(bytes:ByteArray,path:String="fixture.bin")=SelectedFileEncryptionIntent(
        CacheContentKey(CacheOwner(profile,"root",path),FileVersion(bytes.size.toLong(),sha256=hash(bytes)),hash(bytes)),
        UUID.randomUUID(),true)
    private fun fresh()=KeysetHandle.generateNew(TinkSelectedFileEncryptionProvider.parameters(),StreamingAeadConfig2026.get())
    private val references=java.util.IdentityHashMap<KeysetHandle,TinkEnrolledKeyBinding>()
    private fun binding(key:KeysetHandle)=references.getOrPut(key){TinkEnrolledKeyBinding(profile,UUID.randomUUID(),1,key.primary.id)}
    /** Disposable authority only: atomic single-process map demonstrates
     * cross-instance behavior; not a durable or deployed authority. */
    private class FixtureAuthority(
        val key:TinkEnrolledKey,
        private val check:()->Boolean={true},
        private val claimFailure:TinkSealClaim?=null
    ):TinkSelectedAuthority{
        private val claims=mutableMapOf<Pair<String,UUID>,Pair<CacheContentKey,TinkEnrolledKeyBinding>>()
        var resolves=0;private set
        override fun resolve(binding:TinkEnrolledKeyBinding):TinkEnrolledKey?{
            resolves++
            return key.takeIf{it.binding==binding}
        }
        override fun current(intent:SelectedFileEncryptionIntent,operation:TinkSelectedOperation,key:TinkEnrolledKey)=
            key===this.key&&intent.selection.owner.profileKey==key.binding.profileKey&&check()
        @Synchronized override fun consumeSeal(intent:SelectedFileEncryptionIntent,key:TinkEnrolledKey):TinkSealClaim{
            if(!current(intent,TinkSelectedOperation.SEAL,key))return TinkSealClaim.DENIED
            if(claimFailure!=null)return claimFailure
            val id=key.binding.profileKey to intent.operationId
            if(claims.containsKey(id))return TinkSealClaim.ALREADY_USED
            claims[id]=intent.selection to key.binding
            return TinkSealClaim.CLAIMED
        }
    }
    private fun provider(key:KeysetHandle,i:SelectedFileEncryptionIntent,
                         current:()->Boolean={true}):TinkSelectedFileEncryptionProvider{
        val b=binding(key)
        return TinkSelectedFileEncryptionProvider.create(b,i,FixtureAuthority(TinkEnrolledKey(b,key),current),true)!!
    }
    private fun provider(a:FixtureAuthority,i:SelectedFileEncryptionIntent)=
        TinkSelectedFileEncryptionProvider.create(a.key.binding,i,a,true)!!
    /** No reader has access to staged bytes before complete. Disposable
     * in-memory fixture, not actual private filesystem implementation. */
    private class Quarantine(private val onStage:()->Unit={}):PrivateAuthenticatedDestination{
        private val staged=ByteArrayOutputStream()
        var completed=false;private set
        var uncertain=false;private set
        val count get()=staged.size()
        override fun stage(bytes:ByteArray,offset:Int,length:Int){
            assertFalse(completed);assertFalse(uncertain)
            assertTrue(length in 1..65536)
            staged.write(bytes,offset,length);onStage()
        }
        override fun authenticateComplete(){assertFalse(uncertain);completed=true}
        override fun preserveUncertain(){uncertain=true}
        fun exposed():ByteArray?=if(completed&&!uncertain)staged.toByteArray() else null
    }
    private fun seal(p:TinkSelectedFileEncryptionProvider,i:SelectedFileEncryptionIntent,data:ByteArray):ByteArray{
        val dest=Quarantine()
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,p.seal(i,data.inputStream(),dest,InventoryCancellation.NONE))
        return dest.exposed()!!
    }

    @Test fun defaultOffRejectsIneligibleAndUnreviewedKeyset(){
        val i=intent(byteArrayOf(1));val key=fresh()
        val b=binding(key);val authority=FixtureAuthority(TinkEnrolledKey(b,key))
        assertNull(TinkSelectedFileEncryptionProvider.create(b,i,authority))
        assertNull(TinkSelectedFileEncryptionProvider.create(null,i,authority,true))
        assertNull(TinkSelectedFileEncryptionProvider.create(b,i.copy(explicitlySelected=false),authority,true))
        assertEquals(0,authority.resolves)
        assertNull(TinkSelectedFileEncryptionProvider.create(b.copy(profileKey="b".repeat(64)),i,authority,true))
        assertEquals(0,authority.resolves)
        assertNull(TinkSelectedFileEncryptionProvider.create(b.copy(keyVersion=2),i,authority,true))
        assertNull(TinkSelectedFileEncryptionProvider.create(b.copy(keyReference=UUID.randomUUID()),i,authority,true))
        assertNull(TinkSelectedFileEncryptionProvider.create(b.copy(tinkPrimaryId=if(b.tinkPrimaryId==1)2 else 1),i,authority,true))
        val mismatchedId=b.copy(tinkPrimaryId=if(b.tinkPrimaryId==1)2 else 1)
        assertNull(TinkSelectedFileEncryptionProvider.create(mismatchedId,i,FixtureAuthority(TinkEnrolledKey(mismatchedId,key)),true))
        val wrongParams=AesGcmHkdfStreamingParameters.builder().setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16).setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(4096).build()
        val wrongKey=KeysetHandle.generateNew(wrongParams,StreamingAeadConfig2026.get())
        val wrongBinding=binding(wrongKey)
        assertNull(TinkSelectedFileEncryptionProvider.create(wrongBinding,i,FixtureAuthority(TinkEnrolledKey(wrongBinding,wrongKey)),true))
        val d=Quarantine()
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.NOT_ADMITTED),
            provider(key,i){false}.seal(i,byteArrayOf(1).inputStream(),d,InventoryCancellation.NONE))
        assertEquals(0,d.count);assertFalse(d.uncertain)
        assertNull(TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(256L*1024*1024))
        assertNotNull(TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(255L*1024*1024))
    }

    @Test fun actualTinkRoundTripAuthenticatesEmptyAndBoundaryLengths(){
        for(n in listOf(0,1,65496,65497,131016,131017,200000)){
            val data=ByteArray(n){(it*17).toByte()};val i=intent(data);val key=fresh();val p=provider(key,i)
            val encrypted=seal(p,i,data)
            assertEquals(TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(n.toLong()),encrypted.size.toLong())
            val opened=Quarantine()
            assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
                provider(key,i).open(i,encrypted.inputStream(),opened,InventoryCancellation.NONE))
            assertArrayEquals(data,opened.exposed())
            assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.ALREADY_USED),
                p.seal(i,data.inputStream(),Quarantine(),InventoryCancellation.NONE))
        }
    }

    @Test fun stableAadRejectsWrongOperationPathKeyAndCiphertextSuffix(){
        val data=ByteArray(140000){it.toByte()};val i=intent(data);val key=fresh();val p=provider(key,i)
        val enc=seal(p,i,data)
        assertArrayEquals(p.associatedData(i),provider(key,i).associatedData(i))
        val wrongId=i.copy(operationId=UUID.randomUUID())
        val wrongPath=intent(data,path="other.bin").copy(operationId=i.operationId)
        for(pair in listOf(provider(key,wrongId) to wrongId,provider(key,wrongPath) to wrongPath,provider(fresh(),i) to i)){
            val d=Quarantine()
            assertTrue(pair.first.open(pair.second,enc.inputStream(),d,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
            assertNull(d.exposed());assertTrue(d.uncertain)
        }
        val suffix=Quarantine()
        assertTrue(p.open(i,(enc+byteArrayOf(0)).inputStream(),suffix,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
        assertNull(suffix.exposed());assertTrue(suffix.uncertain)
    }

    @Test fun tamperTruncationReorderNoPublicationEvenAfterPartialAuthenticPlaintext(){
        val data=ByteArray(200000){it.toByte()};val i=intent(data);val key=fresh();val p=provider(key,i)
        val enc=seal(p,i,data)
        val laterTamper=enc.copyOf().apply{this[size-1]=(this[size-1].toInt()xor 1).toByte()}
        val reordered=enc.copyOf().apply{
            val a=copyOfRange(65536,131072);val b=copyOfRange(131072,196608)
            b.copyInto(this,65536);a.copyInto(this,131072)
        }
        for(bad in listOf(laterTamper,enc.copyOf(enc.size-1),enc.copyOf(65536),reordered,byteArrayOf())){
            val d=Quarantine()
            assertTrue(p.open(i,bad.inputStream(),d,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
            assertNull(d.exposed());assertFalse(d.completed);assertTrue(d.uncertain)
        }
        val partial=Quarantine()
        p.open(i,laterTamper.inputStream(),partial,InventoryCancellation.NONE)
        assertTrue("fixture must exercise quarantine after earlier authentic segments",partial.count>0)
        assertNull(partial.exposed())
    }

    @Test fun changedAdmissionCancellationWrongSourceAndStageFailureFailClosed(){
        val data=ByteArray(180000){it.toByte()};val i=intent(data);val key=fresh();val p=provider(key,i)
        val wrong=data.copyOf().apply{this[0]=1}
        val bad=Quarantine()
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.INVALID_SOURCE),
            p.seal(i,wrong.inputStream(),bad,InventoryCancellation.NONE))
        assertNull(bad.exposed());assertTrue(bad.uncertain)
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.ALREADY_USED),
            p.seal(i,data.inputStream(),Quarantine(),InventoryCancellation.NONE))
        val retry=i.copy(operationId=UUID.randomUUID());val fresh=provider(key,retry);val enc=seal(fresh,retry,data)
        var cancel=false
        val stopped=Quarantine{cancel=true}
        assertTrue(fresh.open(retry,enc.inputStream(),stopped,InventoryCancellation{cancel}) is SelectedEncryptionOutcome.Failed)
        assertNull(stopped.exposed());assertTrue(stopped.uncertain)
        var admitted=true
        val revoked=Quarantine{admitted=false}
        assertTrue(provider(key,retry){admitted}.open(retry,enc.inputStream(),revoked,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
        assertNull(revoked.exposed());assertTrue(revoked.uncertain)
        val stageFailure=Quarantine{throw java.io.IOException("fixture")}
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.UNCERTAIN),
            fresh.open(retry,enc.inputStream(),stageFailure,InventoryCancellation.NONE))
        assertNull(stageFailure.exposed());assertTrue(stageFailure.uncertain)
    }

    @Test fun authoritativeSealClaimSharedAcrossProvidersAndOpenRetainsCreationId(){
        val data=ByteArray(70000){it.toByte()};val i=intent(data);val key=fresh();val b=binding(key)
        val a=FixtureAuthority(TinkEnrolledKey(b,key))
        val first=provider(a,i);val other=provider(a,i)
        val enc=seal(first,i,data)
        var reads=0
        val untouched=object:java.io.InputStream(){override fun read():Int{reads++;return -1}}
        val dest=Quarantine()
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.ALREADY_USED),
            other.seal(i,untouched,dest,InventoryCancellation.NONE))
        assertEquals(0,reads);assertEquals(0,dest.count);assertFalse(dest.uncertain)
        val opened=Quarantine()
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            other.open(i,enc.inputStream(),opened,InventoryCancellation.NONE))
        assertArrayEquals(data,opened.exposed())
        // Authority unavailable is not a local fallback to a per-object flag.
        val unavailable=FixtureAuthority(TinkEnrolledKey(b,key),claimFailure=TinkSealClaim.UNAVAILABLE)
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.UNCERTAIN),
            provider(unavailable,i).seal(i,untouched,Quarantine(),InventoryCancellation.NONE))
        assertEquals(0,reads)
    }

    @Test fun keyReferenceAndVersionAreAuthenticatedEvenWithSameUnderlyingKey(){
        val data="fixture".toByteArray();val i=intent(data);val key=fresh();val b=binding(key)
        val original=FixtureAuthority(TinkEnrolledKey(b,key))
        val p=provider(original,i);val encrypted=seal(p,i,data)
        for(other in listOf(b.copy(keyReference=UUID.randomUUID()),b.copy(keyVersion=2))){
            val q=provider(FixtureAuthority(TinkEnrolledKey(other,key)),i)
            assertFalse(p.associatedData(i).contentEquals(q.associatedData(i)))
            val d=Quarantine()
            assertTrue(q.open(i,encrypted.inputStream(),d,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
            assertNull(d.exposed());assertTrue(d.uncertain)
        }
    }

    @Test fun sourceClosedWhenHeaderSinkFailsAndClaimIsNeverReleased(){
        val data=ByteArray(70000){it.toByte()};val i=intent(data);val key=fresh();val b=binding(key)
        val a=FixtureAuthority(TinkEnrolledKey(b,key))
        var closed=false
        var reads=0
        val source=object:java.io.ByteArrayInputStream(data){
            override fun read(bytes:ByteArray,offset:Int,len:Int):Int{reads++;return super.read(bytes,offset,len)}
            override fun close(){closed=true;super.close()}
        }
        val failed=Quarantine{throw java.io.IOException("fixture header sink")}
        assertTrue(provider(a,i).seal(i,source,failed,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
        assertTrue(closed);assertTrue(failed.uncertain);assertNull(failed.exposed())
        assertEquals("Tink writes header during stream creation",0,reads)
        assertEquals(SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.ALREADY_USED),
            provider(a,i).seal(i,data.inputStream(),Quarantine(),InventoryCancellation.NONE))
    }

    @Test fun admissionRevokedAfterFinalPlainStageDoesNotReadRawSuffixOrComplete(){
        val data=ByteArray(20000){it.toByte()};val i=intent(data);val key=fresh();val b=binding(key)
        val a=FixtureAuthority(TinkEnrolledKey(b,key));val enc=seal(provider(a,i),i,data)
        var active=true;var rawSingleReadsAfterRevocation=0
        val input=object:java.io.ByteArrayInputStream(enc){
            override fun read():Int{if(!active)rawSingleReadsAfterRevocation++;return super.read()}
            override fun read(bytes:ByteArray,offset:Int,len:Int):Int{
                if(!active)rawSingleReadsAfterRevocation++
                return super.read(bytes,offset,len)
            }
        }
        val d=Quarantine{active=false}
        assertTrue(provider(key,i){active}.open(i,input,d,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
        assertEquals(0,rawSingleReadsAfterRevocation)
        assertNull(d.exposed());assertTrue(d.uncertain)
    }
    @Test fun highBitUnsignedTinkPrimaryIdPreservesExactBinding(){
        val key=KeysetHandle.newBuilder().setConfiguration(StreamingAeadConfig2026.get())
            .addEntry(KeysetHandle.generateEntryFromParameters(TinkSelectedFileEncryptionProvider.parameters())
                .withFixedId(Int.MIN_VALUE).makePrimary()).build()
        assertEquals(Int.MIN_VALUE,key.primary.id)
        val data="unsigned id".toByteArray();val i=intent(data);val b=binding(key)
        val a=FixtureAuthority(TinkEnrolledKey(b,key));val p=provider(a,i)
        val enc=seal(p,i,data);val opened=Quarantine()
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,p.open(i,enc.inputStream(),opened,InventoryCancellation.NONE))
        assertArrayEquals(data,opened.exposed())
    }
    @Test fun revocationDuringPlainReadPreventsAnyStage(){
        val data=ByteArray(200000){it.toByte()};val i=intent(data);val key=fresh()
        val p=provider(key,i);val enc=seal(p,i,data)
        var active=true;var revoked=false
        // Actual Tink 64KiB decrypting stream reads first two ciphertext
        // segments + lookahead before a full 64KiB plaintext read returns.
        // Revoke while the source supplies that second lookahead byte.
        val input=object:java.io.ByteArrayInputStream(enc){
            override fun read(bytes:ByteArray,offset:Int,len:Int):Int{
                val n=super.read(bytes,offset,len)
                if(pos>=131073){active=false;revoked=true}
                return n
            }
        }
        val destination=Quarantine()
        assertTrue(provider(key,i){active}.open(i,input,destination,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
        assertTrue("fixture must revoke during source read",revoked)
        assertEquals(0,destination.count)
        assertNull(destination.exposed());assertTrue(destination.uncertain)
    }
}
