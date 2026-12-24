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
    private fun provider(key:KeysetHandle,i:SelectedFileEncryptionIntent,
                         current:()->Boolean={true})=TinkSelectedFileEncryptionProvider.create(key,i,
        TinkSelectedAdmission{asked,_->asked==i&&current()},true)!!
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
        val admission=TinkSelectedAdmission{_,_->true}
        assertNull(TinkSelectedFileEncryptionProvider.create(key,i,admission))
        assertNull(TinkSelectedFileEncryptionProvider.create(null,i,admission,true))
        assertNull(TinkSelectedFileEncryptionProvider.create(key,i.copy(explicitlySelected=false),admission,true))
        val wrongParams=AesGcmHkdfStreamingParameters.builder().setKeySizeBytes(16)
            .setDerivedAesGcmKeySizeBytes(16).setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(4096).build()
        assertNull(TinkSelectedFileEncryptionProvider.create(
            KeysetHandle.generateNew(wrongParams,StreamingAeadConfig2026.get()),i,admission,true))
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
}
