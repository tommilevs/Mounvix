package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Disposable in-memory JCA primitive fixture only. This is intentionally
 * NOT an implemented production provider, serialized format, key enrollment,
 * or reusable encryption routine. Fresh generated key per one-shot fixture;
 * bounded independent records are authenticated to an exact selection and
 * operation, with complete expected count/length verified before release.
 */
class SelectedFileEncryptionContractTest {
    private val profile="a".repeat(64)
    private fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString(""){"%02x".format(it.toInt()and 255)}
    private fun selected(data:ByteArray,path:String="docs/test.bin",profileKey:String=profile)=
        CacheContentKey(CacheOwner(profileKey,"fixture-root",path),FileVersion(data.size.toLong(),sha256=hash(data)),hash(data))
    private fun intent(bytes:ByteArray)=SelectedFileEncryptionIntent(selected(bytes),UUID.randomUUID(),true)
    private fun verified(k:CacheContentKey)=CacheSourceObservation(k.owner,
        SideEvidence(k.owner.rootId,EvidenceQuality.VERIFIED,PathObservation.Present(PairEntryKind.FILE,k.version)))
    private data class Record(val index:Int,val ciphertext:ByteArray)
    private data class Seal(val records:List<Record>?=null,val error:SelectedEncryptionFailure?=null)
    private data class Open(val bytes:ByteArray?=null,val error:SelectedEncryptionFailure?=null)

    /** Counter nonce is safe here ONLY because each fixture key is generated
     * freshly and can seal exactly once. No caller-supplied key/nonce and no
     * persistent session/resume; abort consumes the fixture key for sealing.
     * Associated-data encoding below is an internal test fixture, no format.
     */
    private class Fixture {
        private val key:SecretKey=KeyGenerator.getInstance("AES").apply{init(256,SecureRandom())}.generateKey()
        private var used=false
        private val recordSize=16*1024
        private val maxBytes=128*1024
        private fun digest(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString(""){"%02x".format(it.toInt()and 255)}
        private fun cipher(mode:Int,intent:SelectedFileEncryptionIntent,plan:EncryptionRecordBounds,index:Int):Cipher{
            val nonce=ByteBuffer.allocate(12).putInt(0).putLong(index.toLong()).array()
            val out=ByteArrayOutputStream()
            DataOutputStream(out).use{d->
                d.writeUTF("Mounvix test-only AEAD v1")
                d.writeUTF(intent.selection.blobId)
                d.writeLong(intent.operationId.mostSignificantBits)
                d.writeLong(intent.operationId.leastSignificantBits)
                d.writeLong(plan.totalBytes);d.writeInt(plan.recordBytes)
                d.writeInt(plan.recordCount);d.writeInt(index);d.writeInt(plan.expectedBytes(index))
            }
            return Cipher.getInstance("AES/GCM/NoPadding").apply{
                init(mode,key,GCMParameterSpec(128,nonce));updateAAD(out.toByteArray())
            }
        }
        @Synchronized fun seal(intent:SelectedFileEncryptionIntent,bytes:ByteArray,
                                cancellation:InventoryCancellation=InventoryCancellation.NONE):Seal{
            if(used)return Seal(error=SelectedEncryptionFailure.ALREADY_USED)
            used=true // irrevocably consume before any encryption attempt
            if(!intent.explicitlySelected)return Seal(error=SelectedEncryptionFailure.NOT_ADMITTED)
            if(bytes.size>maxBytes)return Seal(error=SelectedEncryptionFailure.LIMIT)
            if(bytes.size.toLong()!=intent.selection.version.sizeBytes||digest(bytes)!=intent.selection.expectedSha256)
                return Seal(error=SelectedEncryptionFailure.INVALID_SOURCE)
            val plan=EncryptionRecordBounds(bytes.size.toLong(),recordSize)
            val records=ArrayList<Record>()
            return try{
                for(i in 0 until plan.recordCount){
                    if(cancellation.isCancelled())return Seal(error=SelectedEncryptionFailure.CANCELLED)
                    records.add(Record(i,cipher(Cipher.ENCRYPT_MODE,intent,plan,i)
                        .doFinal(bytes,i*recordSize,plan.expectedBytes(i))))
                }
                if(cancellation.isCancelled())Seal(error=SelectedEncryptionFailure.CANCELLED) else Seal(records)
            }catch(_:Exception){Seal(error=SelectedEncryptionFailure.PROVIDER_UNAVAILABLE)}
        }
        fun open(intent:SelectedFileEncryptionIntent,records:List<Record>,
                 cancellation:InventoryCancellation=InventoryCancellation.NONE):Open{
            if(!intent.explicitlySelected)return Open(error=SelectedEncryptionFailure.NOT_ADMITTED)
            val total=intent.selection.version.sizeBytes
            if(total>maxBytes)return Open(error=SelectedEncryptionFailure.LIMIT)
            val plan=EncryptionRecordBounds(total,recordSize)
            if(records.size!=plan.recordCount)return Open(error=SelectedEncryptionFailure.INCOMPLETE)
            // Fixture cap only. No externally readable output until complete.
            val scratch=ByteArray(total.toInt())
            return try{
                for(i in 0 until plan.recordCount){
                    if(cancellation.isCancelled())return Open(error=SelectedEncryptionFailure.CANCELLED)
                    val record=records[i]
                    if(record.index!=i||record.ciphertext.size!=plan.expectedBytes(i)+16)
                        return Open(error=SelectedEncryptionFailure.INCOMPLETE)
                    val plain=cipher(Cipher.DECRYPT_MODE,intent,plan,i).doFinal(record.ciphertext)
                    try{
                        if(plain.size!=plan.expectedBytes(i))return Open(error=SelectedEncryptionFailure.INCOMPLETE)
                        plain.copyInto(scratch,i*recordSize)
                    }finally{plain.fill(0)}
                }
                if(cancellation.isCancelled())return Open(error=SelectedEncryptionFailure.CANCELLED)
                if(digest(scratch)!=intent.selection.expectedSha256)return Open(error=SelectedEncryptionFailure.AUTHENTICATION)
                Open(bytes=scratch.copyOf())
            }catch(_:Exception){Open(error=SelectedEncryptionFailure.AUTHENTICATION)}
            finally{scratch.fill(0)}
        }
    }

    @Test fun explicitSelectionAndStrongProfileRootPathVersionAdmission(){
        val bytes="private fixture".toByteArray();val i=intent(bytes)
        assertTrue(i.admitted(profile,verified(i.selection)))
        assertFalse(i.copy(explicitlySelected=false).admitted(profile,verified(i.selection)))
        assertFalse(i.admitted("b".repeat(64),verified(i.selection)))
        assertFalse(i.admitted(profile,verified(selected(bytes,path="other"))))
        assertFalse(i.admitted(profile,null))
        assertFalse(i.admitted(profile,verified(i.selection).copy(evidence=SideEvidence(i.selection.owner.rootId,
            EvidenceQuality.PARTIAL,PathObservation.Present(PairEntryKind.FILE,i.selection.version)))))
    }

    @Test fun boundsAuthenticateEmptyLastRecordAndRejectOversizedPlans(){
        val empty=EncryptionRecordBounds(0)
        assertEquals(1,empty.recordCount);assertEquals(0,empty.expectedBytes(0))
        val partial=EncryptionRecordBounds(65537)
        assertEquals(2,partial.recordCount);assertEquals(1,partial.expectedBytes(1))
        assertThrows(IllegalArgumentException::class.java){EncryptionRecordBounds(256L*1024*1024+1)}
        assertThrows(IllegalArgumentException::class.java){EncryptionRecordBounds(10,1,1)}
        assertThrows(IllegalArgumentException::class.java){partial.expectedBytes(2)}
    }

    @Test fun actualStandardJcaGcmRoundTripWithFreshOneShotKeyAndEmptyAuthentication(){
        for(data in listOf(ByteArray(0),ByteArray(33001){(it*13).toByte()})){
            val f=Fixture();val i=intent(data)
            val records=f.seal(i,data).records!!
            assertArrayEquals(data,f.open(i,records).bytes)
            assertEquals(SelectedEncryptionFailure.ALREADY_USED,f.seal(i,data).error)
            assertEquals(SelectedEncryptionFailure.AUTHENTICATION,Fixture().open(i,records).error)
            val modified=i.copy(operationId=UUID.randomUUID())
            assertEquals(SelectedEncryptionFailure.AUTHENTICATION,f.open(modified,records).error)
            val other=i.copy(selection=selected(data,path="different"))
            assertEquals(SelectedEncryptionFailure.AUTHENTICATION,f.open(other,records).error)
        }
    }

    @Test fun tamperWrongOrderDuplicateTruncationNoPlaintextRelease(){
        val f=Fixture();val bytes=ByteArray(40000){it.toByte()};val i=intent(bytes)
        val rows=f.seal(i,bytes).records!!
        val corrupt=rows[1].ciphertext.copyOf().apply{this[0]=(this[0].toInt()xor 1).toByte()}
        val tampered=f.open(i,listOf(rows[0],Record(1,corrupt),rows[2]))
        assertEquals(SelectedEncryptionFailure.AUTHENTICATION,tampered.error);assertNull(tampered.bytes)
        for(bad in listOf(rows.dropLast(1),rows.reversed(),listOf(rows[0],rows[0],rows[2]),
            listOf(rows[0],Record(1,rows[1].ciphertext.copyOf(5)),rows[2]))){
            val result=f.open(i,bad)
            assertEquals(SelectedEncryptionFailure.INCOMPLETE,result.error);assertNull(result.bytes)
        }
    }

    @Test fun cancellationConsumesSealSessionAndFreshRetryDoesNotReuseKeyOrNonce(){
        val data=ByteArray(40000){it.toByte()};val i=intent(data)
        val old=Fixture();var checks=0
        val stopped=old.seal(i,data,InventoryCancellation{++checks>1})
        assertEquals(SelectedEncryptionFailure.CANCELLED,stopped.error);assertNull(stopped.records)
        assertEquals(SelectedEncryptionFailure.ALREADY_USED,old.seal(i,data).error)
        val fresh=Fixture();val retry=i.copy(operationId=UUID.randomUUID())
        val records=fresh.seal(retry,data).records!!
        checks=0
        val cancelled=fresh.open(retry,records,InventoryCancellation{++checks>1})
        assertEquals(SelectedEncryptionFailure.CANCELLED,cancelled.error);assertNull(cancelled.bytes)
        assertArrayEquals(data,fresh.open(retry,records).bytes)
        assertEquals(SelectedEncryptionFailure.AUTHENTICATION,old.open(retry,records).error)
        assertEquals(SelectedEncryptionFailure.INVALID_SOURCE,Fixture().seal(i,data.copyOf().apply{this[0]=1}).error)
        val limit=ByteArray(128*1024+1)
        assertEquals(SelectedEncryptionFailure.LIMIT,Fixture().seal(intent(limit),limit).error)
    }
}
