package com.mounvix.app.data.folderpair

import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.StreamingAead
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingParameters
import com.google.crypto.tink.streamingaead.StreamingAeadConfig2026
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicBoolean
import java.util.UUID

internal enum class TinkSelectedOperation { SEAL, OPEN }
/** Non-secret reference to an independently enrolled profile-specific key.
 * Tink primary ID is raw protobuf uint32 bits in Java Int (including
 * negative values); only a consistency check, NOT a cryptographic key pin.
 * The trusted authority must resolve the exact opaque enrolled key handle.
 */
internal data class TinkEnrolledKeyBinding(val profileKey:String,val keyReference:UUID,
                                          val keyVersion:Long,val tinkPrimaryId:Int){
    init {
        require(FolderPairDemoConfig.validProfileKey(profileKey))
        require(keyReference.version()==4&&keyReference.variant()==2&&keyVersion>0)
    }
}
/** Opaque authority-provided handle, never serialized/logged by adapter.
 * A matching label alone is insufficient to establish trusted enrollment.
 */
internal class TinkEnrolledKey(val binding:TinkEnrolledKeyBinding,internal val keyset:KeysetHandle)
internal enum class TinkSealClaim { CLAIMED, ALREADY_USED, DENIED, UNAVAILABLE }

/** Trust boundary for an out-of-band enrollment/foreground admission service.
 * There is NO production implementation. An implementation must:
 * - resolve the exact enrolled handle, profile/reference/version and ID;
 * - recheck the same enrolled handle and exact selection/operation on each use;
 * - durably and atomically consume (profile, operationId) once across provider
 *   objects, processes/restarts and key rotation, recording exact selection
 *   and key binding. Deny missing/uncertain authority; never release claim
 *   after error or cancellation. A Boolean cannot replace the atomic claim.
 * A test fake is not deployment authority; no persistent claim store exists.
 */
internal interface TinkSelectedAuthority {
    fun resolve(binding:TinkEnrolledKeyBinding):TinkEnrolledKey?
    fun current(intent:SelectedFileEncryptionIntent,operation:TinkSelectedOperation,key:TinkEnrolledKey):Boolean
    fun consumeSeal(intent:SelectedFileEncryptionIntent,key:TinkEnrolledKey):TinkSealClaim
}

/** Independent opt-in adapter only; no route, UI, persisted key or enrollment.
 * Tink's published AES-GCM-HKDF ciphertext, not custom cryptography/format.
 * Input stream belongs to the caller until admission; accepted input is closed.
 * Destination must isolate stage from readers and never publish on error.
 * Cancellation is cooperative between reads; injected blocking streams must
 * have independent deadlines. Device/process restart recovery is not enabled.
 */
internal class TinkSelectedFileEncryptionProvider private constructor(
    private val primitive:StreamingAead,
    private val exactIntent:SelectedFileEncryptionIntent,
    private val enrolled:TinkEnrolledKey,
    private val authority:TinkSelectedAuthority
):SelectedFileEncryptionProvider{
    override val reviewedStandardId=REVIEWED_STANDARD_ID
    private val sealConsumed=AtomicBoolean(false)
    private fun admitted(i:SelectedFileEncryptionIntent,op:TinkSelectedOperation)=
        i==exactIntent&&i.explicitlySelected&&i.selection.owner.profileKey==enrolled.binding.profileKey&&
            runCatching{authority.current(i,op,enrolled)}.getOrDefault(false)
    private fun cancelled(c:InventoryCancellation)=c.isCancelled()||Thread.currentThread().isInterrupted
    private class Stop(val reason:SelectedEncryptionFailure):IOException()
    private fun requireActive(i:SelectedFileEncryptionIntent,op:TinkSelectedOperation,c:InventoryCancellation){
        if(cancelled(c))throw Stop(SelectedEncryptionFailure.CANCELLED)
        if(!admitted(i,op))throw Stop(SelectedEncryptionFailure.NOT_ADMITTED)
    }
    private fun fail(d:PrivateAuthenticatedDestination,reason:SelectedEncryptionFailure):SelectedEncryptionOutcome{
        return try{
            d.preserveUncertain()
            SelectedEncryptionOutcome.Failed(reason)
        }catch(_:Exception){SelectedEncryptionOutcome.Failed(SelectedEncryptionFailure.UNCERTAIN)}
    }
    private fun notStarted(reason:SelectedEncryptionFailure)=SelectedEncryptionOutcome.Failed(reason)

    /** Scope-only associated data, not a wire header. Exact creation descriptor
     * is required again on open; no device migration/recovery manifest yet.
     * blobId binds exact profile/root/path/strong version and expected digest.
     */
    internal fun associatedData(i:SelectedFileEncryptionIntent):ByteArray {
        val out=ByteArrayOutputStream()
        DataOutputStream(out).use{d->
            d.writeUTF("Mounvix selected-file AEAD v2")
            d.writeUTF(enrolled.binding.profileKey)
            d.writeLong(enrolled.binding.keyReference.mostSignificantBits)
            d.writeLong(enrolled.binding.keyReference.leastSignificantBits)
            d.writeLong(enrolled.binding.keyVersion)
            d.writeInt(enrolled.binding.tinkPrimaryId)
            d.writeUTF(i.selection.blobId)
            d.writeLong(i.operationId.mostSignificantBits)
            d.writeLong(i.operationId.leastSignificantBits)
        }
        return out.toByteArray()
    }

    override fun seal(intent:SelectedFileEncryptionIntent,source:InputStream,
        destination:PrivateAuthenticatedDestination,cancellation:InventoryCancellation):SelectedEncryptionOutcome{
        val op=TinkSelectedOperation.SEAL
        if(!admitted(intent,op))return notStarted(SelectedEncryptionFailure.NOT_ADMITTED)
        if(cancelled(cancellation))return notStarted(SelectedEncryptionFailure.CANCELLED)
        val expected=intent.selection.version.sizeBytes
        val cipherLength=expectedCiphertextBytes(expected)?:return notStarted(SelectedEncryptionFailure.LIMIT)
        if(!sealConsumed.compareAndSet(false,true))return notStarted(SelectedEncryptionFailure.ALREADY_USED)
        when(runCatching{authority.consumeSeal(intent,enrolled)}.getOrDefault(TinkSealClaim.UNAVAILABLE)){
            TinkSealClaim.CLAIMED->Unit
            TinkSealClaim.ALREADY_USED->return notStarted(SelectedEncryptionFailure.ALREADY_USED)
            TinkSealClaim.DENIED->return notStarted(SelectedEncryptionFailure.NOT_ADMITTED)
            TinkSealClaim.UNAVAILABLE->return notStarted(SelectedEncryptionFailure.UNCERTAIN)
        }
        val buffer=ByteArray(BUFFER_BYTES)
        try{
            val digest=MessageDigest.getInstance("SHA-256")
            var count=0L
            var encryptedCount=0L
            val sink=object:OutputStream(){
                override fun write(value:Int){write(byteArrayOf(value.toByte()),0,1)}
                override fun write(bytes:ByteArray,off:Int,len:Int){
                    requireActive(intent,op,cancellation)
                    if(len<0||len.toLong()>cipherLength-encryptedCount)throw Stop(SelectedEncryptionFailure.LIMIT)
                    var left=len;var pos=off
                    while(left>0){
                        requireActive(intent,op,cancellation)
                        val n=minOf(BUFFER_BYTES,left)
                        destination.stage(bytes,pos,n);pos+=n;left-=n;encryptedCount+=n
                    }
                }
            }
            // On failure do not close/finalize a truncated encryption stream:
            // no underlying file/socket resource owned by this adapter sink.
            source.use{input->
                requireActive(intent,op,cancellation)
                val encrypted=primitive.newEncryptingStream(sink,associatedData(intent))
                while(true){
                    requireActive(intent,op,cancellation)
                    val n=input.read(buffer,0,minOf(buffer.size.toLong(),expected-count+1).toInt())
                    if(n<0)break
                    if(n==0||n.toLong()>expected-count)throw Stop(SelectedEncryptionFailure.INVALID_SOURCE)
                    digest.update(buffer,0,n);encrypted.write(buffer,0,n);count+=n
                }
                if(count!=expected||digest.digest().hex()!=intent.selection.expectedSha256)
                    throw Stop(SelectedEncryptionFailure.INVALID_SOURCE)
                requireActive(intent,op,cancellation)
                encrypted.close() // final authenticated segment
            }
            if(encryptedCount!=cipherLength)throw Stop(SelectedEncryptionFailure.INCOMPLETE)
            requireActive(intent,op,cancellation)
            destination.authenticateComplete() // staging complete; NOT publication
            return SelectedEncryptionOutcome.StagedAuthenticatedComplete
        }catch(e:Stop){return fail(destination,e.reason)}
        catch(_:Exception){return fail(destination,SelectedEncryptionFailure.UNCERTAIN)}
        finally{buffer.fill(0)}
    }

    override fun open(intent:SelectedFileEncryptionIntent,ciphertext:InputStream,
        destination:PrivateAuthenticatedDestination,cancellation:InventoryCancellation):SelectedEncryptionOutcome{
        val op=TinkSelectedOperation.OPEN
        if(!admitted(intent,op))return notStarted(SelectedEncryptionFailure.NOT_ADMITTED)
        if(cancelled(cancellation))return notStarted(SelectedEncryptionFailure.CANCELLED)
        val expected=intent.selection.version.sizeBytes
        val cipherLength=expectedCiphertextBytes(expected)?:return notStarted(SelectedEncryptionFailure.LIMIT)
        val buffer=ByteArray(BUFFER_BYTES)
        try{
            val digest=MessageDigest.getInstance("SHA-256")
            var count=0L
            var encryptedCount=0L
            // No read may silently accept a suffix or consume beyond the exact
            // expected standard ciphertext length (+1 trailing-byte probe).
            val bounded=object:InputStream(){
                override fun read():Int{
                    requireActive(intent,op,cancellation)
                    val n=ciphertext.read()
                    if(n>=0){
                        if(encryptedCount>=cipherLength)throw Stop(SelectedEncryptionFailure.INCOMPLETE)
                        encryptedCount++
                    }
                    return n
                }
                override fun read(bytes:ByteArray,off:Int,len:Int):Int{
                    if(len==0)return 0
                    requireActive(intent,op,cancellation)
                    val n=ciphertext.read(bytes,off,minOf(len.toLong(),cipherLength-encryptedCount+1).toInt())
                    if(n==0)throw Stop(SelectedEncryptionFailure.INCOMPLETE)
                    if(n>0){
                        if(n.toLong()>cipherLength-encryptedCount)throw Stop(SelectedEncryptionFailure.INCOMPLETE)
                        encryptedCount+=n
                    }
                    return n
                }
                // Provider may close wrapper, but physical source stays open
                // until explicit final trailing-byte probe below.
                override fun close(){}
            }
            ciphertext.use{
                primitive.newDecryptingStream(bounded,associatedData(intent)).use{plain->
                    while(true){
                        requireActive(intent,op,cancellation)
                        val n=plain.read(buffer,0,minOf(buffer.size.toLong(),expected-count+1).toInt())
                        requireActive(intent,op,cancellation)
                        if(n<0)break // only sequential authenticated EOF accepts
                        if(n==0||n.toLong()>expected-count)throw Stop(SelectedEncryptionFailure.INCOMPLETE)
                        digest.update(buffer,0,n)
                        try{destination.stage(buffer,0,n)}catch(_:Exception){throw Stop(SelectedEncryptionFailure.UNCERTAIN)} // private quarantine only
                        count+=n
                    }
                }
                requireActive(intent,op,cancellation)
                if(encryptedCount!=cipherLength||ciphertext.read()!=-1)throw Stop(SelectedEncryptionFailure.INCOMPLETE)
            }
            if(count!=expected||digest.digest().hex()!=intent.selection.expectedSha256)
                throw Stop(SelectedEncryptionFailure.AUTHENTICATION)
            requireActive(intent,op,cancellation)
            try{destination.authenticateComplete()}catch(_:Exception){throw Stop(SelectedEncryptionFailure.UNCERTAIN)}
            return SelectedEncryptionOutcome.StagedAuthenticatedComplete
        }catch(e:Stop){return fail(destination,e.reason)}
        catch(_:IOException){return fail(destination,SelectedEncryptionFailure.AUTHENTICATION)}
        catch(_:Exception){return fail(destination,SelectedEncryptionFailure.UNCERTAIN)}
        finally{buffer.fill(0)}
    }

    companion object{
        internal const val REVIEWED_STANDARD_ID="Tink AES-GCM-HKDF Streaming AEAD 1.24.0/64KiB"
        private const val BUFFER_BYTES=64*1024
        private const val SEGMENT_BYTES=64*1024
        private const val TAG_BYTES=16
        private const val HEADER_BYTES=24 // published Tink AES128-GCM-HKDF header
        private const val MAX_BYTES=255L*1024*1024
        private const val MAX_SEGMENTS=4096L
        internal fun parameters()=AesGcmHkdfStreamingParameters.builder()
            .setKeySizeBytes(16).setDerivedAesGcmKeySizeBytes(16)
            .setHkdfHashType(AesGcmHkdfStreamingParameters.HashType.SHA256)
            .setCiphertextSegmentSizeBytes(SEGMENT_BYTES).build()
        internal fun expectedCiphertextBytes(plain:Long):Long?{
            if(plain !in 0..MAX_BYTES)return null
            val payload=SEGMENT_BYTES-TAG_BYTES
            val segments=maxOf(1L,(plain+HEADER_BYTES+payload-1)/payload)
            if(segments>MAX_SEGMENTS)return null
            return plain+HEADER_BYTES+TAG_BYTES*segments
        }
        /** Default OFF, no key generation or storage; accepts only one
         * exact-profile separately enrolled opaque keyset with reviewed params.
         * No production admission implementation is wired.
         */
        fun create(binding:TinkEnrolledKeyBinding?,intent:SelectedFileEncryptionIntent,
                   authority:TinkSelectedAuthority,enabled:Boolean=false):TinkSelectedFileEncryptionProvider?{
            if(!enabled||binding==null||!intent.explicitlySelected||binding.profileKey!=intent.selection.owner.profileKey)return null
            if(expectedCiphertextBytes(intent.selection.version.sizeBytes)==null)return null
            return try{
                val enrolled=authority.resolve(binding)?:return null
                if(enrolled.binding!=binding)return null
                val keyset=enrolled.keyset
                if(keyset.size()!=1||keyset.primary.id!=binding.tinkPrimaryId||keyset.primary.key.parameters!=parameters())return null
                val p=keyset.getPrimitive(StreamingAeadConfig2026.get(),StreamingAead::class.java)
                TinkSelectedFileEncryptionProvider(p,intent,enrolled,authority)
            }catch(_:Exception){null}
        }
        private fun ByteArray.hex()=joinToString(""){"%02x".format(it.toInt()and 255)}
    }
}
