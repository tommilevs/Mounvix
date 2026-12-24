package com.mounvix.app.data.folderpair

import java.io.InputStream
import java.util.UUID

/** Optional explicit selected-file operation. No automatic encryption,
 * file format, KDF, key enrollment, storage, network, sync or UI integration.
 * Provider availability/format review and separate consent remain mandatory.
 */
internal data class SelectedFileEncryptionIntent(
    val selection:CacheContentKey,
    val operationId:UUID,
    val explicitlySelected:Boolean
){
    init { require(operationId.version()==4&&operationId.variant()==2) }
    fun admitted(profileKey:String,current:CacheSourceObservation?):Boolean=
        explicitlySelected&&profileKey==selection.owner.profileKey&&current!=null&&current.owner==selection.owner&&
            CacheFreshness.classify(selection,current.evidence)==CachedSourceState.CURRENT
}

/** Bounds for a provider's transient record processing, NOT an on-disk or
 * wire-format definition. A production standard/provider must independently
 * authenticate version, framing, sequence, total length and exact selection,
 * establish key/nonce uniqueness across operations/restarts, and authenticate
 * completion before exposing any plaintext or committing any output. */
internal data class EncryptionRecordBounds(
    val totalBytes:Long,
    val recordBytes:Int=64*1024,
    val maxRecords:Int=4096
){
    init {
        require(totalBytes in 0..256L*1024*1024&&recordBytes in 1..64*1024&&maxRecords in 1..4096)
        require(recordCount<=maxRecords)
    }
    val recordCount:Int get()=maxOf(1,((totalBytes+recordBytes-1)/recordBytes).toInt())
    fun expectedBytes(index:Int):Int{
        require(index in 0 until recordCount)
        return minOf(recordBytes.toLong(),totalBytes-index.toLong()*recordBytes).toInt()
    }
}

/** Redacted outcomes; never include secret keys, plaintext, ciphertext or
 * provider exception strings. Interrupted/failed operation cannot be resumed
 * under the same nonce allocation; explicit new operation with fresh key or
 * independently verified nonce allocator is required. */
internal enum class SelectedEncryptionFailure{
    NOT_ADMITTED, PROVIDER_UNAVAILABLE, INVALID_SOURCE, AUTHENTICATION, INCOMPLETE,
    LIMIT, CANCELLED, ALREADY_USED, UNCERTAIN
}
internal sealed interface SelectedEncryptionOutcome{
    data object StagedAuthenticatedComplete:SelectedEncryptionOutcome
    data class Failed(val reason:SelectedEncryptionFailure):SelectedEncryptionOutcome
}

/** The approved standard provider owns opaque key handles and ciphertext
 * encoding. Caller supplies only an already-authorized source and a private
 * transactional destination; no production provider is registered here.
 * No plaintext is externally observable before successful authentication of
 * every record and authenticated final completion. Recovery preserves
 * uncertain stage and requires explicit fresh operation; never auto-overwrite.
 */
internal interface SelectedFileEncryptionProvider{
    val reviewedStandardId:String
    fun seal(intent:SelectedFileEncryptionIntent,source:InputStream,
             destination:PrivateAuthenticatedDestination,cancellation:InventoryCancellation):SelectedEncryptionOutcome
    fun open(intent:SelectedFileEncryptionIntent,ciphertext:InputStream,
             destination:PrivateAuthenticatedDestination,cancellation:InventoryCancellation):SelectedEncryptionOutcome
}

/** Private transaction seam; provisional bytes must not be readable outside
 * the isolated provider until verified completion. No concrete sink or actual
 * writer, no implicit publication, no user-file deletion/overwrite API.
 */
internal interface PrivateAuthenticatedDestination{
    /** Borrowed mutable buffer: synchronously copy/persist exactly the slice
     * before returning; do not retain its reference. Provider reuses/clears it. */
    fun stage(bytes:ByteArray,offset:Int,length:Int)
    fun authenticateComplete()
    fun preserveUncertain()
}
