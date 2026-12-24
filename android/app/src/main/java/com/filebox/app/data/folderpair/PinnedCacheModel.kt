package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.text.Normalizer
import java.util.Locale
import java.util.UUID

/** Private app cache only, never a path to the user filesystem. Owner is an
 * opaque profile identity + exact root ID + validated relative document path.
 */
internal data class CacheOwner(val profileKey:String,val rootId:String,val relativePath:String) {
    init {
        require(FolderPairDemoConfig.validProfileKey(profileKey))
        require(rootId.isNotBlank()&&rootId.length<=512&&rootId.none{it.isISOControl()}&&Charsets.UTF_8.newEncoder().canEncode(rootId))
        require(FolderPairPlanner.isRelativePath(relativePath)&&Charsets.UTF_8.newEncoder().canEncode(relativePath))
    }
    val canonicalPath get()=Normalizer.normalize(Normalizer.normalize(relativePath,Normalizer.Form.NFC)
        .lowercase(Locale.ROOT),Normalizer.Form.NFC)
}

/** A trusted caller supplies the strong provider version and independently
 * established content SHA-256, never metadata-only size/time. For a provider
 * revision without a hash, expectedSha256 must come from verified readback of
 * that exact revision. This model performs no download or source read.
 */
internal data class CacheContentKey(val owner:CacheOwner,val version:FileVersion,val expectedSha256:String) {
    init {
        require(version.sha256!=null||version.contentRevision!=null)
        require(FolderPairDemoConfig.validProfileKey(expectedSha256))
        require(version.sha256==null||version.sha256==expectedSha256)
    }
    val blobId:String get(){
        val out=ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            listOf("Mounvix-private-pinned-cache-v1",owner.profileKey,owner.rootId,owner.relativePath,
                version.sha256.orEmpty(),version.contentRevision.orEmpty(),expectedSha256).forEach(d::writeUTF)
            d.writeLong(version.sizeBytes);d.writeLong(version.modifiedMs?:-1);d.writeLong(version.timestampPrecisionMs)
        }
        return scheduleSha(out.toByteArray())
    }
    // Per-owner/version name; no global content dedup/cross-profile read.
    val blobRelativePath get()=owner.profileKey+"/"+blobId+".blob"
}

internal data class PinnedCacheLimits(
    val maxBytes:Long=512L*1024*1024,
    val maxEntries:Int=128,
    val maxBlobBytes:Long=64L*1024*1024
) {
    init {
        require(maxBytes in 1..4L*1024*1024*1024&&maxEntries in 1..512)
        require(maxBlobBytes in 1..minOf(maxBytes,256L*1024*1024))
    }
}
internal data class CacheReservation(val token:String,val key:CacheContentKey,val pinned:Boolean,val createdAtMs:Long) {
    init { require(UUID.fromString(token).toString()==token&&validScheduleTime(createdAtMs)) }
}

/** Metadata receipt for an exact locally read byte stream, not permission to
 * mutate user data or claim later file identity. Rehash before every exposure;
 * no content handle/read UI is provided by this foundation.
 */
internal data class VerifiedCacheReceipt(
    val key:CacheContentKey,val pinned:Boolean,val verifiedAtMs:Long,val localSha256:String,val localBytes:Long
) {
    init {
        require(validScheduleTime(verifiedAtMs)&&localSha256==key.expectedSha256&&localBytes==key.version.sizeBytes)
    }
}

internal data class CacheProfileView(val receipts:List<VerifiedCacheReceipt>,val reservations:List<CacheReservation>)
internal sealed interface CacheProfileRead {
    data class Available(val view:CacheProfileView):CacheProfileRead
    data object Unavailable:CacheProfileRead
    data object Denied:CacheProfileRead
}
internal enum class LocalBlobState { VERIFIED, NOT_CACHED, MISSING, CORRUPT, UNAVAILABLE, CANCELLED, DENIED }
internal enum class CachedSourceState { CURRENT, STALE, UNKNOWN, SOURCE_MISSING, NOT_FILE }
internal data class CacheSourceObservation(val owner:CacheOwner,val evidence:SideEvidence)
internal data class CacheLookup(
    val local:LocalBlobState,val source:CachedSourceState,val receipt:VerifiedCacheReceipt?=null
)
internal sealed interface CacheMutationResult {
    data class Reserved(val reservation:CacheReservation):CacheMutationResult
    data class Committed(val receipt:VerifiedCacheReceipt):CacheMutationResult
    data class AlreadyReserved(val reservation:CacheReservation):CacheMutationResult
    /** Registered metadata alone is not a cache hit; lookup must rehash. */
    data object AlreadyRecorded:CacheMutationResult
    data class LocalFailure(val state:LocalBlobState):CacheMutationResult
    data object Released:CacheMutationResult
    data object Updated:CacheMutationResult
    data object Capacity:CacheMutationResult
    data object Unavailable:CacheMutationResult
    data object Denied:CacheMutationResult
    data object NotFound:CacheMutationResult
}
internal data class CacheEvictionCandidate(val receipt:VerifiedCacheReceipt,val estimatedBytes:Long)
internal data class CacheEvictionPreview(val candidates:List<CacheEvictionCandidate>,val estimatedBytes:Long,
    val estimatedCount:Int,val sufficientEstimate:Boolean,val pinnedCount:Int,val reservedCount:Int)
internal sealed interface CacheEvictionResult{
    data class Ready(val preview:CacheEvictionPreview):CacheEvictionResult
    data object Unavailable:CacheEvictionResult
    data object Denied:CacheEvictionResult
}

/** Source freshness is independent of local hash receipt. Unknown/failed source
 * probe never becomes absence, and verified source absence never removes cache.
 */
internal object CacheFreshness {
    fun classify(key:CacheContentKey,evidence:SideEvidence?):CachedSourceState {
        if(evidence==null||evidence.rootId!=key.owner.rootId||evidence.quality!=EvidenceQuality.VERIFIED)
            return CachedSourceState.UNKNOWN
        return when(val obs=evidence.observation){
            PathObservation.Unknown -> CachedSourceState.UNKNOWN
            PathObservation.Missing -> CachedSourceState.SOURCE_MISSING
            is PathObservation.Present -> {
                if(obs.kind!=PairEntryKind.FILE)return CachedSourceState.NOT_FILE
                val current=obs.version?:return CachedSourceState.UNKNOWN
                if(current.sizeBytes!=key.version.sizeBytes)return CachedSourceState.STALE
                val hash=current.sha256
                val revision=current.contentRevision
                val oldRevision=key.version.contentRevision
                val hashKnown=hash!=null
                val revisionComparable=revision!=null&&oldRevision!=null
                if(hashKnown&&hash!=key.expectedSha256)return CachedSourceState.STALE
                if(revisionComparable&&revision!=oldRevision)return CachedSourceState.STALE
                if(hashKnown||revisionComparable)CachedSourceState.CURRENT else CachedSourceState.UNKNOWN
            }
        }
    }
}
