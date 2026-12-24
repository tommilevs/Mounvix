package com.mounvix.app.data.folderpair

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest
import java.util.UUID

/**
 * Private app cache metadata only. Global hard admitted byte/count quotas
 * charge reservations BEFORE a future writer and retain them across restart.
 * A bounded physical audit rejects orphan/untracked blobs before admission.
 * No download, file writer, automatic eviction or content deletion API.
 * Public views are scoped to one profile; global capacity errors disclose no
 * other profile metadata. Atomic checksum/CAS-equivalent locked transactions.
 *
 * Caller must provide an existing trusted app-private (e.g. noBackup) root.
 * This is a foundation, not a fully activated cache/content viewer.
 */
internal class PrivatePinnedCacheStore(private val privateRoot:File,
                                       private val limits:PinnedCacheLimits=PinnedCacheLimits()) {
    private val blobs=PrivatePinnedCacheBlobs(privateRoot,limits)
    private val root=privateRoot.toPath().toAbsolutePath().normalize()
    private val statePath=root.resolve("pinned-cache.state")
    private data class State(val revision:Long=0,val updatedAtMs:Long=0,
                             val receipts:List<VerifiedCacheReceipt> = emptyList(),
                             val reservations:List<CacheReservation> = emptyList())
    private data class Tx(val next:State?,val result:CacheMutationResult)

    fun profile(profileKey:String):CacheProfileRead=synchronized(lock){
        if(!FolderPairDemoConfig.validProfileKey(profileKey))return CacheProfileRead.Denied
        val state=read()?:return CacheProfileRead.Unavailable
        CacheProfileRead.Available(CacheProfileView(state.receipts.filter{it.key.owner.profileKey==profileKey},
            state.reservations.filter{it.key.owner.profileKey==profileKey}))
    }

    /** Charges full expected size/count, never evicts to make room. */
    fun reserve(profileKey:String,key:CacheContentKey,pinned:Boolean,nowMs:Long):CacheMutationResult{
        if(!owns(profileKey,key.owner))return CacheMutationResult.Denied
        return transaction(nowMs){ state->
            if(key.version.sizeBytes>limits.maxBlobBytes)return@transaction no(CacheMutationResult.Capacity)
            if(!blobs.audit(layout(state)))return@transaction no(CacheMutationResult.Unavailable)
            if(state.receipts.any{it.key==key})return@transaction no(CacheMutationResult.AlreadyRecorded)
            state.reservations.find{it.key==key}?.let{return@transaction no(CacheMutationResult.AlreadyReserved(it))}
            if(alias(state,key.owner))return@transaction no(CacheMutationResult.Denied)
            val usage=usage(state)
            if(usage.first>=limits.maxEntries||key.version.sizeBytes>limits.maxBytes-usage.second)
                return@transaction no(CacheMutationResult.Capacity)
            val reservation=CacheReservation(UUID.randomUUID().toString(),key,pinned,nowMs)
            yes(state.copy(reservations=state.reservations+reservation),CacheMutationResult.Reserved(reservation))
        }
    }

    /** Copy one precharged reservation from an injected verified source only.
     * Atomic no-overwrite publication and independent rehash precede receipt.
     * Any uncertain stage remains, preventing further automatic admission. */
    fun copyReserved(profileKey:String,token:String,source:VerifiedCacheSource,nowMs:Long,
                     cancellation:InventoryCancellation=InventoryCancellation.NONE):CacheMutationResult{
        if(!owns(profileKey,source.key.owner))return CacheMutationResult.Denied
        return transaction(nowMs){state->
            val reservation=state.reservations.find{it.key.owner.profileKey==profileKey&&it.token==token}
                ?:return@transaction no(CacheMutationResult.NotFound)
            if(reservation.key!=source.key)return@transaction no(CacheMutationResult.Denied)
            if(!blobs.audit(layout(state)))return@transaction no(CacheMutationResult.Unavailable)
            val copy=blobs.stageVerified(reservation.key,source,cancellation)
            if(copy!=LocalBlobState.VERIFIED)return@transaction no(CacheMutationResult.LocalFailure(copy))
            if(!blobs.audit(layout(state)))return@transaction no(CacheMutationResult.Unavailable)
            val verification=blobs.verify(reservation.key,cancellation)
            if(verification.state!=LocalBlobState.VERIFIED)return@transaction no(CacheMutationResult.LocalFailure(verification.state))
            if(cancellation.isCancelled()||!source.stillVerified())return@transaction no(CacheMutationResult.Unavailable)
            val receipt=VerifiedCacheReceipt(reservation.key,reservation.pinned,nowMs,
                verification.digest?:return@transaction no(CacheMutationResult.Unavailable),
                verification.bytes?:return@transaction no(CacheMutationResult.Unavailable))
            yes(state.copy(reservations=state.reservations-reservation,receipts=state.receipts+receipt),CacheMutationResult.Committed(receipt))
        }
    }

    /** Only an already-existing exact verified private blob can become a
     * receipt. No caller-supplied "verified" flag/hash bypasses local hashing.
     */
    fun commit(profileKey:String,token:String,nowMs:Long,
               cancellation:InventoryCancellation=InventoryCancellation.NONE):CacheMutationResult{
        if(!FolderPairDemoConfig.validProfileKey(profileKey))return CacheMutationResult.Denied
        return transaction(nowMs){state->
            val reservation=state.reservations.find{it.key.owner.profileKey==profileKey&&it.token==token}
                ?:return@transaction no(CacheMutationResult.NotFound)
            if(!blobs.audit(layout(state)))return@transaction no(CacheMutationResult.Unavailable)
            val verification=blobs.verify(reservation.key,cancellation)
            if(verification.state!=LocalBlobState.VERIFIED)return@transaction no(CacheMutationResult.LocalFailure(verification.state))
            val receipt=VerifiedCacheReceipt(reservation.key,reservation.pinned,nowMs,
                verification.digest?:return@transaction no(CacheMutationResult.Unavailable),
                verification.bytes?:return@transaction no(CacheMutationResult.Unavailable))
            if(cancellation.isCancelled())return@transaction no(CacheMutationResult.LocalFailure(LocalBlobState.CANCELLED))
            yes(state.copy(reservations=state.reservations-reservation,receipts=state.receipts+receipt),CacheMutationResult.Committed(receipt))
        }
    }

    /** Explicit metadata abandonment ONLY if the exact private blob is absent.
     * Partial/orphan/present blobs remain charged, never silently deleted.
     */
    fun abandon(profileKey:String,token:String,nowMs:Long):CacheMutationResult{
        if(!FolderPairDemoConfig.validProfileKey(profileKey))return CacheMutationResult.Denied
        return transaction(nowMs){state->
            val reservation=state.reservations.find{it.key.owner.profileKey==profileKey&&it.token==token}
                ?:return@transaction no(CacheMutationResult.NotFound)
            if(blobs.hasPendingStage(reservation.key))return@transaction no(CacheMutationResult.Unavailable)
            val blob=blobs.verify(reservation.key)
            if(blob.state!=LocalBlobState.MISSING)return@transaction no(CacheMutationResult.LocalFailure(blob.state))
            yes(state.copy(reservations=state.reservations-reservation),CacheMutationResult.Released)
        }
    }

    /** Explicit pin/unpin of registered private-cache metadata only. */
    fun setPinned(profileKey:String,blobId:String,pinned:Boolean,nowMs:Long):CacheMutationResult{
        if(!FolderPairDemoConfig.validProfileKey(profileKey))return CacheMutationResult.Denied
        return transaction(nowMs){state->
            val receipt=state.receipts.find{it.key.owner.profileKey==profileKey&&it.key.blobId==blobId}
                ?:return@transaction no(CacheMutationResult.NotFound)
            if(receipt.pinned==pinned)return@transaction no(CacheMutationResult.Updated)
            yes(state.copy(receipts=state.receipts.map{if(it==receipt)it.copy(pinned=pinned)else it}),CacheMutationResult.Updated)
        }
    }

    /** Rehash one own-profile blob. Strong exact current source version first;
     * otherwise stale/unknown local pinned copy is distinguishable, never
     * implicitly "current". No cached path/handle returned; no UI enabled.
     */
    fun lookup(profileKey:String,owner:CacheOwner,current:CacheSourceObservation?,
               cancellation:InventoryCancellation=InventoryCancellation.NONE):CacheLookup=synchronized(lock){
        if(!owns(profileKey,owner))return CacheLookup(LocalBlobState.DENIED,CachedSourceState.UNKNOWN)
        if(cancellation.isCancelled())return CacheLookup(LocalBlobState.CANCELLED,CachedSourceState.UNKNOWN)
        val state=read()?:return CacheLookup(LocalBlobState.UNAVAILABLE,CachedSourceState.UNKNOWN)
        val evidence=current?.takeIf{it.owner==owner}?.evidence
        val candidates=state.receipts.filter{it.key.owner==owner}
        val chosen=candidates.sortedWith(compareByDescending<VerifiedCacheReceipt>{
            CacheFreshness.classify(it.key,evidence)==CachedSourceState.CURRENT
        }.thenByDescending{it.pinned}.thenByDescending{it.verifiedAtMs}.thenBy{it.key.blobId}).firstOrNull()
            ?:return CacheLookup(LocalBlobState.NOT_CACHED,CachedSourceState.UNKNOWN)
        val freshness=CacheFreshness.classify(chosen.key,evidence)
        val local=blobs.verify(chosen.key,cancellation)
        CacheLookup(local.state,freshness,chosen.takeIf{local.state==LocalBlobState.VERIFIED})
    }

    /** Read-only own-profile metadata estimate; never deletes or makes space.
     * Pinned receipts and active reservations are not candidates. Any future
     * eviction action must revalidate exact owner, pin status and private blob.
     * Oldest verification first, not an asserted access-time LRU.
     */
    fun evictionPreview(profileKey:String,neededBytes:Long,neededCount:Int):CacheEvictionResult=synchronized(lock){
        if(!FolderPairDemoConfig.validProfileKey(profileKey)||neededBytes !in 0..limits.maxBytes||
            neededCount !in 0..limits.maxEntries)return CacheEvictionResult.Denied
        val state=read()?:return CacheEvictionResult.Unavailable
        val own=state.receipts.filter{it.key.owner.profileKey==profileKey}
        val reserved=state.reservations.count{it.key.owner.profileKey==profileKey}
        val candidates=ArrayList<CacheEvictionCandidate>()
        var bytes=0L
        for(receipt in own.filter{!it.pinned}.sortedWith(compareBy<VerifiedCacheReceipt>{it.verifiedAtMs}.thenBy{it.key.blobId})){
            if(bytes>=neededBytes&&candidates.size>=neededCount)break
            candidates.add(CacheEvictionCandidate(receipt,receipt.localBytes));bytes+=receipt.localBytes
        }
        CacheEvictionResult.Ready(CacheEvictionPreview(candidates,bytes,candidates.size,
            bytes>=neededBytes&&candidates.size>=neededCount,own.count{it.pinned},reserved))
    }

    private fun owns(profileKey:String,owner:CacheOwner)=FolderPairDemoConfig.validProfileKey(profileKey)&&owner.profileKey==profileKey
    private fun no(result:CacheMutationResult)=Tx(null,result)
    private fun yes(state:State,result:CacheMutationResult)=Tx(state,result)
    private fun transaction(nowMs:Long,block:(State)->Tx):CacheMutationResult=synchronized(lock){
        if(!validScheduleTime(nowMs))return CacheMutationResult.Unavailable
        try{
            if(!validRoot())return CacheMutationResult.Unavailable
            FileChannel.open(root.resolve(".pinned-cache.lock"),StandardOpenOption.CREATE,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS).use{ch->
                val guard=ch.tryLock()?:return CacheMutationResult.Unavailable
                guard.use{
                    val state=read()?:return CacheMutationResult.Unavailable
                    if(nowMs<state.updatedAtMs||state.revision==Long.MAX_VALUE)return CacheMutationResult.Unavailable
                    val tx=block(state)
                    val next=tx.next?.copy(revision=state.revision+1,updatedAtMs=nowMs)?:return tx.result
                    if(!validate(next)||!write(next))return CacheMutationResult.Unavailable
                    tx.result
                }
            }
        }catch(_:Exception){CacheMutationResult.Unavailable}
    }

    private fun validRoot()=Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS)
    private fun keys(state:State)=state.receipts.map{it.key}+state.reservations.map{it.key}
    private fun layout(state:State)=keys(state).associate{it.blobRelativePath to it.version.sizeBytes}
    private fun alias(state:State,owner:CacheOwner)=keys(state).any{
        val old=it.owner
        old.profileKey==owner.profileKey&&old.rootId==owner.rootId&&old.canonicalPath==owner.canonicalPath&&old.relativePath!=owner.relativePath
    }
    private fun usage(state:State)=keys(state).let { list->list.size to list.sumOf{it.version.sizeBytes} }

    private fun validate(s:State):Boolean{
        if(s.revision<0||!validScheduleTime(s.updatedAtMs)||s.receipts.size+s.reservations.size>limits.maxEntries||
            s.receipts.any{it.verifiedAtMs>s.updatedAtMs}||s.reservations.any{it.createdAtMs>s.updatedAtMs}||
            s.reservations.map{it.token}.distinct().size!=s.reservations.size)return false
        val owners=HashMap<Triple<String,String,String>,String>()
        val ids=HashSet<String>()
        var bytes=0L
        for(k in keys(s)){
            val o=k.owner
            val canonical=Triple(o.profileKey,o.rootId,o.canonicalPath)
            val previous=owners.putIfAbsent(canonical,o.relativePath)
            if(previous!=null&&previous!=o.relativePath||!ids.add(k.blobId)||
                k.version.sizeBytes>limits.maxBlobBytes||k.version.sizeBytes>limits.maxBytes-bytes)return false
            bytes+=k.version.sizeBytes
        }
        return true
    }

    private fun read():State? { return try{
        if(!validRoot())return null
        val attrs=try{Files.readAttributes(statePath,java.nio.file.attribute.BasicFileAttributes::class.java,LinkOption.NOFOLLOW_LINKS)}
            catch(_:NoSuchFileException){return State()}
        if(!attrs.isRegularFile||attrs.isSymbolicLink||attrs.size() !in 33L..MAX_METADATA_BYTES.toLong())return null
        val data=ByteArray(attrs.size().toInt())
        DataInputStream(Files.newInputStream(statePath,LinkOption.NOFOLLOW_LINKS)).use{
            it.readFully(data);if(it.read()!=-1)return null
        }
        val payload=data.copyOfRange(0,data.size-32)
        if(!MessageDigest.isEqual(sha(payload),data.copyOfRange(data.size-32,data.size)))return null
        val state=DataInputStream(ByteArrayInputStream(payload)).use{d->
            if(d.readInt()!=MAGIC||d.readInt()!=VERSION)return null
            val revision=d.readLong();val time=d.readLong()
            val n=d.readInt();val m=d.readInt()
            if(n !in 0..limits.maxEntries||m !in 0..limits.maxEntries-n)return null
            fun bool()=when(d.readUnsignedByte()){0->false;1->true;else->throw IllegalArgumentException("bad flag")}
            fun key():CacheContentKey{
                val owner=CacheOwner(d.readUTF(),d.readUTF(),d.readUTF())
                val version=FileVersion(d.readLong(),d.readLong().let{if(it==-1L)null else it},d.readLong(),
                    d.readUTF().ifEmpty{null},d.readUTF().ifEmpty{null})
                return CacheContentKey(owner,version,d.readUTF())
            }
            val receipts=List(n){VerifiedCacheReceipt(key(),bool(),d.readLong(),d.readUTF(),d.readLong())}
            val reservations=List(m){CacheReservation(d.readUTF(),key(),bool(),d.readLong())}
            if(d.read()!=-1)return null
            State(revision,time,receipts,reservations)
        }
        state.takeIf(::validate)
    }catch(_:Exception){null} }

    private fun write(s:State):Boolean{
        val out=ByteArrayOutputStream()
        DataOutputStream(out).use{d->
            d.writeInt(MAGIC);d.writeInt(VERSION);d.writeLong(s.revision);d.writeLong(s.updatedAtMs)
            d.writeInt(s.receipts.size);d.writeInt(s.reservations.size)
            fun bool(v:Boolean)=d.writeByte(if(v)1 else 0)
            fun key(k:CacheContentKey){
                listOf(k.owner.profileKey,k.owner.rootId,k.owner.relativePath).forEach(d::writeUTF)
                d.writeLong(k.version.sizeBytes);d.writeLong(k.version.modifiedMs?:-1);d.writeLong(k.version.timestampPrecisionMs)
                d.writeUTF(k.version.sha256.orEmpty());d.writeUTF(k.version.contentRevision.orEmpty());d.writeUTF(k.expectedSha256)
            }
            s.receipts.forEach{r->key(r.key);bool(r.pinned);d.writeLong(r.verifiedAtMs);d.writeUTF(r.localSha256);d.writeLong(r.localBytes)}
            s.reservations.forEach{r->d.writeUTF(r.token);key(r.key);bool(r.pinned);d.writeLong(r.createdAtMs)}
        }
        val payload=out.toByteArray();val data=payload+sha(payload)
        if(data.size>MAX_METADATA_BYTES)return false
        val temp=Files.createTempFile(root,".pinned-", ".tmp")
        try{
            FileOutputStream(temp.toFile()).use{fd->fd.write(data);fd.fd.sync()}
            Files.move(temp,statePath,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING)
        }finally{Files.deleteIfExists(temp)}
        // Best effort only; Android/Windows directory fsync may be unsupported.
        runCatching{FileChannel.open(root,StandardOpenOption.READ).use{it.force(true)}}
        return read()==s
    }

    companion object{
        private val lock=Any()
        private const val MAGIC=0x4D465043 // MFPC
        private const val VERSION=1
        private const val MAX_METADATA_BYTES=2*1024*1024
        private fun sha(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
