package com.mounvix.app.data.folderpair

import java.io.File
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest

internal data class BlobVerification(val state:LocalBlobState,val digest:String?=null,val bytes:Long?=null)

/** Read-only inspection of pre-existing private app cache blobs. The caller
 * supplies a trusted internal app directory, never a sync root/SAF/external
 * path. No directory/file creation, content writer or delete API. Exact
 * derived owner path, no-follow checks, bounded streaming hash; directory
 * descriptor pinning isn't available in generic Java NIO, so only app-private
 * directories and rechecked attributes are supported. A receipt is not a
 * persistent immutable OS file handle; reverify on future use.
 */
internal class PrivatePinnedCacheBlobs(private val privateRoot:File,private val limits:PinnedCacheLimits) {
    private val root=privateRoot.toPath().toAbsolutePath().normalize()
    private val blobs=root.resolve("blobs")

    private fun attrs(path:Path):BasicFileAttributes? = try {
        Files.readAttributes(path,BasicFileAttributes::class.java,LinkOption.NOFOLLOW_LINKS)
    } catch(_:NoSuchFileException){null}

    private fun directory(a:BasicFileAttributes?)=a!=null&&a.isDirectory&&!a.isSymbolicLink
    private fun sameIdentity(a:BasicFileAttributes,b:BasicFileAttributes?)=
        b!=null&&a.isDirectory==b.isDirectory&&a.isRegularFile==b.isRegularFile&&!b.isSymbolicLink&&a.fileKey()==b.fileKey()
    private fun sameFile(a:BasicFileAttributes,b:BasicFileAttributes?)=
        sameIdentity(a,b)&&b!=null&&a.size()==b.size()&&a.lastModifiedTime()==b.lastModifiedTime()&&a.creationTime()==b.creationTime()

    fun verify(key:CacheContentKey,cancellation:InventoryCancellation=InventoryCancellation.NONE):BlobVerification{
        fun result(s:LocalBlobState)=BlobVerification(s)
        if(cancellation.isCancelled())return result(LocalBlobState.CANCELLED)
        if(key.version.sizeBytes>limits.maxBlobBytes)return result(LocalBlobState.UNAVAILABLE)
        return try{
            val base=attrs(root)
            if(!directory(base))return result(LocalBlobState.UNAVAILABLE)
            val b=attrs(blobs)?:return result(LocalBlobState.MISSING)
            if(!directory(b))return result(LocalBlobState.UNAVAILABLE)
            val profile=blobs.resolve(key.owner.profileKey)
            val p=attrs(profile)?:return result(LocalBlobState.MISSING)
            if(!directory(p))return result(LocalBlobState.UNAVAILABLE)
            val file=profile.resolve(key.blobId+".blob")
            val before=attrs(file)?:return result(LocalBlobState.MISSING)
            if(!before.isRegularFile||before.isSymbolicLink)return result(LocalBlobState.UNAVAILABLE)
            if(before.size()!=key.version.sizeBytes)return result(LocalBlobState.CORRUPT)
            val md=MessageDigest.getInstance("SHA-256")
            var count=0L
            FileChannel.open(file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS).use { channel->
                if(channel.size()!=key.version.sizeBytes)return result(LocalBlobState.CORRUPT)
                val buffer=ByteBuffer.allocate(64*1024)
                while(true){
                    if(cancellation.isCancelled()||Thread.currentThread().isInterrupted)return result(LocalBlobState.CANCELLED)
                    buffer.clear()
                    val n=channel.read(buffer)
                    if(n<0)break
                    if(n==0)return result(LocalBlobState.UNAVAILABLE)
                    if(n.toLong()>key.version.sizeBytes-count)return result(LocalBlobState.CORRUPT)
                    count+=n
                    buffer.flip();md.update(buffer)
                }
                if(channel.size()!=count)return result(LocalBlobState.CORRUPT)
            }
            if(cancellation.isCancelled())return result(LocalBlobState.CANCELLED)
            if(!sameIdentity(base!!,attrs(root))||!sameIdentity(b,attrs(blobs))||!sameIdentity(p,attrs(profile))||
                !sameFile(before,attrs(file)))return result(LocalBlobState.UNAVAILABLE)
            val digest=md.digest().joinToString(""){"%02x".format(it.toInt()and 255)}
            if(count!=key.version.sizeBytes||digest!=key.expectedSha256)result(LocalBlobState.CORRUPT)
            else BlobVerification(LocalBlobState.VERIFIED,digest,count)
        }catch(_:Exception){result(LocalBlobState.UNAVAILABLE)}
    }

    /** A stage is never interpreted as an absent reservation. Audit rejects
     * all leftover stage entries; explicit recovery is not yet implemented. */
    fun hasPendingStage(key:CacheContentKey):Boolean=try{
        attrs(blobs.resolve(key.owner.profileKey).resolve(key.blobId+".stage"))!=null
    }catch(_:Exception){true}

    /** Exclusively stage in the exact private owner directory, then publish
     * through atomic hard-link creation (not ATOMIC_MOVE, which may replace).
     * Unsupported hard links fail closed. Only the successful stage alias is
     * unlinked; failed/cancelled/uncertain content remains charged and intact.
     * The caller holds the store transaction lock for the entire operation.
     * Source implementations must provide bounded/cancellable reads; no
     * source transport or OS descriptor immutability is claimed here.
     */
    fun stageVerified(key:CacheContentKey,source:VerifiedCacheSource,
                      cancellation:InventoryCancellation):LocalBlobState{
        fun cancelled()=cancellation.isCancelled()||Thread.currentThread().isInterrupted
        if(cancelled())return LocalBlobState.CANCELLED
        if(source.key!=key||key.version.sizeBytes>limits.maxBlobBytes)return LocalBlobState.DENIED
        return try{
            if(!source.stillVerified())return LocalBlobState.DENIED
            val base=attrs(root)
            if(!directory(base))return LocalBlobState.UNAVAILABLE
            fun ensure(path:Path):BasicFileAttributes? {
                if(attrs(path)==null)Files.createDirectory(path)
                return attrs(path)?.takeIf{directory(it)&&it.fileKey()!=null}
            }
            val b=ensure(blobs)?:return LocalBlobState.UNAVAILABLE
            val profile=blobs.resolve(key.owner.profileKey)
            val p=ensure(profile)?:return LocalBlobState.UNAVAILABLE
            if(base!!.fileKey()==null)return LocalBlobState.UNAVAILABLE
            fun stable()=sameIdentity(base,attrs(root))&&sameIdentity(b,attrs(blobs))&&sameIdentity(p,attrs(profile))
            val final=profile.resolve(key.blobId+".blob")
            val stage=profile.resolve(key.blobId+".stage")
            if(!stable()||attrs(stage)!=null||attrs(final)!=null)return LocalBlobState.UNAVAILABLE
            val md=MessageDigest.getInstance("SHA-256")
            var count=0L
            FileChannel.open(stage,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS).use{out->
                source.open().use{input->
                    val buffer=ByteArray(64*1024)
                    while(true){
                        if(cancelled())return LocalBlobState.CANCELLED
                        val left=key.version.sizeBytes-count
                        val n=input.read(buffer,0,minOf(buffer.size.toLong(),left+1).toInt())
                        if(n<0)break
                        if(n==0||n>buffer.size||n.toLong()>left)return LocalBlobState.CORRUPT
                        md.update(buffer,0,n)
                        val bytes=ByteBuffer.wrap(buffer,0,n)
                        while(bytes.hasRemaining()){
                            if(cancelled())return LocalBlobState.CANCELLED
                            if(out.write(bytes)<=0)return LocalBlobState.UNAVAILABLE
                        }
                        count+=n
                    }
                }
                out.force(true)
            }
            val digest=md.digest().joinToString(""){"%02x".format(it.toInt()and 255)}
            if(count!=key.version.sizeBytes||digest!=key.expectedSha256)return LocalBlobState.CORRUPT
            if(cancelled())return LocalBlobState.CANCELLED
            if(!source.stillVerified()||!stable())return LocalBlobState.UNAVAILABLE
            val before=attrs(stage)?:return LocalBlobState.UNAVAILABLE
            if(!before.isRegularFile||before.isSymbolicLink||before.fileKey()==null||before.size()!=count)
                return LocalBlobState.UNAVAILABLE
            // createLink atomically fails if final already exists, including symlinks.
            Files.createLink(final,stage)
            if(!stable()||!sameFile(before,attrs(stage))||!sameFile(before,attrs(final)))
                return LocalBlobState.UNAVAILABLE
            val verified=verify(key,cancellation)
            if(verified.state!=LocalBlobState.VERIFIED)return verified.state
            if(cancelled())return LocalBlobState.CANCELLED
            if(!stable()||!sameFile(before,attrs(stage))||!sameFile(before,attrs(final))||!source.stillVerified())
                return LocalBlobState.UNAVAILABLE
            Files.delete(stage) // only the proven alias, published bytes remain
            runCatching{FileChannel.open(profile,StandardOpenOption.READ).use{it.force(true)}}
            verify(key,cancellation).state
        }catch(_:Exception){LocalBlobState.UNAVAILABLE}
    }

    /** Physical admission audit over bounded private layout. Unknown blobs,
     * symlinks, oversized partials, too many directories/files or audit errors
     * block new reservations/commits. A reservation charges its expected bytes
     * even if its blob is absent/partial; no orphan is automatically deleted.
     */
    fun audit(expected:Map<String,Long>):Boolean{
        if(expected.size>limits.maxEntries)return false
        return try{
            val base=attrs(root)
            if(!directory(base))return false
            val blobAttrs=attrs(blobs)?:return true
            if(!directory(blobAttrs))return false
            var dirs=0;var files=0;var total=0L
            Files.newDirectoryStream(blobs).use { profiles->
                for(profile in profiles){
                    if(++dirs>limits.maxEntries)return false
                    val profileKey=profile.fileName.toString()
                    if(!FolderPairDemoConfig.validProfileKey(profileKey))return false
                    val dirAttrs=attrs(profile)
                    if(!directory(dirAttrs))return false
                    Files.newDirectoryStream(profile).use { children->
                        for(file in children){
                            if(++files>limits.maxEntries)return false
                            val name=file.fileName.toString()
                            if(!name.endsWith(".blob")||!FolderPairDemoConfig.validProfileKey(name.removeSuffix(".blob")))return false
                            val cap=expected[profileKey+"/"+name]?:return false
                            val a=attrs(file)?:return false
                            if(!a.isRegularFile||a.isSymbolicLink||a.size()<0||a.size()>cap||
                                a.size()>limits.maxBlobBytes||a.size()>limits.maxBytes-total)return false
                            total+=a.size()
                        }
                    }
                    if(!sameIdentity(dirAttrs!!,attrs(profile)))return false
                }
            }
            sameIdentity(base!!,attrs(root))&&sameIdentity(blobAttrs,attrs(blobs))
        }catch(_:Exception){false}
    }
}
