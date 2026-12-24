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
