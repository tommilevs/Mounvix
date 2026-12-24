package com.mounvix.app.data.folderpair

import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.UUID

/** Dedicated app-private directory only, never a sync root, external/SAF
 * folder or user destination. No production factory/authority is wired. */
internal data class EncryptionQuarantineSpec(val intent:SelectedFileEncryptionIntent,
    val key:TinkEnrolledKeyBinding,val operation:TinkSelectedOperation){
    init { require(intent.explicitlySelected&&intent.selection.owner.profileKey==key.profileKey) }
    val expectedBytes:Long? get()=TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(intent.selection.version.sizeBytes)
        ?.let{if(operation==TinkSelectedOperation.OPEN)intent.selection.version.sizeBytes else it}
}
internal data class EncryptionQuarantineReceipt(val spec:EncryptionQuarantineSpec,
    val component:String,val bytes:Long,val sha256:String)
internal enum class QuarantineFinalizeClaim{CLAIMED,DENIED,UNAVAILABLE}
/** Trusted application authority must independently verify exact current
 * enrollment/intent/operation and authenticate-complete provider boundary,
 * and consume explicit receipt-bound finalization permission; no default,
 * production implementation, persisted approval, or recovery claim. */
internal interface EncryptionQuarantineAuthority{
    fun current(spec:EncryptionQuarantineSpec):Boolean
    fun claimFinalize(receipt:EncryptionQuarantineReceipt):QuarantineFinalizeClaim
}
internal sealed interface EncryptionQuarantineOpen{
    data class Ready(val sink:PrivateEncryptionQuarantine):EncryptionQuarantineOpen
    data object Denied:EncryptionQuarantineOpen
    data object Unsupported:EncryptionQuarantineOpen
    data object Unavailable:EncryptionQuarantineOpen
    data object ResidualOrBusy:EncryptionQuarantineOpen
}
internal sealed interface EncryptionQuarantineFinish{
    data class Finalized(val receipt:EncryptionQuarantineReceipt,val directorySyncConfirmed:Boolean):EncryptionQuarantineFinish
    data object NotReady:EncryptionQuarantineFinish
    data object Denied:EncryptionQuarantineFinish
    data object Uncertain:EncryptionQuarantineFinish
}
internal enum class EncryptionQuarantineRecovery{EMPTY,RESIDUAL,UNSUPPORTED,UNAVAILABLE}

/** One isolated operation per existing dedicated private directory. No
 * automatic adoption/deletion of crash residuals; restart inspection is
 * advisory only. Caller must retain authenticated durable ownership evidence
 * before any future recovery operation. Generic NIO cannot pin directory
 * descriptors; caller must ensure no other untrusted writer to private root.
 * Unsupported non-null file identity or no-replace hardlink => fail closed.
 * No general cache/user-file delete or plaintext-read API.
 */
internal class PrivateEncryptionQuarantine private constructor(
    private val root:Path, private val rootIdentity:BasicFileAttributes,
    private val spec:EncryptionQuarantineSpec,private val authority:EncryptionQuarantineAuthority,
    private val cancellation:InventoryCancellation,private val lockChannel:FileChannel,private val lock:FileLock,
    private val stage:Path,private val final:Path,private val stageIdentity:BasicFileAttributes,
    private var data:FileChannel?
):PrivateAuthenticatedDestination,AutoCloseable{
    private enum class State{ACTIVE,AUTHENTICATED,FINALIZED,ABORTED,UNCERTAIN}
    private var state=State.ACTIVE
    private var count=0L
    private val md=MessageDigest.getInstance("SHA-256")
    private var receipt:EncryptionQuarantineReceipt?=null
    private var linkAttempted=false
    private var released=false
    private fun activeAuthority()=!cancellation.isCancelled()&&!Thread.currentThread().isInterrupted&&
        runCatching{authority.current(spec)}.getOrDefault(false)
    private fun rootStable()=directory(attrs(root))&&sameIdentity(rootIdentity,attrs(root))
    private fun stageStable()=rootStable()&&regular(attrs(stage))&&sameIdentity(stageIdentity,attrs(stage))
    private fun knownStage()=stageStable()&&attrs(final)==null
    private fun requireCurrent(){if(!activeAuthority())throw IOException("quarantine admission unavailable")}
    private fun requireStage(){if(!knownStage())throw IOException("quarantine stage identity unavailable")}
    @Synchronized override fun stage(bytes:ByteArray,offset:Int,length:Int){
        check(state==State.ACTIVE)
        require(offset>=0&&length in 1..BUFFER&&offset<=bytes.size-length)
        requireCurrent();requireStage()
        val expected=spec.expectedBytes?:throw IOException("quarantine length unavailable")
        if(length.toLong()>expected-count)throw IOException("quarantine limit")
        val channel=data?:throw IOException("quarantine closed")
        val buffer=ByteBuffer.wrap(bytes,offset,length)
        while(buffer.hasRemaining()){
            requireCurrent()
            if(channel.write(buffer)<=0)throw IOException("quarantine write unavailable")
        }
        md.update(bytes,offset,length);count+=length
        requireCurrent()
    }
    @Synchronized override fun authenticateComplete(){
        check(state==State.ACTIVE)
        requireCurrent();requireStage()
        if(count!=spec.expectedBytes)throw IOException("quarantine incomplete")
        val channel=data?:throw IOException("quarantine closed")
        channel.force(true);channel.close();data=null
        val digest=hex(md.digest())
        if(spec.operation==TinkSelectedOperation.OPEN&&digest!=spec.intent.selection.expectedSha256)
            throw IOException("quarantine plaintext digest mismatch")
        if(verifiedDigest(stage,count)!=digest)throw IOException("quarantine verification unavailable")
        requireCurrent();requireStage()
        receipt=EncryptionQuarantineReceipt(spec,final.fileName.toString(),count,digest)
        state=State.AUTHENTICATED // private stage only, never a publication/permission
    }
    /** Explicit local finalization after successful provider authentication.
     * Result gives only opaque app-private component, not user/external file.
     * Claim does not authorize anything beyond this exact current receipt.
     */
    @Synchronized fun finalizeLocal():EncryptionQuarantineFinish{
        if(state!=State.AUTHENTICATED)return EncryptionQuarantineFinish.NotReady
        val r=receipt?:return EncryptionQuarantineFinish.Uncertain
        try{
            if(!activeAuthority()){preserveUncertain();return if(state==State.ABORTED)EncryptionQuarantineFinish.Denied else EncryptionQuarantineFinish.Uncertain}
            requireStage()
            if(verifiedDigest(stage,r.bytes)!=r.sha256)throw IOException("quarantine stage changed")
            when(authority.claimFinalize(r)){
                QuarantineFinalizeClaim.DENIED->{preserveUncertain();return if(state==State.ABORTED)EncryptionQuarantineFinish.Denied else EncryptionQuarantineFinish.Uncertain}
                QuarantineFinalizeClaim.UNAVAILABLE->{preserveUncertain();return EncryptionQuarantineFinish.Uncertain}
                QuarantineFinalizeClaim.CLAIMED->Unit
            }
            requireCurrent();requireStage()
            linkAttempted=true
            Files.createLink(final,stage) // atomic no overwrite; unsupported => uncertain
            if(!rootStable()||!sameIdentity(stageIdentity,attrs(stage))||!sameIdentity(stageIdentity,attrs(final))||
                verifiedDigest(final,r.bytes)!=r.sha256)throw IOException("quarantine publication uncertain")
            requireCurrent()
            if(!rootStable()||!sameIdentity(stageIdentity,attrs(stage))||!sameIdentity(stageIdentity,attrs(final)))
                throw IOException("quarantine alias uncertain")
            Files.delete(stage) // only the proven alias, bytes remain in private final
            val synced=runCatching{FileChannel.open(root,READ).use{it.force(true)}}.isSuccess
            requireCurrent()
            if(!rootStable()||!sameIdentity(stageIdentity,attrs(final)))throw IOException("quarantine final identity uncertain")
            state=State.FINALIZED;release()
            return EncryptionQuarantineFinish.Finalized(r,synced)
        }catch(_:Exception){
            preserveUncertain()
            return EncryptionQuarantineFinish.Uncertain
        }
    }
    /** Provider abort/cancel/tamper/stale: erase only positively identified
     * exclusive PRIVATE stage when no link attempted and no final exists.
     * Failed identity/cleanup and possible publication remain untouched.
     */
    @Synchronized override fun preserveUncertain(){
        if(state==State.FINALIZED||state==State.ABORTED||state==State.UNCERTAIN){release();return}
        state=State.UNCERTAIN
        try{
            data?.close();data=null
            if(!linkAttempted&&knownStage()){
                Files.delete(stage)
                state=State.ABORTED
            }
        }catch(_:Exception){}finally{release()}
    }
    @Synchronized override fun close(){preserveUncertain()}
    private fun release(){
        if(released)return
        released=true
        runCatching{data?.close()};data=null
        runCatching{lock.release()};runCatching{lockChannel.close()}
    }
    private fun verifiedDigest(path:Path,bytes:Long):String?{
        val before=attrs(path)?:return null
        if(!rootStable()||!regular(before)||!sameIdentity(stageIdentity,before)||before.size()!=bytes)return null
        val digest=MessageDigest.getInstance("SHA-256")
        val buffer=ByteArray(BUFFER);var length=0L
        try{
            FileChannel.open(path,READ,NOFOLLOW_LINKS).use{ch->
                if(ch.size()!=bytes)return null
                while(true){
                    requireCurrent()
                    val b=ByteBuffer.wrap(buffer)
                    val n=ch.read(b)
                    if(n<0)break
                    if(n==0||n.toLong()>bytes-length)return null
                    digest.update(buffer,0,n);length+=n
                }
                if(ch.size()!=bytes)return null
            }
            val after=attrs(path)?:return null
            if(length!=bytes||!rootStable()||!sameIdentity(before,after)||after.size()!=bytes||
                before.lastModifiedTime()!=after.lastModifiedTime()||before.creationTime()!=after.creationTime())return null
            requireCurrent()
            return hex(digest.digest())
        }finally{buffer.fill(0)}
    }

    companion object{
        private const val BUFFER=64*1024
        private const val LOCK=".quarantine.lock"
        private fun attrs(path:Path):BasicFileAttributes?=try{
            Files.readAttributes(path,BasicFileAttributes::class.java,NOFOLLOW_LINKS)
        }catch(_:NoSuchFileException){null}
        private fun directory(a:BasicFileAttributes?)=a!=null&&a.isDirectory&&!a.isSymbolicLink&&a.fileKey()!=null
        private fun regular(a:BasicFileAttributes?)=a!=null&&a.isRegularFile&&!a.isSymbolicLink&&a.fileKey()!=null
        private fun sameIdentity(a:BasicFileAttributes,b:BasicFileAttributes?)=
            b!=null&&!b.isSymbolicLink&&a.fileKey()!=null&&a.fileKey()==b.fileKey()&&
                a.isRegularFile==b.isRegularFile&&a.isDirectory==b.isDirectory
        private fun hex(bytes:ByteArray)=bytes.joinToString(""){"%02x".format(it.toInt()and 255)}
        /** Bounded observation, no recovery authorization or mutation.
         * Any leftover/unknown entry blocks new operations, including final
         * byte files whose durable receipt ownership isn't supplied here. */
        fun inspect(privateRoot:File):EncryptionQuarantineRecovery=try{
            val root=privateRoot.toPath().toAbsolutePath().normalize()
            val a=attrs(root)
            if(a==null||!a.isDirectory||a.isSymbolicLink)EncryptionQuarantineRecovery.UNAVAILABLE
            else if(a.fileKey()==null)EncryptionQuarantineRecovery.UNSUPPORTED
            else if(emptyExceptLock(root,a))EncryptionQuarantineRecovery.EMPTY
            else EncryptionQuarantineRecovery.RESIDUAL
        }catch(_:Exception){EncryptionQuarantineRecovery.UNAVAILABLE}
        private fun emptyExceptLock(root:Path,a:BasicFileAttributes):Boolean{
            Files.newDirectoryStream(root).use{entries->
                for(entry in entries){
                    if(entry.fileName.toString()!=LOCK||!regular(attrs(entry)))return false
                }
            }
            return sameIdentity(a,attrs(root))
        }
        /** One stage at a time; expected bytes hard cap, no directory creation.
         * Held process/file lock excludes cooperating sessions; no real user
         * root, enrollment or publication is registered by this foundation. */
        fun open(privateRoot:File,spec:EncryptionQuarantineSpec,authority:EncryptionQuarantineAuthority,
                 cancellation:InventoryCancellation=InventoryCancellation.NONE):EncryptionQuarantineOpen{
            if(spec.expectedBytes==null||cancellation.isCancelled()||!runCatching{authority.current(spec)}.getOrDefault(false))
                return EncryptionQuarantineOpen.Denied
            val root=privateRoot.toPath().toAbsolutePath().normalize()
            var lockChannel:FileChannel?=null;var lock:FileLock?=null;var data:FileChannel?=null
            try{
                val a=attrs(root)?:return EncryptionQuarantineOpen.Unavailable
                if(!a.isDirectory||a.isSymbolicLink)return EncryptionQuarantineOpen.Unavailable
                if(a.fileKey()==null)return EncryptionQuarantineOpen.Unsupported
                lockChannel=FileChannel.open(root.resolve(LOCK),CREATE,WRITE,NOFOLLOW_LINKS)
                lock=lockChannel.tryLock()?:return EncryptionQuarantineOpen.ResidualOrBusy
                if(!emptyExceptLock(root,a))return EncryptionQuarantineOpen.ResidualOrBusy
                if(cancellation.isCancelled()||!authority.current(spec))return EncryptionQuarantineOpen.Denied
                val id=UUID.randomUUID().toString()
                val stage=root.resolve(id+".stage");val final=root.resolve(id+".blob")
                if(attrs(final)!=null||!sameIdentity(a,attrs(root)))return EncryptionQuarantineOpen.Unavailable
                data=FileChannel.open(stage,CREATE_NEW,WRITE,NOFOLLOW_LINKS)
                val b=attrs(stage)?:return EncryptionQuarantineOpen.Unavailable
                if(!regular(b)||!sameIdentity(a,attrs(root)))return EncryptionQuarantineOpen.Unavailable
                val sink=PrivateEncryptionQuarantine(root,a,spec,authority,cancellation,lockChannel,lock,stage,final,b,data)
                lockChannel=null;lock=null;data=null
                return EncryptionQuarantineOpen.Ready(sink)
            }catch(_:Exception){return EncryptionQuarantineOpen.Unavailable}
            finally{runCatching{data?.close()};runCatching{lock?.release()};runCatching{lockChannel?.close()}}
        }
    }
}
