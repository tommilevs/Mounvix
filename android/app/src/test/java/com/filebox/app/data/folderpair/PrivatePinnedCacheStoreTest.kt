package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.Assume.assumeTrue
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest

class PrivatePinnedCacheStoreTest {
    @get:Rule val temp=TemporaryFolder()
    private val a="a".repeat(64)
    private val b="b".repeat(64)
    private val rootId="root-fixture"
    private val data="test".toByteArray()
    private fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes).joinToString(""){"%02x".format(it.toInt()and 255)}
    private fun owner(profile:String=a,path:String="docs/file.bin",root:String=rootId)=CacheOwner(profile,root,path)
    private fun key(owner:CacheOwner=owner(),bytes:ByteArray=data)=
        CacheContentKey(owner,FileVersion(bytes.size.toLong(),sha256=hash(bytes)),hash(bytes))
    private fun file(dir:File,key:CacheContentKey)=dir.resolve("blobs").resolve(key.blobRelativePath)
    private fun writeFixture(dir:File,k:CacheContentKey,bytes:ByteArray=data):File =
        file(dir,k).also{it.parentFile.mkdirs();it.writeBytes(bytes)}
    private fun reserve(store:PrivatePinnedCacheStore,k:CacheContentKey,pinned:Boolean=true,now:Long=1000)=
        (store.reserve(k.owner.profileKey,k,pinned,now)as CacheMutationResult.Reserved).reservation
    private fun commit(store:PrivatePinnedCacheStore,dir:File,k:CacheContentKey,pinned:Boolean=true,now:Long=1000,bytes:ByteArray=data):VerifiedCacheReceipt{
        val reservation=reserve(store,k,pinned,now)
        writeFixture(dir,k,bytes)
        return (store.commit(k.owner.profileKey,reservation.token,now+1)as CacheMutationResult.Committed).receipt
    }
    private fun profile(store:PrivatePinnedCacheStore,key:String=a)=(store.profile(key)as CacheProfileRead.Available).view
    private fun source(k:CacheContentKey,obs:PathObservation=PathObservation.Present(PairEntryKind.FILE,k.version),
                       quality:EvidenceQuality=EvidenceQuality.VERIFIED)=CacheSourceObservation(k.owner,SideEvidence(k.owner.rootId,quality,obs))

    @Test fun exactVerifiedLocalHashReceiptRestartAndExplicitFreshness(){
        val dir=temp.newFolder();val k=key();val store=PrivatePinnedCacheStore(dir)
        val receipt=commit(store,dir,k)
        assertEquals(hash(data),receipt.localSha256)
        assertEquals(data.size.toLong(),receipt.localBytes)
        val reopened=PrivatePinnedCacheStore(dir)
        assertEquals(listOf(receipt),profile(reopened).receipts)
        assertEquals(CacheLookup(LocalBlobState.VERIFIED,CachedSourceState.CURRENT,receipt),reopened.lookup(a,k.owner,source(k)))
        assertEquals(CachedSourceState.UNKNOWN,reopened.lookup(a,k.owner,null).source)
        assertEquals(CachedSourceState.UNKNOWN,reopened.lookup(a,k.owner,source(k,quality=EvidenceQuality.PARTIAL)).source)
        assertEquals(CachedSourceState.UNKNOWN,reopened.lookup(a,k.owner,source(k,
            PathObservation.Present(PairEntryKind.FILE,FileVersion(data.size.toLong(),1000)))).source)
        assertEquals(CachedSourceState.STALE,reopened.lookup(a,k.owner,source(k,
            PathObservation.Present(PairEntryKind.FILE,FileVersion(data.size.toLong(),sha256=hash("else".toByteArray()))))).source)
        assertEquals(CachedSourceState.SOURCE_MISSING,reopened.lookup(a,k.owner,source(k,PathObservation.Missing)).source)
        assertEquals(CachedSourceState.NOT_FILE,reopened.lookup(a,k.owner,source(k,PathObservation.Present(PairEntryKind.DIRECTORY,null))).source)
        assertEquals(CachedSourceState.UNKNOWN,reopened.lookup(a,k.owner,source(k).copy(owner=owner(path="other.txt"))).source)
        assertTrue(file(dir,k).exists())
        file(dir,k).writeBytes("evil".toByteArray())
        val corrupt=reopened.lookup(a,k.owner,source(k))
        assertEquals(LocalBlobState.CORRUPT,corrupt.local);assertNull(corrupt.receipt)
        file(dir,k).delete() // disposable fixture simulating missing local cache
        assertEquals(LocalBlobState.MISSING,reopened.lookup(a,k.owner,source(k)).local)
        assertEquals(listOf(receipt),profile(reopened).receipts) // no inferred deletion
    }

    @Test fun hardGlobalQuotaHoldsReservationsAcrossRestartAndIsolatesProfiles(){
        val dir=temp.newFolder();val limits=PinnedCacheLimits(8,2,8)
        val s=PrivatePinnedCacheStore(dir,limits)
        val ka=key();val kb=key(owner(b))
        val ra=reserve(s,ka);val rb=reserve(s,kb)
        assertNotEquals(ka.blobId,kb.blobId)
        val reopened=PrivatePinnedCacheStore(dir,limits)
        assertEquals(listOf(ra),profile(reopened,a).reservations)
        assertEquals(listOf(rb),profile(reopened,b).reservations)
        assertEquals(CacheMutationResult.Capacity,reopened.reserve(a,key(owner(path="other")),true,1001))
        assertEquals(CacheMutationResult.Denied,reopened.reserve(b,ka,true,1001))
        assertEquals(CacheMutationResult.NotFound,reopened.commit(b,ra.token,1001))
        assertEquals(CacheMutationResult.NotFound,reopened.abandon(b,ra.token,1001))
        assertEquals(CacheLookup(LocalBlobState.DENIED,CachedSourceState.UNKNOWN),reopened.lookup(b,ka.owner,null))
        assertEquals(CacheMutationResult.Released,reopened.abandon(a,ra.token,1001))
        assertTrue(reopened.reserve(a,key(owner(path="other")),true,1002) is CacheMutationResult.Reserved)
        assertEquals(listOf(rb),profile(reopened,b).reservations)
    }

    @Test fun orphanPartialOversizedAndCancellationFailClosedWithoutDeletion(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir,PinnedCacheLimits(32,8,16));val k=key()
        val r=reserve(s,k)
        val f=writeFixture(dir,k,"x".toByteArray())
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.CORRUPT),s.commit(a,r.token,1001))
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.CORRUPT),s.abandon(a,r.token,1001))
        assertTrue(f.exists())
        f.writeBytes(data)
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.CANCELLED),s.commit(a,r.token,1001,InventoryCancellation{true}))
        val orphan=dir.resolve("blobs").resolve(a).resolve("f".repeat(64)+".blob").also{it.writeBytes(data)}
        assertEquals(CacheMutationResult.Unavailable,s.reserve(a,key(owner(path="other")),true,1002))
        assertEquals(CacheMutationResult.Unavailable,s.commit(a,r.token,1002))
        assertTrue(orphan.exists());assertTrue(f.exists())
        assertEquals(listOf(r),profile(s).reservations)
        orphan.delete()
        assertTrue(s.commit(a,r.token,1002)is CacheMutationResult.Committed)
    }

    @Test fun evictionPreviewOnlyOwnUnpinnedAndNeverActuallyDeletes(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir)
        val pinned=commit(s,dir,key(owner(path="pinned")),true,1000)
        val unpinned=commit(s,dir,key(owner(path="unpinned")),false,1002)
        val other=commit(s,dir,key(owner(b,path="other")),false,1004)
        reserve(s,key(owner(path="reserved")),false,1006)
        val plan=(s.evictionPreview(a,8,2)as CacheEvictionResult.Ready).preview
        assertEquals(listOf(unpinned),plan.candidates.map{it.receipt})
        assertEquals(4L,plan.estimatedBytes);assertFalse(plan.sufficientEstimate)
        assertEquals(1,plan.pinnedCount);assertEquals(1,plan.reservedCount)
        assertTrue(file(dir,pinned.key).exists());assertTrue(file(dir,unpinned.key).exists());assertTrue(file(dir,other.key).exists())
        assertEquals(2,profile(s).receipts.size)
        assertEquals(CacheMutationResult.NotFound,s.setPinned(a,other.key.blobId,true,1007))
        assertEquals(CacheMutationResult.Updated,s.setPinned(a,pinned.key.blobId,false,1007))
        val second=(s.evictionPreview(a,8,2)as CacheEvictionResult.Ready).preview
        assertTrue(second.sufficientEstimate);assertEquals(2,second.candidates.size)
        assertEquals(listOf(other),profile(s,b).receipts)
    }

    @Test fun strongVersionPathAliasAndWeakMetadataRules(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir)
        assertThrows(IllegalArgumentException::class.java){CacheContentKey(owner(),FileVersion(4,1000),hash(data))}
        assertThrows(IllegalArgumentException::class.java){CacheContentKey(owner(),FileVersion(4,sha256=hash(data)),"f".repeat(64))}
        assertThrows(IllegalArgumentException::class.java){owner(path="../escape")}
        val k=key(owner(path="Photo.JPG"));reserve(s,k)
        assertEquals(CacheMutationResult.Denied,s.reserve(a,key(owner(path="photo.jpg")),true,1001))
        val differentVersion=key(k.owner,"else".toByteArray())
        assertNotEquals(k.blobId,differentVersion.blobId)
        assertTrue(s.reserve(a,differentVersion,true,1001)is CacheMutationResult.Reserved)
        val revision=CacheContentKey(owner(path="revision"),FileVersion(4,contentRevision="r1"),hash(data))
        assertEquals(CachedSourceState.CURRENT,CacheFreshness.classify(revision,SideEvidence(rootId,EvidenceQuality.VERIFIED,
            PathObservation.Present(PairEntryKind.FILE,FileVersion(4,contentRevision="r1")))))
        assertEquals(CachedSourceState.UNKNOWN,CacheFreshness.classify(revision,SideEvidence(rootId,EvidenceQuality.VERIFIED,
            PathObservation.Present(PairEntryKind.FILE,FileVersion(4,modifiedMs=1000)))))
    }

    @Test fun metadataCorruptionIsPreservedNoSilentReset(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir);val k=key();reserve(s,k)
        val state=dir.resolve("pinned-cache.state")
        val bytes=state.readBytes();bytes[10]=(bytes[10].toInt()xor 1).toByte();state.writeBytes(bytes)
        assertEquals(CacheProfileRead.Unavailable,s.profile(a))
        assertEquals(CacheMutationResult.Unavailable,s.reserve(a,key(owner(path="new")),true,1001))
        assertEquals(LocalBlobState.UNAVAILABLE,s.lookup(a,k.owner,null).local)
        assertArrayEquals(bytes,state.readBytes())
    }

    @Test fun symlinkBlobRejectedWithoutFollowingIt(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir);val k=key();val r=reserve(s,k)
        val target=temp.newFile();target.writeBytes(data)
        val link=file(dir,k);link.parentFile.mkdirs()
        val created=runCatching{Files.createSymbolicLink(link.toPath(),target.toPath())}.isSuccess
        assumeTrue("fixture platform cannot create symlinks",created)
        assertEquals(CacheMutationResult.Unavailable,s.commit(a,r.token,1001))
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.UNAVAILABLE),s.abandon(a,r.token,1001))
        assertArrayEquals(data,target.readBytes())
        assertTrue(Files.isSymbolicLink(link.toPath()))
    }
    private fun injected(k:CacheContentKey,bytes:ByteArray=data,check:()->Boolean={true},
                         onOpen:()->Unit={}):VerifiedCacheSource=object:VerifiedCacheSource{
        override val key=k
        override fun stillVerified()=check()
        override fun open():java.io.InputStream{onOpen();return bytes.inputStream()}
    }

    /** Capability check on the actual disposable filesystem. Do not weaken
     * production identity checks to accommodate providers with null fileKey. */
    private fun supportsWriterIdentity():Boolean{
        val dir=temp.newFolder().toPath()
        val p=dir.resolve("probe")
        val link=dir.resolve("probe-link")
        Files.write(p,data)
        fun identity(path:java.nio.file.Path)=Files.readAttributes(path,
            java.nio.file.attribute.BasicFileAttributes::class.java,java.nio.file.LinkOption.NOFOLLOW_LINKS).fileKey()
        return try{
            val d=identity(dir)
            val k=identity(p)
            if(d==null||k==null){println("Pinned writer fixture: unsupported non-null NIO fileKey");false}
            else {
                Files.createLink(link,p)
                val okay=identity(link)==k&&Files.isSameFile(p,link)
                if(!okay)println("Pinned writer fixture: hard link identity unsupported")
                okay
            }
        }catch(_:Exception){println("Pinned writer fixture: hard link unsupported");false}
    }

    @Test fun reservedCopyPublishesExactHashAndRestartReceipt(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir);val k=key();val r=reserve(s,k)
        val supported=supportsWriterIdentity()
        val outcome=s.copyReserved(a,r.token,injected(k),1001)
        if(!supported){
            assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.UNAVAILABLE),outcome)
            assertFalse(file(dir,k).exists())
            assertEquals(listOf(r),profile(s).reservations)
            assertTrue(profile(s).receipts.isEmpty())
            return
        }
        assertTrue(outcome.toString(),outcome is CacheMutationResult.Committed)
        assertArrayEquals(data,file(dir,k).readBytes())
        assertFalse(file(dir,k).parentFile.resolve(k.blobId+".stage").exists())
        val reopened=PrivatePinnedCacheStore(dir)
        assertEquals(LocalBlobState.VERIFIED,reopened.lookup(a,k.owner,source(k)).local)
        assertEquals(emptyList<CacheReservation>(),profile(reopened).reservations)
        assertEquals(CacheMutationResult.NotFound,reopened.copyReserved(a,r.token,injected(k),1002))
    }

    @Test fun wrongOwnerVersionAndUnverifiedSourceNeverOpen(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir);val k=key();val r=reserve(s,k)
        var opens=0
        assertEquals(CacheMutationResult.Denied,s.copyReserved(b,r.token,injected(k,onOpen={opens++}),1001))
        assertEquals(CacheMutationResult.Denied,s.copyReserved(a,r.token,injected(key(bytes="else".toByteArray()),onOpen={opens++}),1001))
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.DENIED),
            s.copyReserved(a,r.token,injected(k,check={false},onOpen={opens++}),1001))
        assertEquals(0,opens)
        assertEquals(listOf(r),profile(s).reservations)
        assertFalse(file(dir,k).exists())
    }

    @Test fun excessWrongHashAndCancellationPreserveChargedStage(){
        assumeTrue("requires non-null file identity and hard-link support",supportsWriterIdentity())
        for(bytes in listOf("oversized".toByteArray(),"evil".toByteArray(),"x".toByteArray())){
            val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir,PinnedCacheLimits(4,1,4));val k=key();val r=reserve(s,k)
            assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.CORRUPT),s.copyReserved(a,r.token,injected(k,bytes),1001))
            val stage=file(dir,k).parentFile.resolve(k.blobId+".stage")
            assertTrue(stage.exists());assertTrue(stage.length()<=4);assertFalse(file(dir,k).exists())
            val reopened=PrivatePinnedCacheStore(dir,PinnedCacheLimits(4,1,4))
            assertEquals(listOf(r),profile(reopened).reservations)
            assertEquals(CacheMutationResult.Unavailable,reopened.abandon(a,r.token,1002))
            assertEquals(CacheMutationResult.Unavailable,reopened.copyReserved(a,r.token,injected(k),1002))
            assertTrue(stage.exists())
        }
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir);val k=key();val r=reserve(s,k)
        var cancel=false
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.CANCELLED),
            s.copyReserved(a,r.token,injected(k,onOpen={cancel=true}),1001,InventoryCancellation{cancel}))
        assertTrue(file(dir,k).parentFile.resolve(k.blobId+".stage").exists())
        assertFalse(file(dir,k).exists())
        assertEquals(listOf(r),profile(s).reservations)
    }

    @Test fun existingDestinationNeverOverwrittenAndChangedSourceNeverPublished(){
        val dir=temp.newFolder();val s=PrivatePinnedCacheStore(dir);val k=key();val r=reserve(s,k)
        val existing=writeFixture(dir,k,"evil".toByteArray())
        var opens=0
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.UNAVAILABLE),
            s.copyReserved(a,r.token,injected(k,onOpen={opens++}),1001))
        assertEquals(0,opens);assertArrayEquals("evil".toByteArray(),existing.readBytes())
        assumeTrue("requires non-null file identity and hard-link support",supportsWriterIdentity())
        val d=temp.newFolder();val other=PrivatePinnedCacheStore(d);val q=reserve(other,k)
        var valid=true
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.UNAVAILABLE),
            other.copyReserved(a,q.token,injected(k,check={valid},onOpen={valid=false}),1001))
        assertFalse(file(d,k).exists())
        assertTrue(file(d,k).parentFile.resolve(k.blobId+".stage").exists())
        assertEquals(listOf(q),profile(other).reservations)
    }

    @Test fun racingDestinationIsNotReplacedByAtomicLink(){
        assumeTrue("requires non-null file identity and hard-link support",supportsWriterIdentity())
        val dir=temp.newFolder();val store=PrivatePinnedCacheStore(dir);val k=key();val r=reserve(store,k)
        val intruder="evil".toByteArray()
        val outcome=store.copyReserved(a,r.token,injected(k,onOpen={writeFixture(dir,k,intruder)}),1001)
        assertEquals(CacheMutationResult.LocalFailure(LocalBlobState.UNAVAILABLE),outcome)
        assertArrayEquals(intruder,file(dir,k).readBytes())
        assertArrayEquals(data,file(dir,k).parentFile.resolve(k.blobId+".stage").readBytes())
        assertEquals(listOf(r),profile(store).reservations)
    }
}
