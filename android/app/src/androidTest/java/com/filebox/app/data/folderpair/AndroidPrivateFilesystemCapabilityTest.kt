package com.mounvix.app.data.folderpair

import android.os.Build
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.streamingaead.StreamingAeadConfig2026
import com.mounvix.app.data.source.GuardedZipFormat
import com.mounvix.app.data.source.PrivateZipRoot
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.OpenOption
import java.nio.file.StandardOpenOption.*
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributes
import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.attribute.UserPrincipal
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID

/** Device-only capability gate. Run on an explicitly selected disposable QA
 * app/device, at API29 and API34. No production profile, key enrollment,
 * network, external/SAF path or real user files. Unsupported is explicitly
 * logged and must remain disabled; a passing unsupported test is NOT a
 * successful feature capability. Native lstat UID/dev/inode independently
 * cross-checks the actual NIO provider; no synthetic filesystem identity.
 */
@RunWith(AndroidJUnit4::class)
class AndroidPrivateFilesystemCapabilityTest {
    private val uid get()=Process.myUid()
    private val profile="a".repeat(64)
    private val filePerms=PosixFilePermissions.fromString("rw-------")
    private fun report(case:String,result:String){Log.i("MOUNVIX_FSQA","api="+Build.VERSION.SDK_INT+" case="+case+" result="+result)}
    private fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString(""){"%02x".format(it.toInt()and 255)}
    // Exact paths only: never discover cleanup targets by traversing a tree.
    // Unknown/residual entries (including an interrupted provider stage) are
    // left in the generated private namespace for explicit QA inspection.
    private val owned=linkedMapOf<File,StructStat>()
    private fun sameIdentity(file:File,expected:StructStat):Boolean=runCatching{
        val now=Os.lstat(file.absolutePath)
        file.absoluteFile==file.canonicalFile&&now.st_uid==uid&&
            now.st_dev==expected.st_dev&&now.st_ino==expected.st_ino&&now.st_mode==expected.st_mode
    }.getOrDefault(false)
    private fun ancestorsStable(file:File):Boolean{
        var parent=file.parentFile
        while(parent!=null&&owned.containsKey(parent)){
            val expected=owned.getValue(parent)
            if(!OsConstants.S_ISDIR(expected.st_mode)||!sameIdentity(parent,expected))return false
            parent=parent.parentFile
        }
        // Every interior directory must have a recorded identity.
        return parent!=null&&parent==owned.keys.firstOrNull()?.parentFile
    }
    private fun remember(file:File,native:StructStat=Os.lstat(file.absolutePath)){
        check(file.absoluteFile==file.canonicalFile&&native.st_uid==uid)
        check(OsConstants.S_ISDIR(native.st_mode)||OsConstants.S_ISREG(native.st_mode))
        check(native.st_mode and 0x12==0) // no group/other write
        check(owned.isEmpty()||ancestorsStable(file))
        val old=owned[file]
        check(old==null||sameIdentity(file,old))
        check(sameIdentity(file,native))
        owned[file]=native
    }
    private fun rememberIfPresent(file:File){
        // No listing or wildcard admission; caller supplies exact fixture path.
        try{remember(file)}catch(e:android.system.ErrnoException){
            if(e.errno!=OsConstants.ENOENT)throw e
        }
    }
    private fun child(parent:File,label:String):File{
        val d=File(parent,label+"-"+UUID.randomUUID())
        // Native independently provisioned test-only directory, not actual app enrollment.
        if(owned.isNotEmpty())check(ancestorsStable(d))
        Os.mkdir(d.absolutePath,0x1c0)
        val native=Os.lstat(d.absolutePath)
        assertEquals(uid,native.st_uid);assertEquals(0x1c0,native.st_mode and 0xfff)
        remember(d,native)
        return d
    }
    private fun cleanupOwned(){
        // Reverse insertion order: known children before their known parents.
        // Never unlink an unproven alias or descend into a replaced directory.
        for((file,expected)in owned.entries.toList().asReversed()){
            try{
                if(!ancestorsStable(file)||!sameIdentity(file,expected))continue
                val current=Os.lstat(file.absolutePath)
                if(current.st_uid!=uid||current.st_dev!=expected.st_dev||
                    current.st_ino!=expected.st_ino||current.st_mode!=expected.st_mode)continue
                // Files.delete is nonrecursive; an unknown child keeps the directory intact.
                if(OsConstants.S_ISDIR(expected.st_mode))Files.delete(file.toPath())
                else if(current.st_nlink==1L)Files.delete(file.toPath())
                else report("cleanup","PRESERVED_MULTIPLE_LINKS")
            }catch(_:Exception){report("cleanup","PRESERVED_UNCERTAIN_RESIDUAL")}
        }
        if(owned.keys.firstOrNull()?.let{it.exists()}==true)report("cleanup","PRESERVED_TEST_NAMESPACE")
        owned.clear()
    }
    private fun <T> fixture(block:(File)->T):T{
        check(owned.isEmpty())
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val base=context.noBackupFilesDir.canonicalFile
        try{
            val anchor=child(base,"mounvix-fsqa")
            return block(anchor)
        }finally{cleanupOwned()}
    }
    private data class Proof(val native:StructStat,val owner:UserPrincipal,val key:Any)
    private fun proof(dir:File):Proof?{
        val native=Os.lstat(dir.absolutePath)
        assertEquals(uid,native.st_uid);assertEquals(0x1c0,native.st_mode and 0xfff)
        val posix:PosixFileAttributes
        val unix:Map<String,Any>
        try{
            posix=Files.readAttributes(dir.toPath(),PosixFileAttributes::class.java,NOFOLLOW_LINKS)
            unix=Files.readAttributes(dir.toPath(),"unix:uid,mode,dev,ino,nlink,fileKey",NOFOLLOW_LINKS)
        }catch(_:UnsupportedOperationException){return null}
        catch(_:IllegalArgumentException){return null}
        catch(_:IOException){return null}
        val key=posix.fileKey()?:return null
        assertEquals(key,unix["fileKey"])
        assertEquals(uid,(unix["uid"] as Number).toInt())
        assertEquals(native.st_dev,(unix["dev"] as Number).toLong())
        assertEquals(native.st_ino,(unix["ino"] as Number).toLong())
        assertEquals(native.st_nlink,(unix["nlink"] as Number).toLong())
        assertEquals(native.st_mode and 0xfff,(unix["mode"] as Number).toInt() and 0xfff)
        return Proof(native,posix.owner(),key)
    }
    private fun privateFile(file:File,links:Long){
        val s=Os.lstat(file.absolutePath)
        assertEquals(uid,s.st_uid);assertEquals(0x180,s.st_mode and 0xfff)
        assertEquals(links,s.st_nlink)
        val attrs=Files.readAttributes(file.toPath(),BasicFileAttributes::class.java,NOFOLLOW_LINKS)
        assertTrue(attrs.isRegularFile);assertFalse(attrs.isSymbolicLink);assertNotNull(attrs.fileKey())
        assertEquals(links,(Files.getAttribute(file.toPath(),"unix:nlink",NOFOLLOW_LINKS)as Number).toLong())
        remember(file,s)
    }
    /** Probe actual hardlink and no-overwrite semantics on same app-private FS. */
    private fun linkCapability(anchor:File):Boolean{
        val d=child(anchor,"probe");val source=d.resolve("source");val link=d.resolve("link")
        try{
            FileChannel.open(source.toPath(),setOf<OpenOption>(CREATE_NEW,WRITE,NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(filePerms)).use{it.write(ByteBuffer.wrap(byteArrayOf(1)));it.force(true)}
            privateFile(source,1)
            try{Files.createLink(link.toPath(),source.toPath())}
            catch(_:UnsupportedOperationException){return false}
            catch(_:IOException){return false}
            privateFile(source,2);privateFile(link,2)
            assertEquals(Os.lstat(source.absolutePath).st_ino,Os.lstat(link.absolutePath).st_ino)
            assertThrows(IOException::class.java){Files.createLink(link.toPath(),source.toPath())}
            assertArrayEquals(byteArrayOf(1),link.readBytes())
            check(ancestorsStable(source)&&sameIdentity(source,owned.getValue(source))&&sameIdentity(link,owned.getValue(link)))
            Files.delete(source.toPath());privateFile(link,1)
            return true
        }catch(_:UnsupportedOperationException){return false}
    }
    private fun syncReported(dir:File)=runCatching{FileChannel.open(dir.toPath(),READ).use{it.force(true)}}.isSuccess

    private class FixtureTinkAuthority(private val enrolled:TinkEnrolledKey):TinkSelectedAuthority{
        private val consumed=mutableSetOf<UUID>()
        override fun resolve(binding:TinkEnrolledKeyBinding)=enrolled.takeIf{it.binding==binding}
        override fun current(intent:SelectedFileEncryptionIntent,operation:TinkSelectedOperation,key:TinkEnrolledKey)=
            key===enrolled&&intent.selection.owner.profileKey==key.binding.profileKey
        @Synchronized override fun consumeSeal(intent:SelectedFileEncryptionIntent,key:TinkEnrolledKey)=
            if(!current(intent,TinkSelectedOperation.SEAL,key))TinkSealClaim.DENIED
            else if(consumed.add(intent.operationId))TinkSealClaim.CLAIMED else TinkSealClaim.ALREADY_USED
    }
    private class FixtureLocalAuthority(private val exact:EncryptionQuarantineSpec):EncryptionQuarantineAuthority{
        private var claimed=false
        override fun current(spec:EncryptionQuarantineSpec)=spec==exact
        @Synchronized override fun claimFinalize(receipt:EncryptionQuarantineReceipt)=
            if(receipt.spec!=exact||claimed)QuarantineFinalizeClaim.DENIED else{
                claimed=true;QuarantineFinalizeClaim.CLAIMED
            }
    }
    private fun cap(anchor:File,dir:File,a:Proof?,d:Proof?):ProvisionedEncryptionQuarantineRoot{
        // Non-proofs ONLY test explicit fail-closed rejection if platform
        // does not expose identity. Never pretend that these are enrollment.
        val owner=d?.owner?:UserPrincipal{"unavailable-fixture-only"}
        return ProvisionedEncryptionQuarantineRoot(anchor,dir,owner,uid.toLong(),a?.key?:Any(),d?.key?:Any())
    }
    private fun payloads(dir:File)=dir.listFiles()!!.filter{it.name!=".quarantine.lock"}

    @Test fun actualAndroidTinkQuarantinePrivateIdentityAndDurability()=fixture{anchor->
        val data=ByteArray(180000){it.toByte()}
        val key=CacheContentKey(CacheOwner(profile,"android-fixture-root","fixture.bin"),
            FileVersion(data.size.toLong(),sha256=hash(data)),hash(data))
        val intent=SelectedFileEncryptionIntent(key,UUID.randomUUID(),true)
        val ephemeral=KeysetHandle.generateNew(TinkSelectedFileEncryptionProvider.parameters(),StreamingAeadConfig2026.get())
        val binding=TinkEnrolledKeyBinding(profile,UUID.randomUUID(),1,ephemeral.primary.id)
        val auth=FixtureTinkAuthority(TinkEnrolledKey(binding,ephemeral))
        assertNull(TinkSelectedFileEncryptionProvider.create(binding,intent,auth)) // default OFF
        val p=TinkSelectedFileEncryptionProvider.create(binding,intent,auth,true)!!
        val dir=child(anchor,"sealed");val a=proof(anchor);val d=proof(dir)
        val sealSpec=EncryptionQuarantineSpec(intent,binding,TinkSelectedOperation.SEAL)
        val opened=PrivateEncryptionQuarantine.open(cap(anchor,dir,a,d),sealSpec,FixtureLocalAuthority(sealSpec))
        if(a==null||d==null){
            assertTrue(opened==EncryptionQuarantineOpen.Unsupported||opened==EncryptionQuarantineOpen.Unavailable)
            assertTrue(dir.listFiles()!!.isEmpty());report("tink-quarantine","UNSUPPORTED_IDENTITY_FAIL_CLOSED");return@fixture
        }
        val link=linkCapability(anchor)
        val sink=(opened as EncryptionQuarantineOpen.Ready).sink
        remember(dir.resolve(".quarantine.lock"))
        sink.use{
            assertEquals(EncryptionQuarantineFinish.NotReady,sink.finalizeLocal())
            assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,p.seal(intent,data.inputStream(),sink,InventoryCancellation.NONE))
            assertTrue(payloads(dir).single().name.endsWith(".stage"))
            privateFile(payloads(dir).single(),1);privateFile(dir.resolve(".quarantine.lock"),1)
            val completion=sink.finalizeLocal()
            if(!link){
                assertEquals(EncryptionQuarantineFinish.Uncertain,completion)
                assertFalse(payloads(dir).any{it.name.endsWith(".blob")})
                report("tink-quarantine","UNSUPPORTED_ATOMIC_LINK_FAIL_CLOSED");return@fixture
            }
            if(completion is EncryptionQuarantineFinish.VisibleDurabilityUnconfirmed){
                privateFile(dir.resolve(completion.receipt.component),1)
                report("tink-quarantine","VISIBLE_DURABILITY_UNCONFIRMED");return@fixture
            }
            assertTrue(syncReported(dir))
            val sealed=(completion as EncryptionQuarantineFinish.Finalized).receipt
            val blob=dir.resolve(sealed.component);privateFile(blob,1)
            val cipher=blob.readBytes();assertEquals(sealed.sha256,hash(cipher))
            val plainDir=child(anchor,"opened")
            val plainSpec=EncryptionQuarantineSpec(intent,binding,TinkSelectedOperation.OPEN)
            val dest=(PrivateEncryptionQuarantine.open(cap(anchor,plainDir,a,proof(plainDir)),plainSpec,FixtureLocalAuthority(plainSpec))
                as EncryptionQuarantineOpen.Ready).sink
            remember(plainDir.resolve(".quarantine.lock"))
            dest.use{
                assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,p.open(intent,cipher.inputStream(),dest,InventoryCancellation.NONE))
                assertTrue(payloads(plainDir).single().name.endsWith(".stage"))
                privateFile(payloads(plainDir).single(),1)
                val done=dest.finalizeLocal()
                if(done is EncryptionQuarantineFinish.VisibleDurabilityUnconfirmed){
                    privateFile(plainDir.resolve(done.receipt.component),1)
                    report("tink-quarantine","OPEN_DURABILITY_UNCONFIRMED");return@fixture
                }
                val plain=(done as EncryptionQuarantineFinish.Finalized).receipt
                val output=plainDir.resolve(plain.component);privateFile(output,1)
                assertArrayEquals(data,output.readBytes())
            }
            val badDir=child(anchor,"tampered")
            val bad=(PrivateEncryptionQuarantine.open(cap(anchor,badDir,a,proof(badDir)),plainSpec,FixtureLocalAuthority(plainSpec))
                as EncryptionQuarantineOpen.Ready).sink
            remember(badDir.resolve(".quarantine.lock"))
            bad.use{
                val tampered=cipher.copyOf().apply{this[size-1]=(this[size-1].toInt()xor 1).toByte()}
                assertTrue(p.open(intent,tampered.inputStream(),bad,InventoryCancellation.NONE) is SelectedEncryptionOutcome.Failed)
                assertTrue(payloads(badDir).isEmpty());assertEquals(EncryptionQuarantineFinish.NotReady,bad.finalizeLocal())
            }
            report("tink-quarantine","SUPPORTED_AUTHENTICATED_PRIVATE_ROUNDTRIP_AND_TAMPER_REJECTION")
        }
    }

    @Test fun actualAndroidPinnedCacheReceiptAndNoUnverifiedCopy()=fixture{anchor->
        val dir=child(anchor,"pinned")
        val data="android pinned fixture".toByteArray()
        val key=CacheContentKey(CacheOwner(profile,"fixture","file.bin"),FileVersion(data.size.toLong(),sha256=hash(data)),hash(data))
        val sourceKey=key
        val source=object:VerifiedCacheSource{
            override val key=sourceKey
            override fun stillVerified()=true
            override fun open()=data.inputStream()
        }
        val store=PrivatePinnedCacheStore(dir,PinnedCacheLimits(1024,4,1024))
        val supported=proof(anchor)!=null&&proof(dir)!=null&&linkCapability(anchor)
        val admitted=store.reserve(profile,key,true,1000)
        if(admitted !is CacheMutationResult.Reserved){
            rememberIfPresent(dir.resolve(".pinned-cache.lock"));rememberIfPresent(dir.resolve("pinned-cache.state"))
            assertFalse("supported fixture must admit reservation",supported)
            report("pinned-cache","UNSUPPORTED_RESERVATION_FAIL_CLOSED");return@fixture
        }
        val reservation=admitted.reservation
        val result=store.copyReserved(profile,reservation.token,source,1001)
        // Exact store components from this isolated fixture, never enumerate.
        rememberIfPresent(dir.resolve(".pinned-cache.lock"));rememberIfPresent(dir.resolve("pinned-cache.state"))
        val blobs=dir.resolve("blobs");rememberIfPresent(blobs)
        val owner=blobs.resolve(profile);rememberIfPresent(owner)
        if(result is CacheMutationResult.Committed)remember(owner.resolve(key.blobId+".blob"))
        if(!supported){
            assertFalse(result is CacheMutationResult.Committed)
            assertTrue((store.profile(profile)as CacheProfileRead.Available).view.receipts.isEmpty())
            report("pinned-cache","UNSUPPORTED_FAIL_CLOSED");return@fixture
        }
        assertTrue(result is CacheMutationResult.Committed)
        val observation=CacheSourceObservation(key.owner,SideEvidence(key.owner.rootId,EvidenceQuality.VERIFIED,
            PathObservation.Present(PairEntryKind.FILE,key.version)))
        assertEquals(LocalBlobState.VERIFIED,PrivatePinnedCacheStore(dir).lookup(profile,key.owner,observation).local)
        assertEquals(LocalBlobState.DENIED,store.lookup("b".repeat(64),key.owner,observation).local)
        report("pinned-cache","SUPPORTED_VERIFIED_RECEIPT")
    }

    @Test fun actualAndroidNativeZipRootAndStrictGoFixtureNoOverwrite()=fixture{anchor->
        val dir=child(anchor,"archive");val native=Os.lstat(dir.absolutePath)
        val expected=setOf("folder/a.txt","utf8/ёж.txt")
        // Exact existing synthetic Go archive/zip emitter fixture, no network.
        val zip=Base64.getDecoder().decode("UEsDBBQACAAAAKqxblcAAAAAAAAAAAAAAAAMAAkAZm9sZGVyL2EudHh0VVQFAAEA8VNldmVyaWZpZWQgc3ludGhldGljIGNvbnRlbnRQSwcIT4hs5RoAAAAaAAAAUEsDBBQACAgAAKqxblcAAAAAAAAAAAAAAAANAAkAdXRmOC/RkdC2LnR4dFVUBQABAPFTZXZlcmlmaWVkIHN5bnRoZXRpYyBjb250ZW50UEsHCE+IbOUaAAAAGgAAAFBLAQIUAxQACAAAAKqxbldPiGzlGgAAABoAAAAMAAkAAAAAAAAAAACkgQAAAABmb2xkZXIvYS50eHRVVAUAAQDxU2VQSwECFAMUAAgIAACqsW5XT4hs5RoAAAAaAAAADQAJAAAAAAAAAAAApIFdAAAAdXRmOC/RkdC2LnR4dFVUBQABAPFTZVBLBQYAAAAAAgACAIcAAAC7AAAAAAA=")
        val binding=PrivateZipRoot.Anchor(dir.toPath(),uid,native.st_dev,native.st_ino)
        if(proof(dir)==null){
            assertThrows(IOException::class.java){PrivateZipRoot.admit(binding)}
            assertTrue(dir.listFiles()!!.isEmpty());report("native-zip","UNSUPPORTED_IDENTITY_FAIL_CLOSED");return@fixture
        }
        val root=PrivateZipRoot.admit(binding);val supportsLink=linkCapability(anchor)
        val bad=root.createStage("bad.zip")
        try{
            val truncated=ByteBuffer.wrap(zip.copyOf(zip.size-1))
            while(truncated.hasRemaining())assertTrue(bad.channel.write(truncated)>0)
            assertThrows(IOException::class.java){GuardedZipFormat.verify(bad.channel,expected,GuardedZipFormat.MAX_WIRE,bad::verify)}
        }finally{try{bad.cleanup()}finally{bad.channel.close()}}
        assertFalse(dir.resolve("bad.zip").exists())
        val stage=root.createStage("fixture.zip")
        try{
            val bytes=ByteBuffer.wrap(zip)
            while(bytes.hasRemaining())assertTrue(stage.channel.write(bytes)>0)
            stage.verify();GuardedZipFormat.verify(stage.channel,expected,GuardedZipFormat.MAX_WIRE,stage::verify);stage.channel.force(true)
            if(!supportsLink){
                try{stage.publish("fixture.zip");fail("unsupported atomic link published")}catch(_:IOException){}catch(_:UnsupportedOperationException){}
                assertFalse(dir.resolve("fixture.zip").exists());report("native-zip","UNSUPPORTED_ATOMIC_LINK_FAIL_CLOSED");return@fixture
            }
            val published=stage.publish("fixture.zip")
            privateFile(published.path.toFile(),1)
            assertArrayEquals(zip,published.path.toFile().readBytes())
            assertThrows(IOException::class.java){root.createStage("fixture.zip")}
            assertArrayEquals(zip,published.path.toFile().readBytes())
            report("native-zip",if(published.durability==PrivateZipRoot.Durability.PARENT_SYNC_REPORTED)
                "SUPPORTED_VERIFIED_NO_OVERWRITE" else "VISIBLE_DURABILITY_UNCONFIRMED")
        }finally{try{stage.cleanup()}finally{stage.channel.close()}}
    }
}
