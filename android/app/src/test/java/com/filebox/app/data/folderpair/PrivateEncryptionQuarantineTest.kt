package com.mounvix.app.data.folderpair

import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.streamingaead.StreamingAeadConfig2026
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption.READ
import java.security.MessageDigest
import java.util.UUID

class PrivateEncryptionQuarantineTest{
    @get:Rule val temp=TemporaryFolder()
    private val profile="a".repeat(64)
    private fun hash(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString(""){"%02x".format(it.toInt()and 255)}
    private class FixtureAuthority(val enrolled:TinkEnrolledKey):TinkSelectedAuthority{
        private val consumed=mutableSetOf<UUID>()
        override fun resolve(binding:TinkEnrolledKeyBinding)=enrolled.takeIf{it.binding==binding}
        override fun current(intent:SelectedFileEncryptionIntent,operation:TinkSelectedOperation,key:TinkEnrolledKey)=
            key===enrolled&&intent.selection.owner.profileKey==key.binding.profileKey
        @Synchronized override fun consumeSeal(intent:SelectedFileEncryptionIntent,key:TinkEnrolledKey)=
            if(!current(intent,TinkSelectedOperation.SEAL,key))TinkSealClaim.DENIED
            else if(consumed.add(intent.operationId))TinkSealClaim.CLAIMED else TinkSealClaim.ALREADY_USED
    }
    private class LocalAuthority:EncryptionQuarantineAuthority{
        var active=true;var claim=QuarantineFinalizeClaim.CLAIMED
        var calls=0;var onClaim:(EncryptionQuarantineReceipt)->Unit={}
        override fun current(spec:EncryptionQuarantineSpec)=active
        override fun claimFinalize(receipt:EncryptionQuarantineReceipt):QuarantineFinalizeClaim{
            calls++;onClaim(receipt);return claim
        }
    }
    private data class Fixture(val data:ByteArray,val intent:SelectedFileEncryptionIntent,
        val binding:TinkEnrolledKeyBinding,val provider:TinkSelectedFileEncryptionProvider){
        fun spec(op:TinkSelectedOperation)=EncryptionQuarantineSpec(intent,binding,op)
    }
    private fun fixture(data:ByteArray=ByteArray(180000){it.toByte()}):Fixture{
        val key=KeysetHandle.generateNew(TinkSelectedFileEncryptionProvider.parameters(),StreamingAeadConfig2026.get())
        val binding=TinkEnrolledKeyBinding(profile,UUID.randomUUID(),1,key.primary.id)
        val intent=SelectedFileEncryptionIntent(CacheContentKey(CacheOwner(profile,"root","fixture.bin"),
            FileVersion(data.size.toLong(),sha256=hash(data)),hash(data)),UUID.randomUUID(),true)
        val a=FixtureAuthority(TinkEnrolledKey(binding,key))
        return Fixture(data,intent,binding,TinkSelectedFileEncryptionProvider.create(binding,intent,a,true)!!)
    }
    private val caps=mutableMapOf<String,ProvisionedEncryptionQuarantineRoot>()
    private val dirPerms=PosixFilePermissions.fromString("rwx------")
    private val filePerms=PosixFilePermissions.fromString("rw-------")
    /** Disposable fixture provisions independently, before the sink. No
     * production provisioner or externally supplied root is exercised. */
    private fun cap(dir:File):ProvisionedEncryptionQuarantineRoot=caps.getOrPut(dir.absolutePath){
        val anchor=temp.root.canonicalFile
        val root=dir.absoluteFile
        fun identity(file:File)=Files.readAttributes(file.toPath(),BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()?:Any()
        val posix=Files.getFileAttributeView(root.toPath(),PosixFileAttributeView::class.java,NOFOLLOW_LINKS)!=null
        if(posix){Files.setPosixFilePermissions(anchor.toPath(),dirPerms);Files.setPosixFilePermissions(root.toPath(),dirPerms)}
        val uid=if(posix)(Files.getAttribute(root.toPath(),"unix:uid",NOFOLLOW_LINKS)as Number).toLong() else 0
        ProvisionedEncryptionQuarantineRoot(anchor,root,Files.getOwner(root.toPath(),NOFOLLOW_LINKS),uid,
            identity(anchor),identity(root))
    }
    private fun supported():Boolean{
        val dir=temp.newFolder().toPath()
        val p=dir.resolve("probe");val link=dir.resolve("link")
        Files.write(p,byteArrayOf(1))
        fun id(path:java.nio.file.Path)=Files.readAttributes(path,BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()
        return try{
            if(Files.getFileAttributeView(dir,PosixFileAttributeView::class.java,NOFOLLOW_LINKS)==null||id(dir)==null||id(p)==null){
                println("Quarantine fixture: unsupported POSIX/Unix identity");false
            }else{
                Files.createLink(link,p)
                val n=Files.getAttribute(p,"unix:nlink",NOFOLLOW_LINKS) as Number
                id(link)==id(p)&&Files.isSameFile(p,link)&&n.toInt()==2
            }
        }catch(_:Exception){println("Quarantine fixture: hardlink unavailable");false}
    }
    private fun open(dir:File,f:Fixture,op:TinkSelectedOperation,a:LocalAuthority,c:InventoryCancellation=InventoryCancellation.NONE)=
        (PrivateEncryptionQuarantine.open(cap(dir),f.spec(op),a,c)as EncryptionQuarantineOpen.Ready).sink
    private fun finalized(result:EncryptionQuarantineFinish,dir:File):EncryptionQuarantineReceipt{
        val synced=runCatching{FileChannel.open(dir.toPath(),READ).use{it.force(true)}}.isSuccess
        if(!synced){
            assertTrue(result is EncryptionQuarantineFinish.VisibleDurabilityUnconfirmed)
            assumeTrue("directory durability unsupported; not durable success",false)
        }
        return (result as EncryptionQuarantineFinish.Finalized).receipt
    }
    private fun payloads(dir:File)=dir.listFiles()!!.filter{it.name!=".quarantine.lock"}

    @Test fun unsupportedIdentityAndRejectedAdmissionFailBeforeWriting(){
        val d=temp.newFolder();val f=fixture(byteArrayOf(1));val authority=LocalAuthority()
        authority.active=false
        assertEquals(EncryptionQuarantineOpen.Denied,PrivateEncryptionQuarantine.open(cap(d),f.spec(TinkSelectedOperation.OPEN),authority))
        assertTrue(d.listFiles()!!.isEmpty())
        authority.active=true
        val identity=Files.readAttributes(d.toPath(),BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()
        if(identity==null||Files.getFileAttributeView(d.toPath(),PosixFileAttributeView::class.java,NOFOLLOW_LINKS)==null){
            assertEquals(EncryptionQuarantineOpen.Unsupported,PrivateEncryptionQuarantine.open(cap(d),f.spec(TinkSelectedOperation.OPEN),authority))
            assertEquals(EncryptionQuarantineRecovery.UNSUPPORTED,PrivateEncryptionQuarantine.inspect(cap(d)))
            assertTrue(d.listFiles()!!.isEmpty())
        }
        assertEquals(EncryptionQuarantineOpen.Denied,PrivateEncryptionQuarantine.open(cap(d),f.spec(TinkSelectedOperation.OPEN),authority,InventoryCancellation{true}))
        val foreign=f.binding.copy(profileKey="b".repeat(64))
        assertThrows(IllegalArgumentException::class.java){EncryptionQuarantineSpec(f.intent,foreign,TinkSelectedOperation.OPEN)}
    }

    @Test fun actualTinkSealAndOpenOnlyFinalizeWithExplicitClaim(){
        assumeTrue("requires non-null file identity and atomic hardlink",supported())
        val f=fixture();val a=LocalAuthority();val sealedDir=temp.newFolder()
        val sealed=open(sealedDir,f,TinkSelectedOperation.SEAL,a)
        assertEquals(EncryptionQuarantineFinish.NotReady,sealed.finalizeLocal())
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            f.provider.seal(f.intent,f.data.inputStream(),sealed,InventoryCancellation.NONE))
        assertEquals(0,a.calls);assertEquals(1,payloads(sealedDir).size)
        assertTrue(payloads(sealedDir).single().name.endsWith(".stage"))
        assertEquals(filePerms,Files.getPosixFilePermissions(payloads(sealedDir).single().toPath(),NOFOLLOW_LINKS))
        assertEquals(filePerms,Files.getPosixFilePermissions(sealedDir.resolve(".quarantine.lock").toPath(),NOFOLLOW_LINKS))
        val result=finalized(sealed.finalizeLocal(),sealedDir)
        assertEquals(1,a.calls)
        val encrypted=sealedDir.resolve(result.component).readBytes()
        assertEquals(result.sha256,hash(encrypted))
        assertEquals(filePerms,Files.getPosixFilePermissions(sealedDir.resolve(result.component).toPath(),NOFOLLOW_LINKS))
        assertEquals(1,payloads(sealedDir).size);assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(cap(sealedDir)))
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(cap(sealedDir),f.spec(TinkSelectedOperation.SEAL),a))
        val out=temp.newFolder();val openAuthority=LocalAuthority()
        val sink=open(out,f,TinkSelectedOperation.OPEN,openAuthority)
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            f.provider.open(f.intent,encrypted.inputStream(),sink,InventoryCancellation.NONE))
        assertEquals(0,openAuthority.calls);assertTrue(payloads(out).single().name.endsWith(".stage"))
        val plain=finalized(sink.finalizeLocal(),out)
        assertEquals(f.intent.selection.expectedSha256,plain.sha256)
        assertArrayEquals(f.data,out.resolve(plain.component).readBytes())
        assertEquals(1,payloads(out).size)
        sink.close();sealed.close()
        assertArrayEquals(f.data,out.resolve(plain.component).readBytes())
    }

    @Test fun actualTamperCancellationAndStaleClaimCleanOnlyOwnedStage(){
        assumeTrue("requires non-null file identity and atomic hardlink",supported())
        val f=fixture();val sealedDir=temp.newFolder();val authority=LocalAuthority()
        val sealed=open(sealedDir,f,TinkSelectedOperation.SEAL,authority)
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            f.provider.seal(f.intent,f.data.inputStream(),sealed,InventoryCancellation.NONE))
        val encrypted=sealedDir.resolve(finalized(sealed.finalizeLocal(),sealedDir).component).readBytes()
        val tampered=encrypted.copyOf().apply{this[size-1]=(this[size-1].toInt()xor 1).toByte()}
        val d=temp.newFolder();val a=LocalAuthority();val sink=open(d,f,TinkSelectedOperation.OPEN,a)
        assertTrue(f.provider.open(f.intent,tampered.inputStream(),sink,InventoryCancellation.NONE)is SelectedEncryptionOutcome.Failed)
        assertTrue(payloads(d).isEmpty());assertEquals(EncryptionQuarantineRecovery.EMPTY,PrivateEncryptionQuarantine.inspect(cap(d)))
        assertEquals(0,a.calls)
        val d2=temp.newFolder();var stop=false
        val c=InventoryCancellation{stop}
        val sink2=open(d2,f,TinkSelectedOperation.OPEN,a,c)
        val source=object:java.io.ByteArrayInputStream(encrypted){
            override fun read(bytes:ByteArray,offset:Int,len:Int):Int{
                val n=super.read(bytes,offset,len)
                if(pos>=131073)stop=true
                return n
            }
        }
        assertTrue(f.provider.open(f.intent,source,sink2,c)is SelectedEncryptionOutcome.Failed)
        assertTrue(payloads(d2).isEmpty())
        val d3=temp.newFolder();val stale=LocalAuthority();val sink3=open(d3,f,TinkSelectedOperation.OPEN,stale)
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            f.provider.open(f.intent,encrypted.inputStream(),sink3,InventoryCancellation.NONE))
        stale.active=false
        assertEquals(EncryptionQuarantineFinish.Denied,sink3.finalizeLocal())
        assertTrue(payloads(d3).isEmpty());assertEquals(0,stale.calls)
    }

    @Test fun explicitClaimDeniedAndRacingFinalAreNeverOverwritten(){
        assumeTrue("requires non-null file identity and atomic hardlink",supported())
        // Simulates trusted provider completion with disposable known bytes.
        val f=fixture(byteArrayOf(1,2,3));val d=temp.newFolder();val a=LocalAuthority()
        val sink=open(d,f,TinkSelectedOperation.OPEN,a)
        sink.stage(f.data,0,f.data.size);sink.authenticateComplete()
        a.claim=QuarantineFinalizeClaim.DENIED
        assertEquals(EncryptionQuarantineFinish.Denied,sink.finalizeLocal());assertTrue(payloads(d).isEmpty())
        val d2=temp.newFolder();val race=LocalAuthority();val sink2=open(d2,f,TinkSelectedOperation.OPEN,race)
        sink2.stage(f.data,0,f.data.size);sink2.authenticateComplete()
        val unrelated=byteArrayOf(9,8,7)
        var collision:File?=null
        race.onClaim={r->collision=d2.resolve(r.component).also{it.writeBytes(unrelated)}}
        assertEquals(EncryptionQuarantineFinish.Uncertain,sink2.finalizeLocal())
        assertArrayEquals(unrelated,collision!!.readBytes())
        assertTrue(payloads(d2).any{it.name.endsWith(".stage")})
        assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(cap(d2)))
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(cap(d2),f.spec(TinkSelectedOperation.OPEN),race))
        sink2.close();assertArrayEquals(unrelated,collision!!.readBytes())
    }

    @Test fun restartResidualIsNeverAdoptedOrDeletedAndOversizeStageFails(){
        val f=fixture(byteArrayOf(1));val d=temp.newFolder();val authority=LocalAuthority()
        val residue=d.resolve(UUID.randomUUID().toString()+".stage");residue.writeBytes(byteArrayOf(7,8))
        val identity=Files.readAttributes(d.toPath(),BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()
        if(identity==null||Files.getFileAttributeView(d.toPath(),PosixFileAttributeView::class.java,NOFOLLOW_LINKS)==null){
            assertEquals(EncryptionQuarantineRecovery.UNSUPPORTED,PrivateEncryptionQuarantine.inspect(cap(d)))
            assertEquals(EncryptionQuarantineOpen.Unsupported,PrivateEncryptionQuarantine.open(cap(d),f.spec(TinkSelectedOperation.OPEN),authority))
        }else{
            assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(cap(d)))
            assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(cap(d),f.spec(TinkSelectedOperation.OPEN),authority))
        }
        assertArrayEquals(byteArrayOf(7,8),residue.readBytes())
        assumeTrue("requires non-null file identity and atomic hardlink",supported())
        val d2=temp.newFolder();val sink=open(d2,f,TinkSelectedOperation.OPEN,authority)
        assertThrows(java.io.IOException::class.java){sink.stage(byteArrayOf(1,2),0,2)}
        sink.preserveUncertain();assertTrue(payloads(d2).isEmpty())
    }
    @Test fun nonPrivateAndWrongIdentityRootDeniedBeforeLockCreation(){
        assumeTrue("requires POSIX ownership and Unix identity",supported())
        val d=temp.newFolder();val f=fixture(byteArrayOf(1));val authority=LocalAuthority();val c=cap(d)
        Files.setPosixFilePermissions(d.toPath(),PosixFilePermissions.fromString("rwxr-xr-x"))
        assertEquals(EncryptionQuarantineOpen.Unavailable,PrivateEncryptionQuarantine.open(c,f.spec(TinkSelectedOperation.OPEN),authority))
        assertTrue(d.listFiles()!!.isEmpty())
        Files.setPosixFilePermissions(d.toPath(),dirPerms)
        val wrong=ProvisionedEncryptionQuarantineRoot(c.privateAnchor,c.directory,c.expectedOwner,c.expectedUid,
            c.anchorIdentity,Any())
        assertEquals(EncryptionQuarantineOpen.Unavailable,PrivateEncryptionQuarantine.open(wrong,f.spec(TinkSelectedOperation.OPEN),authority))
        val wrongUid=ProvisionedEncryptionQuarantineRoot(c.privateAnchor,c.directory,c.expectedOwner,c.expectedUid xor 1,
            c.anchorIdentity,c.rootIdentity)
        assertEquals(EncryptionQuarantineOpen.Unavailable,PrivateEncryptionQuarantine.open(wrongUid,f.spec(TinkSelectedOperation.OPEN),authority))
        assertTrue(d.listFiles()!!.isEmpty())
    }

    @Test fun symlinkAncestorDeniedBeforeLockCreation(){
        assumeTrue("requires POSIX ownership and Unix identity",supported())
        val parent=temp.newFolder();val real=parent.resolve("child").also{assertTrue(it.mkdir())}
        val f=fixture(byteArrayOf(1));val authority=LocalAuthority();val c=cap(real)
        val symlink=temp.root.resolve("symlink-parent")
        assumeTrue("fixture symlink unsupported",runCatching{Files.createSymbolicLink(symlink.toPath(),parent.toPath())}.isSuccess)
        val alias=ProvisionedEncryptionQuarantineRoot(c.privateAnchor,symlink.resolve("child"),c.expectedOwner,c.expectedUid,c.anchorIdentity,c.rootIdentity)
        assertEquals(EncryptionQuarantineOpen.Unavailable,PrivateEncryptionQuarantine.open(alias,f.spec(TinkSelectedOperation.OPEN),authority))
        assertTrue(real.listFiles()!!.isEmpty())
    }

    @Test fun insecureOrMultiplyLinkedExistingLockRejectedAndPreserved(){
        assumeTrue("requires POSIX ownership and Unix identity",supported())
        val d=temp.newFolder();val f=fixture(byteArrayOf(1));val authority=LocalAuthority();val c=cap(d)
        val lock=d.resolve(".quarantine.lock");lock.writeBytes(byteArrayOf(5))
        Files.setPosixFilePermissions(lock.toPath(),PosixFilePermissions.fromString("rw-rw-rw-"))
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(c,f.spec(TinkSelectedOperation.OPEN),authority))
        assertArrayEquals(byteArrayOf(5),lock.readBytes())
        Files.setPosixFilePermissions(lock.toPath(),filePerms)
        val alias=temp.root.resolve("lock-alias");Files.createLink(alias.toPath(),lock.toPath())
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(c,f.spec(TinkSelectedOperation.OPEN),authority))
        assertArrayEquals(byteArrayOf(5),alias.readBytes())
        assertEquals(1,d.listFiles()!!.size)
        val d2=temp.newFolder();val c2=cap(d2)
        val marker=temp.root.resolve("lock-marker").also{it.writeBytes(byteArrayOf(6))}
        val symbolic=d2.resolve(".quarantine.lock")
        assumeTrue("fixture symlink unsupported",runCatching{Files.createSymbolicLink(symbolic.toPath(),marker.toPath())}.isSuccess)
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(c2,f.spec(TinkSelectedOperation.OPEN),authority))
        assertTrue(Files.isSymbolicLink(symbolic.toPath()))
        assertArrayEquals(byteArrayOf(6),marker.readBytes())
    }

    @Test fun unexpectedStageAliasNotDeletedOrFinalized(){
        assumeTrue("requires POSIX ownership and Unix identity",supported())
        val d=temp.newFolder();val f=fixture(byteArrayOf(1));val authority=LocalAuthority()
        val sink=open(d,f,TinkSelectedOperation.OPEN,authority)
        sink.stage(f.data,0,f.data.size);sink.authenticateComplete()
        val stage=payloads(d).single()
        val alias=temp.root.resolve("stage-alias");Files.createLink(alias.toPath(),stage.toPath())
        assertEquals(EncryptionQuarantineFinish.Uncertain,sink.finalizeLocal())
        assertTrue(stage.exists());assertArrayEquals(f.data,alias.readBytes());assertEquals(0,authority.calls)
        assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(cap(d)))
        sink.close();assertTrue(stage.exists())
    }
}
