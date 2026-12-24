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
    private fun supported():Boolean{
        val dir=temp.newFolder().toPath()
        val p=dir.resolve("probe");val link=dir.resolve("link")
        Files.write(p,byteArrayOf(1))
        fun id(path:java.nio.file.Path)=Files.readAttributes(path,BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()
        return try{
            if(id(dir)==null||id(p)==null){println("Quarantine fixture: unsupported non-null NIO fileKey");false}
            else {Files.createLink(link,p);id(link)==id(p)&&Files.isSameFile(p,link)}
        }catch(_:Exception){println("Quarantine fixture: hardlink unavailable");false}
    }
    private fun open(dir:File,f:Fixture,op:TinkSelectedOperation,a:LocalAuthority,c:InventoryCancellation=InventoryCancellation.NONE)=
        (PrivateEncryptionQuarantine.open(dir,f.spec(op),a,c)as EncryptionQuarantineOpen.Ready).sink
    private fun payloads(dir:File)=dir.listFiles()!!.filter{it.name!=".quarantine.lock"}

    @Test fun unsupportedIdentityAndRejectedAdmissionFailBeforeWriting(){
        val d=temp.newFolder();val f=fixture(byteArrayOf(1));val authority=LocalAuthority()
        authority.active=false
        assertEquals(EncryptionQuarantineOpen.Denied,PrivateEncryptionQuarantine.open(d,f.spec(TinkSelectedOperation.OPEN),authority))
        assertTrue(d.listFiles()!!.isEmpty())
        authority.active=true
        val identity=Files.readAttributes(d.toPath(),BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()
        if(identity==null){
            assertEquals(EncryptionQuarantineOpen.Unsupported,PrivateEncryptionQuarantine.open(d,f.spec(TinkSelectedOperation.OPEN),authority))
            assertEquals(EncryptionQuarantineRecovery.UNSUPPORTED,PrivateEncryptionQuarantine.inspect(d))
            assertTrue(d.listFiles()!!.isEmpty())
        }
        assertEquals(EncryptionQuarantineOpen.Denied,PrivateEncryptionQuarantine.open(d,f.spec(TinkSelectedOperation.OPEN),authority,InventoryCancellation{true}))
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
        val result=sealed.finalizeLocal() as EncryptionQuarantineFinish.Finalized
        assertEquals(1,a.calls)
        val encrypted=sealedDir.resolve(result.receipt.component).readBytes()
        assertEquals(result.receipt.sha256,hash(encrypted))
        assertEquals(1,payloads(sealedDir).size);assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(sealedDir))
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(sealedDir,f.spec(TinkSelectedOperation.SEAL),a))
        val out=temp.newFolder();val openAuthority=LocalAuthority()
        val sink=open(out,f,TinkSelectedOperation.OPEN,openAuthority)
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            f.provider.open(f.intent,encrypted.inputStream(),sink,InventoryCancellation.NONE))
        assertEquals(0,openAuthority.calls);assertTrue(payloads(out).single().name.endsWith(".stage"))
        val plain=sink.finalizeLocal() as EncryptionQuarantineFinish.Finalized
        assertEquals(f.intent.selection.expectedSha256,plain.receipt.sha256)
        assertArrayEquals(f.data,out.resolve(plain.receipt.component).readBytes())
        assertEquals(1,payloads(out).size)
        sink.close();sealed.close()
        assertArrayEquals(f.data,out.resolve(plain.receipt.component).readBytes())
    }

    @Test fun actualTamperCancellationAndStaleClaimCleanOnlyOwnedStage(){
        assumeTrue("requires non-null file identity and atomic hardlink",supported())
        val f=fixture();val sealedDir=temp.newFolder();val authority=LocalAuthority()
        val sealed=open(sealedDir,f,TinkSelectedOperation.SEAL,authority)
        assertEquals(SelectedEncryptionOutcome.StagedAuthenticatedComplete,
            f.provider.seal(f.intent,f.data.inputStream(),sealed,InventoryCancellation.NONE))
        val encrypted=sealedDir.resolve((sealed.finalizeLocal()as EncryptionQuarantineFinish.Finalized).receipt.component).readBytes()
        val tampered=encrypted.copyOf().apply{this[size-1]=(this[size-1].toInt()xor 1).toByte()}
        val d=temp.newFolder();val a=LocalAuthority();val sink=open(d,f,TinkSelectedOperation.OPEN,a)
        assertTrue(f.provider.open(f.intent,tampered.inputStream(),sink,InventoryCancellation.NONE)is SelectedEncryptionOutcome.Failed)
        assertTrue(payloads(d).isEmpty());assertEquals(EncryptionQuarantineRecovery.EMPTY,PrivateEncryptionQuarantine.inspect(d))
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
        assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(d2))
        assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(d2,f.spec(TinkSelectedOperation.OPEN),race))
        sink2.close();assertArrayEquals(unrelated,collision!!.readBytes())
    }

    @Test fun restartResidualIsNeverAdoptedOrDeletedAndOversizeStageFails(){
        val f=fixture(byteArrayOf(1));val d=temp.newFolder();val authority=LocalAuthority()
        val residue=d.resolve(UUID.randomUUID().toString()+".stage");residue.writeBytes(byteArrayOf(7,8))
        val identity=Files.readAttributes(d.toPath(),BasicFileAttributes::class.java,NOFOLLOW_LINKS).fileKey()
        if(identity==null){
            assertEquals(EncryptionQuarantineRecovery.UNSUPPORTED,PrivateEncryptionQuarantine.inspect(d))
            assertEquals(EncryptionQuarantineOpen.Unsupported,PrivateEncryptionQuarantine.open(d,f.spec(TinkSelectedOperation.OPEN),authority))
        }else{
            assertEquals(EncryptionQuarantineRecovery.RESIDUAL,PrivateEncryptionQuarantine.inspect(d))
            assertEquals(EncryptionQuarantineOpen.ResidualOrBusy,PrivateEncryptionQuarantine.open(d,f.spec(TinkSelectedOperation.OPEN),authority))
        }
        assertArrayEquals(byteArrayOf(7,8),residue.readBytes())
        assumeTrue("requires non-null file identity and atomic hardlink",supported())
        val d2=temp.newFolder();val sink=open(d2,f,TinkSelectedOperation.OPEN,authority)
        assertThrows(java.io.IOException::class.java){sink.stage(byteArrayOf(1,2),0,2)}
        sink.preserveUncertain();assertTrue(payloads(d2).isEmpty())
    }
}
