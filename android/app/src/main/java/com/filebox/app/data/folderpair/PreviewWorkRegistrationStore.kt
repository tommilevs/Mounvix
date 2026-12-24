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
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.MessageDigest

/** App-private restart-safe opt-in registration metadata. No route approval,
 * credentials, endpoint URLs, raw SSIDs or user file paths. Bounded records,
 * checked exact schema, atomic CAS and cross-process lock; inactive descriptor
 * survives cancellation races. No silent policy reset or eviction.
 */
internal class PreviewWorkRegistrationStore(private val directory:File,private val maxPairs:Int=16):PreviewWorkRegistry {
    init { require(maxPairs in 1..64) }
    override fun load(pairId:String):PreviewRegistrationRead=synchronized(lock){read(pairId)}

    override fun save(registration:PreviewWorkRegistration,expected:PreviewRegistrationRead):Boolean=synchronized(lock){
        try {
            if(expected==PreviewRegistrationRead.Unavailable)return false
            val dir=directory.toPath()
            if(!Files.exists(dir,LinkOption.NOFOLLOW_LINKS))Files.createDirectories(dir)
            if(!Files.isDirectory(dir,LinkOption.NOFOLLOW_LINKS))return false
            FileChannel.open(dir.resolve(".preview-work.lock"),StandardOpenOption.CREATE,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS).use { ch ->
                val guard=ch.tryLock()?:return false
                guard.use {
                    val pairId=registration.spec.identity.pairId
                    if(read(pairId)!=expected)return false
                    when(expected){
                        PreviewRegistrationRead.Missing -> if(registration.revision!=0L||!registration.active||
                            Files.newDirectoryStream(dir,"work-*.registration").use { it.count() }>=maxPairs)return false
                        is PreviewRegistrationRead.Saved -> {
                            val old=expected.registration
                            if(old.revision==Long.MAX_VALUE||registration.revision!=old.revision+1||
                                registration.profileKey!=old.profileKey||registration.enrollmentDigest!=old.enrollmentDigest||
                                registration.spec!=old.spec||registration.active==old.active)return false
                            if(registration.active){
                                if(registration.registrationId==old.registrationId||registration.createdAtMs<old.createdAtMs)return false
                            }else if(registration.registrationId!=old.registrationId||registration.createdAtMs!=old.createdAtMs)return false
                        }
                        else -> return false
                    }
                    val data=encode(registration)
                    val temp=Files.createTempFile(dir,".work-", ".tmp")
                    try {
                        FileOutputStream(temp.toFile()).use { fd -> fd.write(data);fd.fd.sync() }
                        Files.move(temp,file(pairId).toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING)
                    }finally{Files.deleteIfExists(temp)}
                    // Attempt directory fsync; unsupported platforms do not
                    // claim power-loss durability. Readback is mandatory.
                    runCatching { FileChannel.open(dir,StandardOpenOption.READ).use { it.force(true) } }
                    read(pairId)==PreviewRegistrationRead.Saved(registration)
                }
            }
        }catch(_:Exception){false}
    }

    private fun file(pairId:String)=File(directory,"work-"+scheduleSha(pairId.toByteArray(Charsets.UTF_8))+".registration")
    private fun read(pairId:String):PreviewRegistrationRead {
        if(!validWorkId(pairId))return PreviewRegistrationRead.Unavailable
        return try{
            val dir=directory.toPath()
            if(!Files.exists(dir,LinkOption.NOFOLLOW_LINKS))return PreviewRegistrationRead.Missing
            if(!Files.isDirectory(dir,LinkOption.NOFOLLOW_LINKS))return PreviewRegistrationRead.Unavailable
            val p=file(pairId).toPath()
            if(!Files.exists(p,LinkOption.NOFOLLOW_LINKS))return PreviewRegistrationRead.Missing
            if(!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS))return PreviewRegistrationRead.Unavailable
            val size=Files.size(p)
            if(size !in 33L..MAX_BYTES.toLong())return PreviewRegistrationRead.Unavailable
            val data=ByteArray(size.toInt())
            DataInputStream(Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS)).use { d ->
                d.readFully(data);if(d.read()!=-1)return PreviewRegistrationRead.Unavailable
            }
            val payload=data.copyOfRange(0,data.size-32)
            if(!MessageDigest.isEqual(sha(payload),data.copyOfRange(data.size-32,data.size)))return PreviewRegistrationRead.Unavailable
            val reg=DataInputStream(ByteArrayInputStream(payload)).use { d ->
                if(d.readInt()!=MAGIC)return PreviewRegistrationRead.Unavailable
                val version=d.readInt()
                if(version!=VERSION_LEGACY&&version!=VERSION_UTC_WINDOW)return PreviewRegistrationRead.Unavailable
                fun bool()=when(d.readUnsignedByte()){0->false;1->true;else->throw IllegalArgumentException("bad flag")}
                fun nullableLong()=d.readLong().let{if(it==-1L)null else it}
                fun strings(max:Int):Set<String>{
                    val n=d.readInt();require(n in 0..max)
                    val items=List(n){d.readUTF()};require(items.distinct().size==n);return items.toSet()
                }
                val key=d.readUTF();val digest=d.readUTF();val token=d.readUTF();val active=bool()
                val revision=d.readLong();val created=d.readLong()
                val id=PairIdentity(d.readUTF(),d.readUTF(),d.readUTF())
                val direction=PairDirection.valueOf(d.readUTF())
                val grouping=PairDateGrouping.valueOf(d.readUTF())
                val wifi=bool();val charging=bool();val ssids=strings(16).map(::SsidFingerprint).toSet()
                val debounce=d.readLong();val fallback=d.readLong();val gap=d.readLong()
                val hintAge=d.readLong();val envAge=d.readLong();val run=d.readLong()
                val filter=PairFilter(strings(32),strings(32),strings(16),strings(16),
                    nullableLong(),nullableLong(),nullableLong(),nullableLong())
                // v1 is exactly the original no-window record; v2 requires all
                // three bounded window fields and does not permit a missing window.
                val utcWindow=if(version==VERSION_UTC_WINDOW)
                    PreviewUtcWindow(d.readInt(),d.readInt(),d.readInt()) else null
                if(d.read()!=-1)return PreviewRegistrationRead.Unavailable
                val spec=PreviewWorkPolicySpec(id,direction,filter,grouping,wifi,charging,ssids,debounce,fallback,gap,hintAge,envAge,run,utcWindow)
                PreviewWorkRegistration(key,digest,spec,token,active,revision,created)
            }
            if(reg.spec.identity.pairId!=pairId)PreviewRegistrationRead.Unavailable else PreviewRegistrationRead.Saved(reg)
        }catch(_:Exception){PreviewRegistrationRead.Unavailable}
    }

    private fun encode(r:PreviewWorkRegistration):ByteArray {
        val out=ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            val s=r.spec
            d.writeInt(MAGIC);d.writeInt(if(s.utcWindow==null)VERSION_LEGACY else VERSION_UTC_WINDOW)
            listOf(r.profileKey,r.enrollmentDigest,r.registrationId).forEach(d::writeUTF)
            fun bool(value:Boolean)=d.writeByte(if(value)1 else 0)
            fun strings(values:Set<String>){d.writeInt(values.size);values.sorted().forEach(d::writeUTF)}
            bool(r.active);d.writeLong(r.revision);d.writeLong(r.createdAtMs)
            listOf(s.identity.pairId,s.identity.leftRootId,s.identity.rightRootId,s.direction.name,s.grouping.name).forEach(d::writeUTF)
            bool(s.requireWifi);bool(s.requireCharging);strings(s.ssids.map{it.sha256}.toSet())
            listOf(s.debounceMs,s.fallbackIntervalMs,s.minAttemptGapMs,s.maxHintAgeMs,s.maxEnvironmentAgeMs,s.maxRunMs).forEach(d::writeLong)
            val f=s.filter
            listOf(f.includeExtensions,f.excludeExtensions,f.includeMasks,f.excludeMasks).forEach(::strings)
            listOf(f.minBytes,f.maxBytes,f.minAgeMs,f.maxAgeMs).forEach{d.writeLong(it?:-1)}
            s.utcWindow?.let { d.writeInt(it.daysMask);d.writeInt(it.startMinute);d.writeInt(it.endMinuteExclusive) }
        }
        val payload=out.toByteArray()
        val data=payload+sha(payload)
        require(data.size<=MAX_BYTES)
        return data
    }

    companion object {
        private val lock=Any()
        private const val MAGIC=0x4D465057 // MFPW
        private const val VERSION_LEGACY=1
        private const val VERSION_UTC_WINDOW=2
        private const val MAX_BYTES=16*1024
        private fun sha(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
