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

internal sealed interface ScheduleLoad {
    data object Missing : ScheduleLoad
    data class Saved(val state: PreviewScheduleState) : ScheduleLoad
    data object PolicyMismatch : ScheduleLoad
    data object Unavailable : ScheduleLoad
}

internal data class ScheduleCommit(val state: PreviewScheduleState, val directoryFsyncConfirmed: Boolean)

/** Dedicated private preview-only journal, never a sync root or receipt file.
 * Pair-ID-hashed filenames, exact pair endpoints and policy fingerprint in
 * checksummed records, max 16 records by default, atomic CAS and cross-process
 * lock. Corrupt/mismatched/contended/capped stores fail closed, no silent
 * eviction or reset, caller chooses recovery. Bounded history retention is
 * explicit in droppedHistoryEntries, never applies to sync receipts.
 */
internal class PreviewScheduleStore(private val directory: File, private val maxPairs: Int = 16) {
    init { require(maxPairs in 1..64) }
    fun load(policy: FolderPairPreviewSchedulePolicy): ScheduleLoad = synchronized(lock) { read(policy) }

    fun save(policy: FolderPairPreviewSchedulePolicy, state: PreviewScheduleState, expected: ScheduleLoad): ScheduleCommit? =
        synchronized(lock) {
            try {
                if (!policy.matches(state) || expected is ScheduleLoad.Unavailable || expected is ScheduleLoad.PolicyMismatch) return null
                val dir = directory.toPath()
                if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(dir)
                if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return null
                val lockPath = dir.resolve(".preview-schedules.lock")
                FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                    val fileLock = channel.tryLock() ?: return null
                    fileLock.use {
                        if (read(policy) != expected) return null
                        when (expected) {
                            ScheduleLoad.Missing -> {
                                if (state != PreviewScheduleLifecycle.initialize(policy,state.createdAtMs) ||
                                    Files.newDirectoryStream(dir,"preview-*.state").use { it.count() }>=maxPairs) return null
                            }
                            is ScheduleLoad.Saved -> {
                                val old=expected.state
                                if (old.revision==Long.MAX_VALUE || state.revision!=old.revision+1 ||
                                    state.createdAtMs!=old.createdAtMs || state.updatedAtMs<old.updatedAtMs ||
                                    state.droppedHistoryEntries<old.droppedHistoryEntries) return null
                            }
                            else -> return null
                        }
                        val data=encode(state)
                        val temp=Files.createTempFile(dir,".preview-", ".tmp")
                        try {
                            FileOutputStream(temp.toFile()).use { fd -> fd.write(data);fd.fd.sync() }
                            Files.move(temp,file(policy.identity).toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING)
                        } finally { Files.deleteIfExists(temp) }
                        if (read(policy)!=ScheduleLoad.Saved(state)) return null
                        val confirmed=try {
                            FileChannel.open(dir,StandardOpenOption.READ).use { it.force(true) }
                            true
                        } catch (_:Exception) { false }
                        ScheduleCommit(state,confirmed)
                    }
                }
            } catch (_:Exception) { null }
        }

    private fun file(identity:PairIdentity)=File(directory,"preview-"+scheduleSha(identity.pairId.toByteArray(Charsets.UTF_8))+".state")

    private fun read(policy:FolderPairPreviewSchedulePolicy):ScheduleLoad {
        return try {
            val dir=directory.toPath()
            if(!Files.exists(dir,LinkOption.NOFOLLOW_LINKS)) return ScheduleLoad.Missing
            if(!Files.isDirectory(dir,LinkOption.NOFOLLOW_LINKS)) return ScheduleLoad.Unavailable
            val p=file(policy.identity).toPath()
            if(!Files.exists(p,LinkOption.NOFOLLOW_LINKS)) return ScheduleLoad.Missing
            if(!Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)) return ScheduleLoad.Unavailable
            val size=Files.size(p)
            if(size !in 33L..MAX_BYTES.toLong())return ScheduleLoad.Unavailable
            val data=ByteArray(size.toInt())
            DataInputStream(Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS)).use {
                it.readFully(data);if(it.read()!=-1)return ScheduleLoad.Unavailable
            }
            val payload=data.copyOfRange(0,data.size-32)
            if(!MessageDigest.isEqual(sha(payload),data.copyOfRange(data.size-32,data.size)))return ScheduleLoad.Unavailable
            val state=DataInputStream(ByteArrayInputStream(payload)).use { d ->
                if(d.readInt()!=MAGIC||d.readInt()!=VERSION)return ScheduleLoad.Unavailable
                val identity=PairIdentity(d.readUTF(),d.readUTF(),d.readUTF())
                val fingerprint=d.readUTF()
                val revision=d.readLong();val created=d.readLong();val updated=d.readLong()
                fun time():Long?=d.readLong().let { if(it==-1L)null else it }
                val lastHint=time()
                val hint=d.readUTF().let { if(it.isEmpty())null else RuleEligibility.valueOf(it) }
                val pending=time();val attempt=time();val complete=time()
                val active=when(d.readUnsignedByte()){
                    0->null
                    1->ActivePreviewCheckpoint(d.readUTF(),PreviewTrigger.valueOf(d.readUTF()),d.readLong(),d.readLong(),d.readInt())
                    else->return ScheduleLoad.Unavailable
                }
                val dropped=d.readLong()
                val count=d.readInt()
                if(count !in 0..SCHEDULE_HISTORY_LIMIT)return ScheduleLoad.Unavailable
                val history=List(count){
                    PreviewHistoryEntry(d.readUTF().ifEmpty { null },PreviewTrigger.valueOf(d.readUTF()),
                        PreviewHistoryOutcome.valueOf(d.readUTF()),d.readLong(),d.readLong(),d.readInt(),
                        d.readUTF().let { if(it.isEmpty())null else ScheduleReason.valueOf(it) })
                }
                if(d.read()!=-1)return ScheduleLoad.Unavailable
                PreviewScheduleState(identity,fingerprint,revision,created,updated,lastHint,hint,pending,attempt,complete,active,history,dropped)
            }
            if(!policy.matches(state))ScheduleLoad.PolicyMismatch else ScheduleLoad.Saved(state)
        }catch(_:Exception){ScheduleLoad.Unavailable}
    }

    private fun encode(s:PreviewScheduleState):ByteArray {
        val out=ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeInt(MAGIC);d.writeInt(VERSION)
            listOf(s.identity.pairId,s.identity.leftRootId,s.identity.rightRootId,s.policyFingerprint).forEach(d::writeUTF)
            d.writeLong(s.revision);d.writeLong(s.createdAtMs);d.writeLong(s.updatedAtMs)
            d.writeLong(s.lastHintAtMs?:-1);d.writeUTF(s.lastHintEligibility?.name.orEmpty())
            listOf(s.pendingEligibleAtMs,s.lastAttemptAtMs,s.lastCompletedPreviewAtMs).forEach { d.writeLong(it?:-1) }
            val active=s.active
            d.writeByte(if(active==null)0 else 1)
            if(active!=null){
                d.writeUTF(active.runId);d.writeUTF(active.trigger.name)
                d.writeLong(active.startedAtMs);d.writeLong(active.updatedAtMs);d.writeInt(active.rowsObserved)
            }
            d.writeLong(s.droppedHistoryEntries);d.writeInt(s.history.size)
            for(h in s.history){
                d.writeUTF(h.runId.orEmpty());d.writeUTF(h.trigger.name);d.writeUTF(h.outcome.name)
                d.writeLong(h.startedAtMs);d.writeLong(h.endedAtMs);d.writeInt(h.rowsObserved);d.writeUTF(h.skipReason?.name.orEmpty())
            }
        }
        val payload=out.toByteArray()
        val data=payload+sha(payload)
        require(data.size<=MAX_BYTES)
        return data
    }

    companion object {
        private val lock=Any()
        private const val MAGIC=0x4D465053 // MFPS
        private const val VERSION=1
        private const val MAX_BYTES=32*1024
        private fun sha(bytes:ByteArray)=MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
