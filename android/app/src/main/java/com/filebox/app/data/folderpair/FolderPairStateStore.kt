package com.mounvix.app.data.folderpair

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.channels.FileChannel
import java.nio.channels.OverlappingFileLockException
import java.nio.charset.CodingErrorAction
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.text.Normalizer
import java.util.Collections
import java.util.Locale

enum class PairSide { LEFT, RIGHT }

/**
 * Persist only after authorized recoverable-trash completion and independent verification
 * that both original paths are absent. The local receipt ID is opaque, not a remote path,
 * URL, credential or command. A tombstone is history, never permission to delete again.
 */
data class ConfirmedTrashReceipt(
    val lastCommon: LastCommonReceipt,
    val trashedSide: PairSide,
    val localTrashReceiptId: String,
    val verifiedAtMs: Long
) {
    init {
        require(isLocalToken(localTrashReceiptId))
        require(verifiedAtMs >= 0)
    }
}

sealed interface PairHistoryRecord {
    val identity: PairIdentity
    val relativePath: String

    data class Common(val receipt: LastCommonReceipt) : PairHistoryRecord {
        override val identity get() = receipt.identity
        override val relativePath get() = receipt.relativePath
    }

    /** Do not pass as a last-common receipt or treat as an untracked first-sync path. */
    data class Tombstone(val receipt: ConfirmedTrashReceipt) : PairHistoryRecord {
        override val identity get() = receipt.lastCommon.identity
        override val relativePath get() = receipt.lastCommon.relativePath
    }
}

/** A checkpoint records progress only; after restart every operation needs revalidation. */
enum class CheckpointPhase { PREVIEW_SCAN, RECOVERY_REVALIDATE }

data class FolderPairCheckpoint(
    val identity: PairIdentity,
    val localRunId: String,
    val phase: CheckpointPhase,
    val lastScannedRelativePath: String?,
    val rowsObserved: Long,
    val updatedAtMs: Long
) {
    init {
        require(isLocalToken(localRunId))
        require(rowsObserved >= 0 && updatedAtMs >= 0)
        require(lastScannedRelativePath == null ||
            rowsObserved > 0 && FolderPairPlanner.isRelativePath(lastScannedRelativePath))
    }
}

sealed interface HistoryMutation {
    /** Common -> Common; callers must have verified the new common content. */
    data class RecordCommon(val receipt: LastCommonReceipt) : HistoryMutation

    /** Compare against exactly the prior stored common receipt before recording tombstone. */
    data class ConfirmTrash(val tombstone: ConfirmedTrashReceipt) : HistoryMutation

    /** Explicitly replace a matching tombstone only after verifying both recreated versions. */
    data class ConfirmRecreated(val expectedTombstone: ConfirmedTrashReceipt, val receipt: LastCommonReceipt) : HistoryMutation
}

sealed interface CheckpointMutation {
    data object Keep : CheckpointMutation
    data object Clear : CheckpointMutation
    data class Set(val checkpoint: FolderPairCheckpoint) : CheckpointMutation
}

data class FolderPairState internal constructor(
    val identity: PairIdentity,
    val revision: Long,
    val history: Map<String, PairHistoryRecord>,
    val checkpoint: FolderPairCheckpoint?
) {
    /**
     * Case/Unicode aliases cannot silently become an untracked path. Never convert
     * Tombstone to a null receipt for first-sync behavior; the runner must preserve it.
     */
    private val canonicalPaths by lazy(LazyThreadSafetyMode.PUBLICATION) {
        history.keys.associateBy { canonicalKey(it) }
    }

    fun record(relativePath: String): PairHistoryRecord? {
        require(FolderPairPlanner.isRelativePath(relativePath))
        val exact = history[relativePath]
        if (exact != null) return exact
        if (canonicalKey(relativePath) in canonicalPaths)
            throw PairStateConflict("ambiguous path history")
        return null
    }
}

/**
 * File data is forced before atomic publication. If the platform cannot fsync the
 * directory, publication is visible but power-loss durability is not confirmed.
 */
data class PairStateCommit(val state: FolderPairState, val directoryFsyncConfirmed: Boolean)

class PairStateCorrupt : IOException("FolderPair state is corrupt; preserve it and stop")
class PairStateConflict(message: String = "FolderPair state changed or is ambiguous") : IOException(message)
class PairStateIdentityMismatch : IOException("FolderPair state belongs to different endpoints")
class PairStateCapacity : IOException("FolderPair state capacity exceeded; no history evicted")
class PairStateBusy : IOException("FolderPair state is locked by another writer")

/**
 * Atomic bounded per-pair private app state, independent of external source/storage
 * adapters. The caller must pass the app's own existing internal directory (e.g.
 * a dedicated child of filesDir), never a sync root, external SD, SMB or WebDAV.
 * The file is deliberately bound to pairId AND both endpoint IDs. A changed
 * endpoint must not reuse the previous pairId. No side effects on user files.
 */
class FolderPairStateStore(
    appPrivateRoot: Path,
    private val maxRecords: Int = DEFAULT_MAX_RECORDS,
    private val maxFileBytes: Int = DEFAULT_MAX_FILE_BYTES
) {
    companion object {
        const val DEFAULT_MAX_RECORDS = 4096
        const val MAX_RECORDS = 16_384
        const val DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
        const val MAX_FILE_BYTES = 16 * 1024 * 1024
        const val MAX_MUTATIONS = FolderPairPlanner.MAX_PAGE_SIZE
        private val MAGIC = byteArrayOf(0x4d, 0x58, 0x46, 0x50, 0x01) // MXFP + version
        private const val DIGEST_BYTES = 32
        private const val HEADER_BYTES = 5 + 4 + DIGEST_BYTES
    }

    private val root: Path
    private val rootFileKey: Any?

    init {
        require(maxRecords in 1..MAX_RECORDS)
        require(maxFileBytes in 1024..MAX_FILE_BYTES)
        require(!Files.isSymbolicLink(appPrivateRoot))
        root = appPrivateRoot.toRealPath()
        val attrs = Files.readAttributes(root, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        require(attrs.isDirectory)
        rootFileKey = attrs.fileKey()
    }

    /** Missing means an observed missing state file, not read failure or corruption. */
    fun load(identity: PairIdentity): FolderPairState = locked(identity) { path -> read(identity, path) }

    /**
     * Compare-and-set one bounded transaction while holding a per-pair process lock.
     * Records are upserted, not silently discarded. Replacing a tombstone requires
     * the explicit exact-match ConfirmRecreated transition.
     */
    fun commit(
        identity: PairIdentity,
        expectedRevision: Long,
        mutations: List<HistoryMutation>,
        checkpoint: CheckpointMutation = CheckpointMutation.Keep
    ): PairStateCommit {
        require(expectedRevision >= 0)
        require(mutations.size <= MAX_MUTATIONS)
        require(mutations.isNotEmpty() || checkpoint != CheckpointMutation.Keep)
        return locked(identity) { path ->
            val old = read(identity, path)
            if (old.revision != expectedRevision || old.revision == Long.MAX_VALUE) throw PairStateConflict()
            val records = LinkedHashMap(old.history)
            val canonical = records.keys.associateBy { canonicalKey(it) }.toMutableMap()
            val touched = HashSet<String>()
            fun apply(record: PairHistoryRecord, expected: PairHistoryRecord? = null, requireExpected: Boolean = false) {
                if (record.identity != identity) throw PairStateIdentityMismatch()
                val rel = record.relativePath
                val key = canonicalKey(rel)
                if (!touched.add(key) || canonical[key]?.let { it != rel } == true)
                    throw PairStateConflict("duplicate or alias history mutation")
                val existing = records[rel]
                if (requireExpected && existing != expected) throw PairStateConflict()
                if (!requireExpected && existing is PairHistoryRecord.Tombstone)
                    throw PairStateConflict("explicit tombstone recreation required")
                if (existing == null && records.size >= maxRecords) throw PairStateCapacity()
                records[rel] = record
                canonical[key] = rel
            }
            for (mutation in mutations) {
                when (mutation) {
                    is HistoryMutation.RecordCommon -> apply(PairHistoryRecord.Common(mutation.receipt))
                    is HistoryMutation.ConfirmTrash -> apply(
                        PairHistoryRecord.Tombstone(mutation.tombstone),
                        PairHistoryRecord.Common(mutation.tombstone.lastCommon), requireExpected = true)
                    is HistoryMutation.ConfirmRecreated -> {
                        if (mutation.expectedTombstone.lastCommon.identity != identity ||
                            mutation.receipt.identity != identity) throw PairStateIdentityMismatch()
                        if (mutation.expectedTombstone.lastCommon.relativePath != mutation.receipt.relativePath)
                            throw PairStateConflict("recreation path mismatch")
                        apply(PairHistoryRecord.Common(mutation.receipt),
                            PairHistoryRecord.Tombstone(mutation.expectedTombstone), requireExpected = true)
                    }
                }
            }
            val nextCheckpoint = when (checkpoint) {
                CheckpointMutation.Keep -> old.checkpoint
                CheckpointMutation.Clear -> null
                is CheckpointMutation.Set -> {
                    val next = checkpoint.checkpoint
                    if (next.identity != identity) throw PairStateIdentityMismatch()
                    val prior = old.checkpoint
                    if (prior != null &&
                        (next.localRunId != prior.localRunId || next.rowsObserved < prior.rowsObserved ||
                            next.updatedAtMs < prior.updatedAtMs ||
                            prior.phase == CheckpointPhase.RECOVERY_REVALIDATE && next.phase == CheckpointPhase.PREVIEW_SCAN))
                        throw PairStateConflict("checkpoint must be explicitly cleared before another run")
                    next
                }
            }
            val next = state(identity, old.revision + 1, records, nextCheckpoint)
            PairStateCommit(next, publish(path, next))
        }
    }

    private fun state(identity: PairIdentity, revision: Long, records: Map<String, PairHistoryRecord>,
                      checkpoint: FolderPairCheckpoint?) =
        FolderPairState(identity, revision, Collections.unmodifiableMap(LinkedHashMap(records)), checkpoint)

    private fun ensureRoot() {
        val attributes = Files.readAttributes(root, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        if (!attributes.isDirectory || root.toRealPath() != root ||
            rootFileKey != null && attributes.fileKey() != rootFileKey)
            throw PairStateConflict("private state directory changed")
    }

    private fun <T> locked(identity: PairIdentity, operation: (Path) -> T): T {
        ensureRoot()
        val key = digest(utf8(identity.pairId, 2048)).toHex()
        val path = root.resolve("folderpair-$key.state")
        val lockPath = root.resolve("folderpair-$key.lock")
        FileChannel.open(lockPath, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
            val lock = try { channel.tryLock() } catch (_: OverlappingFileLockException) { throw PairStateBusy() }
                ?: throw PairStateBusy()
            lock.use {
                ensureRoot()
                // A crash before atomic publication leaves at most one scratch file.
                // Preserve it and block automatic history advancement until a caller
                // has independently revalidated/recovered the interrupted run.
                Files.newDirectoryStream(root, path.fileName.toString() + ".tmp-*").use { scratch ->
                    if (scratch.iterator().hasNext()) throw PairStateConflict("interrupted private state publication")
                }
                return operation(path)
            }
        }
    }

    private fun read(identity: PairIdentity, path: Path): FolderPairState {
        val channel = try { FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS) }
        catch (_: NoSuchFileException) {
            ensureRoot()
            if (!Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) throw PairStateCorrupt()
            return state(identity, 0, emptyMap(), null)
        }
        val payload = channel.use {
            try {
                if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || channel.size() !in HEADER_BYTES.toLong()..maxFileBytes.toLong())
                    throw PairStateCorrupt()
                val header = ByteBuffer.allocate(HEADER_BYTES)
                readFully(channel, header)
                (header as java.nio.Buffer).flip()
                val magic = ByteArray(MAGIC.size).also { header.get(it) }
                val length = header.int
                val checksum = ByteArray(DIGEST_BYTES).also { header.get(it) }
                if (!magic.contentEquals(MAGIC) || length < 0 || length > maxFileBytes - HEADER_BYTES ||
                    channel.size() != HEADER_BYTES.toLong() + length) throw PairStateCorrupt()
                val bytes = ByteArray(length)
                readFully(channel, ByteBuffer.wrap(bytes))
                if (!MessageDigest.isEqual(checksum, digest(bytes))) throw PairStateCorrupt()
                bytes
            } catch (e: PairStateCorrupt) { throw e }
            catch (_: IOException) { throw PairStateCorrupt() }
        }
        return try {
            decode(identity, payload)
        } catch (e: PairStateIdentityMismatch) { throw e }
        catch (e: PairStateCapacity) { throw e }
        catch (e: PairStateCorrupt) { throw e }
        catch (_: IOException) { throw PairStateCorrupt() }
        catch (_: IllegalArgumentException) { throw PairStateCorrupt() }
    }

    private fun publish(path: Path, next: FolderPairState): Boolean {
        val payload = encode(next) // bounded before creating a temporary file
        val header = ByteBuffer.allocate(HEADER_BYTES).put(MAGIC).putInt(payload.size).put(digest(payload))
        (header as java.nio.Buffer).flip()
        ensureRoot()
        val temporary = Files.createTempFile(root, path.fileName.toString() + ".tmp-", "")
        try {
            FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS).use { channel ->
                writeFully(channel, header)
                writeFully(channel, ByteBuffer.wrap(payload))
                channel.force(true)
            }
            ensureRoot()
            // Never degrade to a nonatomic overwrite if the platform refuses ATOMIC_MOVE.
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            return try {
                FileChannel.open(root, StandardOpenOption.READ).use { it.force(true) }
                true
            } catch (_: IOException) { false }
            catch (_: UnsupportedOperationException) { false }
            catch (_: SecurityException) { false }
        } finally {
            // Only our newly allocated private scratch path, never a sync/source file.
            Files.deleteIfExists(temporary)
        }
    }

    private fun encode(next: FolderPairState): ByteArray {
        val capped = CappedOutput(maxFileBytes - HEADER_BYTES)
        DataOutputStream(capped).use { out ->
            out.text(next.identity.pairId, 2048)
            out.text(next.identity.leftRootId, 2048)
            out.text(next.identity.rightRootId, 2048)
            out.writeLong(next.revision)
            out.writeInt(next.history.size)
            for ((path, record) in next.history.toSortedMap()) {
                out.text(path, 4096)
                when (record) {
                    is PairHistoryRecord.Common -> {
                        out.writeByte(1)
                        out.receipt(record.receipt)
                    }
                    is PairHistoryRecord.Tombstone -> {
                        out.writeByte(2)
                        out.receipt(record.receipt.lastCommon)
                        out.writeByte(if (record.receipt.trashedSide == PairSide.LEFT) 1 else 2)
                        out.text(record.receipt.localTrashReceiptId, 128)
                        out.writeLong(record.receipt.verifiedAtMs)
                    }
                }
            }
            val cp = next.checkpoint
            out.writeBoolean(cp != null)
            if (cp != null) {
                out.text(cp.localRunId, 128)
                out.writeByte(if (cp.phase == CheckpointPhase.PREVIEW_SCAN) 1 else 2)
                out.nullableText(cp.lastScannedRelativePath, 4096)
                out.writeLong(cp.rowsObserved)
                out.writeLong(cp.updatedAtMs)
            }
        }
        return capped.bytes()
    }

    private fun decode(expected: PairIdentity, bytes: ByteArray): FolderPairState =
        DataInputStream(ByteArrayInputStream(bytes)).use { input ->
            val found = PairIdentity(input.text(2048), input.text(2048), input.text(2048))
            if (found != expected) throw PairStateIdentityMismatch()
            val revision = input.readLong()
            val count = input.readInt()
            if (revision <= 0 || count < 0 || count > MAX_RECORDS) throw PairStateCorrupt()
            if (count > maxRecords) throw PairStateCapacity()
            val records = LinkedHashMap<String, PairHistoryRecord>()
            val canonical = HashSet<String>()
            repeat(count) {
                val path = input.text(4096)
                if (!FolderPairPlanner.isRelativePath(path) || !canonical.add(canonicalKey(path))) throw PairStateCorrupt()
                val record = when (input.readUnsignedByte()) {
                    1 -> PairHistoryRecord.Common(input.receipt(found, path))
                    2 -> {
                        val common = input.receipt(found, path)
                        val side = when (input.readUnsignedByte()) {
                            1 -> PairSide.LEFT
                            2 -> PairSide.RIGHT
                            else -> throw PairStateCorrupt()
                        }
                        PairHistoryRecord.Tombstone(ConfirmedTrashReceipt(common, side, input.text(128), input.readLong()))
                    }
                    else -> throw PairStateCorrupt()
                }
                records[path] = record
            }
            val checkpoint = if (input.strictBoolean()) {
                val run = input.text(128)
                val phase = when (input.readUnsignedByte()) {
                    1 -> CheckpointPhase.PREVIEW_SCAN
                    2 -> CheckpointPhase.RECOVERY_REVALIDATE
                    else -> throw PairStateCorrupt()
                }
                FolderPairCheckpoint(found, run, phase, input.nullableText(4096), input.readLong(), input.readLong())
            } else null
            if (input.read() != -1) throw PairStateCorrupt()
            state(found, revision, records, checkpoint)
        }
}

private fun DataOutputStream.receipt(receipt: LastCommonReceipt) {
    version(receipt.left)
    version(receipt.right)
}
private fun DataInputStream.receipt(identity: PairIdentity, path: String) =
    LastCommonReceipt(identity, path, version(), version())

private fun DataOutputStream.version(v: FileVersion) {
    writeLong(v.sizeBytes)
    writeBoolean(v.modifiedMs != null)
    if (v.modifiedMs != null) writeLong(v.modifiedMs)
    writeLong(v.timestampPrecisionMs)
    nullableText(v.sha256, 64)
    nullableText(v.contentRevision, 2048)
}
private fun DataInputStream.version(): FileVersion {
    val size = readLong()
    val modified = if (strictBoolean()) readLong() else null
    return FileVersion(size, modified, readLong(), nullableText(64), nullableText(2048))
}

private fun DataOutputStream.text(text: String, cap: Int) {
    val bytes = utf8(text, cap)
    writeInt(bytes.size)
    write(bytes)
}
private fun DataInputStream.text(cap: Int): String {
    val length = readInt()
    if (length !in 0..cap || length > available()) throw PairStateCorrupt()
    val bytes = ByteArray(length)
    readFully(bytes)
    return Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
}
private fun DataOutputStream.nullableText(value: String?, cap: Int) {
    writeBoolean(value != null)
    if (value != null) text(value, cap)
}
private fun DataInputStream.nullableText(cap: Int) = if (strictBoolean()) text(cap) else null
private fun DataInputStream.strictBoolean(): Boolean = when (readUnsignedByte()) {
    0 -> false
    1 -> true
    else -> throw PairStateCorrupt()
}
private fun utf8(text: String, cap: Int): ByteArray {
    val encoded = Charsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(text))
    if (encoded.remaining() > cap) throw PairStateCapacity()
    return ByteArray(encoded.remaining()).also { encoded.get(it) }
}
private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
private fun ByteArray.toHex(): String {
    val chars = "0123456789abcdef"
    return buildString(size * 2) {
        for (byte in this@toHex) {
            val value = byte.toInt() and 0xff
            append(chars[value ushr 4]); append(chars[value and 0x0f])
        }
    }
}
private fun canonicalKey(path: String) = Normalizer.normalize(
    Normalizer.normalize(path, Normalizer.Form.NFC).lowercase(Locale.ROOT), Normalizer.Form.NFC)
private fun isLocalToken(text: String) =
    text.length in 1..128 && text.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' || it == '.' }

private class CappedOutput(private val limit: Int) : OutputStream() {
    private val buffer = ByteArrayOutputStream(minOf(limit, 4096))
    override fun write(b: Int) {
        if (buffer.size() >= limit) throw PairStateCapacity()
        buffer.write(b)
    }
    override fun write(b: ByteArray, off: Int, len: Int) {
        if (len > limit - buffer.size()) throw PairStateCapacity()
        buffer.write(b, off, len)
    }
    fun bytes() = buffer.toByteArray()
}

private fun readFully(channel: FileChannel, buffer: ByteBuffer) {
    while (buffer.hasRemaining()) if (channel.read(buffer) <= 0) throw PairStateCorrupt()
}
private fun writeFully(channel: FileChannel, buffer: ByteBuffer) {
    while (buffer.hasRemaining()) if (channel.write(buffer) <= 0) throw IOException("private state write incomplete")
}
