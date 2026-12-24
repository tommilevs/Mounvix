package com.mounvix.app.data.folderpair

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.util.UUID

/**
 * Explicitly synthetic preview configuration; neither label is a real path.
 * Only the existing Feed profile's non-secret SHA-256 identity is persisted,
 * never its username/password, server URL, actual local paths or permissions.
 * A real WebDAV adapter must require strict HTTPS and signed root/path proof.
 * No setting in this model can authorize an unverified endpoint or mutation.
 */
internal data class FolderPairDemoConfig(
    val profileKey: String,
    val pairId: String,
    val leftLabel: String,
    val rightLabel: String,
    val direction: PairDirection,
    val enabled: Boolean
) {
    init {
        require(validProfileKey(profileKey))
        require(UUID.fromString(pairId).toString() == pairId)
        require(validLabel(leftLabel) && validLabel(rightLabel))
    }
    val identity get() = PairIdentity(pairId, "demo-local:" + pairId, "demo-remote:" + pairId)
    val policy get() = FolderPairPolicy(identity, direction, allowPreviewTrash = false)

    companion object {
        fun create(profileKey: String, leftLabel: String, rightLabel: String, direction: PairDirection) =
            FolderPairDemoConfig(profileKey, UUID.randomUUID().toString(), leftLabel.trim(), rightLabel.trim(), direction, true)

        internal fun validProfileKey(key: String) = key.length == 64 && key.all { it in '0'..'9' || it in 'a'..'f' }
        private fun validLabel(label: String) = label.length in 1..64 && label == label.trim() &&
            label.none { it.isISOControl() || it == '/' || it == '\\' }
    }
}

internal sealed interface DemoConfigRead {
    data object Missing : DemoConfigRead
    data class Saved(val config: FolderPairDemoConfig) : DemoConfigRead
    data object Unavailable : DemoConfigRead
}

/**
 * Small fixed-schema checksummed, atomically replaced records. Caller provides
 * a dedicated private noBackupFilesDir directory. At most eight profile records,
 * no automatic eviction, no shared preferences/credential copies. Conflicting
 * saves, corrupt records, symlink files or unsupported atomic moves fail closed.
 * Directory fsync/power-loss persistence is not claimed.
 */
internal class FolderPairDemoConfigStore(private val directory: File) {
    fun load(profileKey: String): DemoConfigRead = synchronized(lock) { read(profileKey) }

    fun save(config: FolderPairDemoConfig, expected: DemoConfigRead): Boolean = synchronized(lock) {
        try {
            if (expected is DemoConfigRead.Unavailable || read(config.profileKey) != expected) return false
            if (expected is DemoConfigRead.Saved && expected.config.pairId != config.pairId) return false
            val dir = directory.toPath()
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(dir)
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return false
            if (expected == DemoConfigRead.Missing) {
                val count = Files.newDirectoryStream(dir, "pair-*.cfg").use { stream ->
                    stream.count()
                }
                if (count >= MAX_PROFILES) return false
            }
            val payload = encode(config)
            val temp = Files.createTempFile(dir, ".pair-", ".tmp")
            try {
                FileOutputStream(temp.toFile()).use { fd ->
                    fd.write(payload)
                    fd.fd.sync()
                }
                Files.move(temp, file(config.profileKey).toPath(), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING)
            } finally { Files.deleteIfExists(temp) }
            read(config.profileKey) == DemoConfigRead.Saved(config)
        } catch (_: Exception) { false }
    }

    private fun file(key: String) = File(directory, "pair-" + key + ".cfg")
    private fun read(key: String): DemoConfigRead {
        if (!FolderPairDemoConfig.validProfileKey(key)) return DemoConfigRead.Unavailable
        return try {
            val dir = directory.toPath()
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) return DemoConfigRead.Missing
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return DemoConfigRead.Unavailable
            val p = file(key).toPath()
            if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) return DemoConfigRead.Missing
            if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) return DemoConfigRead.Unavailable
            val size = Files.size(p)
            if (size !in 33L..MAX_BYTES.toLong()) return DemoConfigRead.Unavailable
            val data = ByteArray(size.toInt())
            DataInputStream(Files.newInputStream(p, LinkOption.NOFOLLOW_LINKS)).use {
                it.readFully(data)
                if (it.read() != -1) return DemoConfigRead.Unavailable
            }
            val body = data.copyOfRange(0, data.size - 32)
            val digest = data.copyOfRange(data.size - 32, data.size)
            if (!MessageDigest.isEqual(digest, sha(body))) return DemoConfigRead.Unavailable
            val config = DataInputStream(ByteArrayInputStream(body)).use {
                if (it.readInt() != MAGIC || it.readInt() != VERSION) return DemoConfigRead.Unavailable
                val result = FolderPairDemoConfig(it.readUTF(), it.readUTF(), it.readUTF(), it.readUTF(),
                    PairDirection.valueOf(it.readUTF()), when (it.readUnsignedByte()) {
                        0 -> false; 1 -> true; else -> return DemoConfigRead.Unavailable
                    })
                if (it.read() != -1) return DemoConfigRead.Unavailable
                result
            }
            if (config.profileKey != key) DemoConfigRead.Unavailable else DemoConfigRead.Saved(config)
        } catch (_: Exception) { DemoConfigRead.Unavailable }
    }

    private fun encode(config: FolderPairDemoConfig): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use {
            it.writeInt(MAGIC)
            it.writeInt(VERSION)
            it.writeUTF(config.profileKey)
            it.writeUTF(config.pairId)
            it.writeUTF(config.leftLabel)
            it.writeUTF(config.rightLabel)
            it.writeUTF(config.direction.name)
            it.writeByte(if (config.enabled) 1 else 0)
        }
        val payload = out.toByteArray()
        val data = payload + sha(payload)
        require(data.size <= MAX_BYTES)
        return data
    }

    companion object {
        private val lock = Any()
        private const val MAGIC = 0x4D465044 // MFPD
        private const val VERSION = 1 // demo-only; cannot promote to live config
        private const val MAX_BYTES = 2048
        private const val MAX_PROFILES = 8
        private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
