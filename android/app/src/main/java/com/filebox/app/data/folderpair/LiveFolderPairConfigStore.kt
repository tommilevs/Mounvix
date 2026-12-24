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

internal sealed interface LiveConfigRead {
    data object Missing : LiveConfigRead
    data class Saved(val config: LiveFolderPairConfig) : LiveConfigRead
    data object Unavailable : LiveConfigRead
}

/**
 * Distinct live-enrollment metadata, in caller's private noBackup directory.
 * No demo promotion, credentials, permission acquisition or enable flag.
 * Bounded, checksummed, CAS and atomic replacement; corrupted data retained.
 * Replacing root/tree/pin requires explicit enrollment replacement, new pair
 * ID, and hence a fresh history identity. Directory fsync isn't claimed.
 */
internal class LiveFolderPairConfigStore(private val directory: File) {
    fun load(key: String): LiveConfigRead = synchronized(lock) { read(key) }

    fun save(config: LiveFolderPairConfig, profile: LiveProfileIdentity, expected: LiveConfigRead,
             replaceEnrollment: Boolean = false): Boolean = synchronized(lock) {
        try {
            if (!config.matchesProfile(profile) || expected is LiveConfigRead.Unavailable ||
                read(config.profileKey) != expected) return false
            if (expected is LiveConfigRead.Saved) {
                val old = expected.config
                val sameEnrollment = old.safTreeUri == config.safTreeUri && old.remoteRootUri == config.remoteRootUri &&
                    old.remoteRootId == config.remoteRootId && old.publicPinBase64 == config.publicPinBase64
                if ((!sameEnrollment || old.pairId != config.pairId) &&
                    (!replaceEnrollment || old.pairId == config.pairId)) return false
            }
            val dir = directory.toPath()
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) Files.createDirectories(dir)
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return false
            if (expected == LiveConfigRead.Missing && Files.newDirectoryStream(dir, "live-*.cfg").use { it.count() } >= MAX_PROFILES)
                return false
            val data = encode(config)
            val temp = Files.createTempFile(dir, ".live-", ".tmp")
            try {
                FileOutputStream(temp.toFile()).use { fd -> fd.write(data); fd.fd.sync() }
                Files.move(temp, file(config.profileKey).toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } finally { Files.deleteIfExists(temp) }
            read(config.profileKey) == LiveConfigRead.Saved(config)
        } catch (_: Exception) { false }
    }

    /**
     * Explicit opt-out for this exact saved enrollment only. No credential, SAF grant,
     * history, scheduled work or user file is touched. Missing/unavailable/stale
     * state is not permission to remove anything. A future old worker must see a
     * missing config and fail closed; this does not register or cancel work.
     */
    fun forget(profile: LiveProfileIdentity, expected: LiveConfigRead,
               explicitConfirmation: Boolean): Boolean = synchronized(lock) {
        try {
            val old = (expected as? LiveConfigRead.Saved)?.config ?: return false
            if (!explicitConfirmation || !old.matchesProfile(profile) || read(profile.key) != expected)
                return false
            // read() has validated a regular, bounded private record for this profile.
            Files.delete(file(profile.key).toPath())
            read(profile.key) == LiveConfigRead.Missing
        } catch (_: Exception) { false }
    }

    private fun file(key: String) = File(directory, "live-" + key + ".cfg")
    private fun read(key: String): LiveConfigRead {
        if (!FolderPairDemoConfig.validProfileKey(key)) return LiveConfigRead.Unavailable
        return try {
            val dir = directory.toPath()
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) return LiveConfigRead.Missing
            if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return LiveConfigRead.Unavailable
            val p = file(key).toPath()
            if (!Files.exists(p, LinkOption.NOFOLLOW_LINKS)) return LiveConfigRead.Missing
            if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) return LiveConfigRead.Unavailable
            val size = Files.size(p)
            if (size !in 33L..MAX_BYTES.toLong()) return LiveConfigRead.Unavailable
            val data = ByteArray(size.toInt())
            DataInputStream(Files.newInputStream(p, LinkOption.NOFOLLOW_LINKS)).use {
                it.readFully(data)
                if (it.read() != -1) return LiveConfigRead.Unavailable
            }
            val payload = data.copyOfRange(0, data.size - 32)
            val digest = data.copyOfRange(data.size - 32, data.size)
            if (!MessageDigest.isEqual(digest, sha(payload))) return LiveConfigRead.Unavailable
            val config = DataInputStream(ByteArrayInputStream(payload)).use {
                if (it.readInt() != MAGIC || it.readInt() != VERSION) return LiveConfigRead.Unavailable
                val c = LiveFolderPairConfig(it.readUTF(), it.readUTF(), it.readUTF(), it.readUTF(), it.readUTF(),
                    it.readUTF(), PairDirection.valueOf(it.readUTF()))
                if (it.read() != -1) return LiveConfigRead.Unavailable
                c
            }
            if (config.profileKey != key) LiveConfigRead.Unavailable else LiveConfigRead.Saved(config)
        } catch (_: Exception) { LiveConfigRead.Unavailable }
    }

    private fun encode(config: LiveFolderPairConfig): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use {
            it.writeInt(MAGIC)
            it.writeInt(VERSION)
            it.writeUTF(config.profileKey)
            it.writeUTF(config.pairId)
            it.writeUTF(config.safTreeUri)
            it.writeUTF(config.remoteRootUri)
            it.writeUTF(config.remoteRootId)
            it.writeUTF(config.publicPinBase64)
            it.writeUTF(config.direction.name)
        }
        val payload = out.toByteArray()
        val data = payload + sha(payload)
        require(data.size <= MAX_BYTES)
        return data
    }

    companion object {
        private val lock = Any()
        private const val MAGIC = 0x4D46504C // MFPL, not demo config
        private const val VERSION = 1
        private const val MAX_BYTES = 16 * 1024
        private const val MAX_PROFILES = 8
        private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
