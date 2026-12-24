package com.mounvix.app.data.source

import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.UUID

/**
 * Admission capability for an independently provisioned, exclusive app-private local
 * directory. Caller supplies trusted OS UID (Android Process.myUid()), never derived
 * from the candidate path. Java NIO does not expose descriptor fstat/linkat: exclusivity
 * of this namespace against same-UID mutation is a mandatory caller precondition.
 * Unsupported unix attributes / permissions / hard links fail closed.
 */
internal class PrivateZipRoot private constructor(
    private val directory: Path,
    private val uid: Int,
    private val identity: Identity
) {
    private data class Identity(val key: Any, val uid: Int, val mode: Int)
    private fun verifyRoot() {
        if (directory.toRealPath() != directory || identity != inspect(directory, uid, true)) {
            throw IOException("Private archive root changed")
        }
    }

    internal inner class Stage internal constructor(
        internal val channel: FileChannel,
        private val path: Path,
        private val key: Any
    ) {
        fun verify() {
            verifyRoot()
            if (inspect(path, uid, false).key != key) throw IOException("Private archive stage changed")
        }

        fun publish(name: String): Path {
            verify()
            require(name.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,100}[.]zip")))
            val target = directory.resolve(name)
            Files.createLink(target, path) // atomic no-clobber; no replacing fallback
            verify()
            if (inspect(target, uid, false).key != key) throw IOException("Private archive publication uncertain")
            return target
        }

        fun cleanup() {
            // Preserve unknown residuals. Never delete a replacement by name.
            verify()
            Files.delete(path)
        }
    }

    fun createStage(destinationName: String): Stage {
        verifyRoot()
        require(destinationName.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,100}[.]zip")))
        if (Files.exists(directory.resolve(destinationName), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Archive destination exists")
        }
        val path = directory.resolve(".mounvix-zip-" + UUID.randomUUID() + ".partial")
        val channel = FileChannel.open(path,
            setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        try {
            verifyRoot()
            val key = inspect(path, uid, false).key
            if (channel.size() != 0L) throw IOException("Archive stage not empty")
            return Stage(channel, path, key)
        } catch (e: Exception) {
            // Creation proof failed, do not unlink an unknown pathname.
            channel.close()
            throw e
        }
    }

    companion object {
        private fun inspect(path: Path, uid: Int, directory: Boolean): Identity {
            val attrs = try {
                Files.readAttributes(path, "unix:uid,mode,fileKey,isDirectory,isRegularFile", LinkOption.NOFOLLOW_LINKS)
            } catch (_: UnsupportedOperationException) {
                throw IOException("Private unix archive namespace unavailable")
            } catch (_: IllegalArgumentException) {
                throw IOException("Private unix archive namespace unavailable")
            }
            val key = attrs["fileKey"] ?: throw IOException("Private archive identity unavailable")
            val owner = attrs["uid"] as? Int ?: throw IOException("Private archive owner unavailable")
            val mode = attrs["mode"] as? Int ?: throw IOException("Private archive mode unavailable")
            if (owner != uid || (mode and 0xfff) != (if (directory) 0x1c0 else 0x180)) {
                throw IOException("Private archive owner or mode invalid")
            }
            if (attrs[if (directory) "isDirectory" else "isRegularFile"] != true) {
                throw IOException("Private archive file type invalid")
            }
            return Identity(key, owner, mode)
        }

        fun admit(independentlyProvisionedDirectory: Path, trustedProcessUid: Int): PrivateZipRoot {
            if (trustedProcessUid < 0 || !independentlyProvisionedDirectory.isAbsolute ||
                independentlyProvisionedDirectory.normalize() != independentlyProvisionedDirectory ||
                independentlyProvisionedDirectory.toRealPath() != independentlyProvisionedDirectory) {
                throw IOException("Private archive root not canonical")
            }
            val identity = inspect(independentlyProvisionedDirectory, trustedProcessUid, true)
            return PrivateZipRoot(independentlyProvisionedDirectory, trustedProcessUid, identity)
        }
    }
}
