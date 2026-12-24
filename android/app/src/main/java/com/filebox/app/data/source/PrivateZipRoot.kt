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
 * Independently provisioned exclusive app-private local directory authority.
 * The issuer must supply the already-known canonical path, OS UID and device/inode,
 * not infer them from an untrusted candidate path. No production issuer is wired.
 * Java NIO does not expose descriptor fstat/linkat: exclusivity against same-UID
 * mutation is mandatory. Unsupported Unix attributes/permissions/links fail closed.
 */
internal class PrivateZipRoot private constructor(
    private val anchor: Anchor,
    private val identity: Identity
) {
    internal data class Anchor(
        val canonicalPath: Path,
        val trustedProcessUid: Int,
        val expectedDevice: Long,
        val expectedInode: Long
    )
    internal enum class Durability { PARENT_SYNC_REPORTED, PARENT_SYNC_UNCONFIRMED }
    internal data class Publication(val path: Path, val durability: Durability)

    private data class Identity(
        val key: Any, val uid: Int, val mode: Int, val device: Long, val inode: Long, val links: Long
    ) {
        fun sameObject(other: Identity): Boolean = key == other.key && uid == other.uid &&
            mode == other.mode && device == other.device && inode == other.inode
    }
    private enum class PublicationState { STAGED, LINK_ATTEMPTED, LINK_CONFIRMED, STAGE_ALIAS_REMOVED }
    private val directory get() = anchor.canonicalPath
    private val uid get() = anchor.trustedProcessUid
    private fun verifyRoot() {
        if (directory.toRealPath() != directory || !identity.sameObject(inspect(directory, uid, true))) {
            throw IOException("Private archive root changed")
        }
    }

    internal interface Stage {
        val channel: FileChannel
        fun verify()
        fun publish(name: String): Publication
        fun cleanup()
    }

    private inner class StageImpl(
        override val channel: FileChannel,
        private val path: Path,
        private val initial: Identity
    ) : Stage {
        private var state = PublicationState.STAGED

        private fun verifyAlias(alias: Path, expectedLinks: Long) {
            val current = inspect(alias, uid, false)
            if (!initial.sameObject(current) || current.links != expectedLinks) {
                throw IOException("Private archive alias or link count changed")
            }
        }

        override fun verify() {
            if (state != PublicationState.STAGED) throw IOException("Archive publication already attempted")
            verifyRoot()
            verifyAlias(path, 1)
        }

        override fun publish(name: String): Publication {
            verify()
            require(validDestination(name))
            val target = directory.resolve(name)
            // Any exception once link is attempted leaves both aliases untouched
            // unless every post-link proof has succeeded. Never unlink a residual
            // solely because its stage key is still known.
            state = PublicationState.LINK_ATTEMPTED
            Files.createLink(target, path) // atomic no-clobber; no replacing fallback
            verifyRoot()
            verifyAlias(path, 2)
            verifyAlias(target, 2)
            state = PublicationState.LINK_CONFIRMED
            verifyRoot()
            verifyAlias(path, 2)
            verifyAlias(target, 2)
            Files.delete(path)
            state = PublicationState.STAGE_ALIAS_REMOVED
            verifyRoot()
            verifyAlias(target, 1)
            // Directory sync is an explicit distinct outcome, not assumed from
            // successful namespace publication or prior file channel force.
            val durability = try {
                FileChannel.open(directory, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { it.force(true) }
                Durability.PARENT_SYNC_REPORTED
            } catch (_: IOException) {
                Durability.PARENT_SYNC_UNCONFIRMED
            } catch (_: UnsupportedOperationException) {
                Durability.PARENT_SYNC_UNCONFIRMED
            } catch (_: SecurityException) {
                Durability.PARENT_SYNC_UNCONFIRMED
            } catch (_: IllegalArgumentException) {
                Durability.PARENT_SYNC_UNCONFIRMED
            }
            verifyRoot()
            verifyAlias(target, 1)
            return Publication(target, durability)
        }

        override fun cleanup() {
            // Publication uncertainty, even when stage still matches, is not
            // ordinary pre-link failure. Preserve both residuals for inspection.
            if (state != PublicationState.STAGED) return
            verify()
            Files.delete(path)
        }
    }

    fun createStage(destinationName: String): Stage {
        verifyRoot()
        require(validDestination(destinationName))
        if (Files.exists(directory.resolve(destinationName), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("Archive destination exists")
        }
        val path = directory.resolve(".mounvix-zip-" + UUID.randomUUID() + ".partial")
        val channel = FileChannel.open(path,
            setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        try {
            verifyRoot()
            val found = inspect(path, uid, false)
            if (found.links != 1L || channel.size() != 0L) throw IOException("Archive stage proof invalid")
            return StageImpl(channel, path, found)
        } catch (e: Exception) {
            // Creation proof failed, do not unlink an unknown pathname.
            channel.close()
            throw e
        }
    }

    companion object {
        private fun validDestination(name: String): Boolean =
            name.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,100}[.]zip"))

        private fun inspect(path: Path, uid: Int, directory: Boolean): Identity {
            val attrs = try {
                Files.readAttributes(path, "unix:uid,mode,dev,ino,nlink,fileKey,isDirectory,isRegularFile", LinkOption.NOFOLLOW_LINKS)
            } catch (_: UnsupportedOperationException) {
                throw IOException("Private unix archive namespace unavailable")
            } catch (_: IllegalArgumentException) {
                throw IOException("Private unix archive namespace unavailable")
            }
            val key = attrs["fileKey"] ?: throw IOException("Private archive identity unavailable")
            val owner = attrs["uid"] as? Int ?: throw IOException("Private archive owner unavailable")
            val mode = attrs["mode"] as? Int ?: throw IOException("Private archive mode unavailable")
            val device = (attrs["dev"] as? Number)?.toLong() ?: throw IOException("Private archive device unavailable")
            val inode = (attrs["ino"] as? Number)?.toLong() ?: throw IOException("Private archive inode unavailable")
            val links = (attrs["nlink"] as? Number)?.toLong() ?: throw IOException("Private archive link count unavailable")
            if (owner != uid || (mode and 0xfff) != (if (directory) 0x1c0 else 0x180) ||
                device < 0 || inode <= 0 || links <= 0) {
                throw IOException("Private archive owner, mode or identity invalid")
            }
            if (attrs[if (directory) "isDirectory" else "isRegularFile"] != true) {
                throw IOException("Private archive file type invalid")
            }
            return Identity(key, owner, mode, device, inode, links)
        }

        fun admit(anchor: Anchor): PrivateZipRoot {
            val path = anchor.canonicalPath
            if (anchor.trustedProcessUid < 0 || anchor.expectedDevice < 0 || anchor.expectedInode <= 0 ||
                !path.isAbsolute || path.normalize() != path || path.toRealPath() != path) {
                throw IOException("Private archive root anchor invalid")
            }
            val found = inspect(path, anchor.trustedProcessUid, true)
            if (found.device != anchor.expectedDevice || found.inode != anchor.expectedInode) {
                throw IOException("Private archive root anchor mismatch")
            }
            return PrivateZipRoot(anchor, found)
        }
    }
}
