package com.mounvix.app.data.folderpair

import java.io.IOException
import java.security.MessageDigest
import java.text.Normalizer
import java.util.ArrayDeque
import java.util.Locale

/**
 * Only the platform ExternalStorageProvider ID scheme is supported here.
 * No cloud documents, generic content URIs, ambient filesystem paths or
 * provider-returned arbitrary child URIs. IDs are checked against the exact
 * parent/name relation; any alias, skipped row or unexpected ID blocks scan.
 */
internal data class SafTreeBinding(val authority: String, val rootDocumentId: String) {
    init {
        require(authority == LOCAL_AUTHORITY)
        require(rootDocumentId.length in 2..1024)
        val volume = rootDocumentId.substringBefore(':')
        require(volume.matches(Regex("[A-Za-z0-9_-]{1,64}")) && ':' in rootDocumentId)
        val relative = rootDocumentId.substringAfter(':')
        require(relative.isEmpty() || FolderPairPlanner.isRelativePath(relative) &&
            relative.split('/').all(::validLeaf))
    }
    val rootId: String = "saf:" + MessageDigest.getInstance("SHA-256")
        .digest((authority + "\n" + rootDocumentId).toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    fun childId(parentId: String, name: String): String {
        if (!validLeaf(name) || !contains(parentId)) throw SafUnavailable()
        val id = parentId + (if (parentId.endsWith(':')) "" else "/") + name
        if (id.length > 2048) throw SafUnavailable()
        return id
    }

    fun contains(id: String): Boolean {
        val prefix = rootDocumentId + if (rootDocumentId.endsWith(':')) "" else "/"
        if (id == rootDocumentId) return true
        if (!id.startsWith(prefix) || id.length > 2048) return false
        val relative = id.removePrefix(prefix)
        return FolderPairPlanner.isRelativePath(relative) && relative.split('/').all(::validLeaf)
    }

    companion object {
        const val LOCAL_AUTHORITY = "com.android.externalstorage.documents"
        fun validLeaf(name: String): Boolean = '/' !in name && FolderPairPlanner.isRelativePath(name) &&
            Charsets.UTF_8.newEncoder().canEncode(name)
        fun pathKey(path: String): String = Normalizer.normalize(
            Normalizer.normalize(path, Normalizer.Form.NFC).lowercase(Locale.ROOT), Normalizer.Form.NFC)
    }
}

internal data class SafDocumentRow(
    val documentId: String,
    val displayName: String,
    val kind: PairEntryKind,
    val sizeBytes: Long?,
    val modifiedMs: Long?,
    /** False for partial/virtual/unrecognized or otherwise unsupported metadata. */
    val usable: Boolean = true
)

internal interface SafChildRows : AutoCloseable {
    /** null means EOF only; errors must throw. complete must be checked at EOF. */
    fun next(): SafDocumentRow?
    fun complete(): Boolean
}

/** All methods are read-only and must preserve grant/identity/cancellation.
 * Null direct query or false missing proof means unavailable, never absence.
 */
internal interface SafReadOnlyTree {
    val binding: SafTreeBinding
    fun hasReadGrant(): Boolean
    fun document(id: String, cancellation: InventoryCancellation): SafDocumentRow?
    fun children(id: String, cancellation: InventoryCancellation): SafChildRows
    // A provider with authoritative exact-path proof may implement this.
    // Generic Android SAF has no such primitive; its bridge always returns false.
    fun verifyMissingChild(parentId: String, name: String, cancellation: InventoryCancellation): Boolean = false
}

internal data class SafInventoryLimits(
    val maxDirectoryRows: Int = 512,
    val maxRows: Int = 4096,
    val maxDirectoryQueries: Int = 2048,
    val maxMetadataChars: Long = 2L * 1024 * 1024,
    val maxDepth: Int = 32
) {
    init {
        require(maxDirectoryRows in 1..2048 && maxRows in 1..16_384)
        require(maxDirectoryQueries in 1..4096 && maxMetadataChars in 1..8L*1024*1024 && maxDepth in 1..64)
    }
}
internal class SafUnavailable : IOException("SAF inventory unavailable")

/**
 * Independent bounded read-only local endpoint. Traversal is paged DFS: one
 * directory cursor at a time, bounded retained ancestor frames and globally
 * checked URI/ID aliases. Direct path evidence re-resolves from granted root
 * rather than trusting an earlier inventory. Metadata is never content proof.
 */
internal class SafFolderPairEndpoint(
    private val reader: SafReadOnlyTree,
    private val limits: SafInventoryLimits = SafInventoryLimits()
) : FolderPairInventoryEndpoint {
    private val binding = reader.binding
    override val rootId: String = binding.rootId

    private class Budget {
        var rows = 0
        var dirs = 0
        var chars = 0L
    }

    private fun check(cancellation: InventoryCancellation) {
        if (cancellation.isCancelled() || Thread.currentThread().isInterrupted ||
            reader.binding != binding || !reader.hasReadGrant()) throw SafUnavailable()
    }

    private fun root(cancellation: InventoryCancellation): SafDocumentRow {
        check(cancellation)
        val row = reader.document(binding.rootDocumentId, cancellation) ?: throw SafUnavailable()
        check(cancellation)
        if (row.documentId != binding.rootDocumentId || row.kind != PairEntryKind.DIRECTORY || !row.usable)
            throw SafUnavailable()
        return row
    }

    private fun validate(parent: String, row: SafDocumentRow) {
        if (!row.usable || !SafTreeBinding.validLeaf(row.displayName) ||
            row.documentId != binding.childId(parent, row.displayName) ||
            row.kind !in setOf(PairEntryKind.FILE, PairEntryKind.DIRECTORY) ||
            row.sizeBytes?.let { it < 0 } == true || row.modifiedMs?.let { it < 0 } == true)
            throw SafUnavailable()
    }

    private fun readDirectory(parent: String, budget: Budget, cancellation: InventoryCancellation): List<SafDocumentRow> {
        root(cancellation)
        if (++budget.dirs > limits.maxDirectoryQueries || !binding.contains(parent)) throw SafUnavailable()
        val result = ArrayList<SafDocumentRow>()
        val keys = HashSet<String>()
        reader.children(parent, cancellation).use { rows ->
            while (true) {
                check(cancellation)
                val row = rows.next() ?: break
                validate(parent, row)
                if (result.size >= limits.maxDirectoryRows || ++budget.rows > limits.maxRows ||
                    !keys.add(SafTreeBinding.pathKey(row.displayName))) throw SafUnavailable()
                val cost = row.documentId.length.toLong() + row.displayName.length + 64
                if (cost > limits.maxMetadataChars - budget.chars) throw SafUnavailable()
                budget.chars += cost
                result.add(row)
            }
            if (!rows.complete()) throw SafUnavailable()
        }
        check(cancellation)
        return result.sortedBy { it.displayName }
    }

    private fun direct(row: SafDocumentRow, cancellation: InventoryCancellation): SafDocumentRow {
        check(cancellation)
        val fresh = reader.document(row.documentId, cancellation) ?: throw SafUnavailable()
        check(cancellation)
        if (fresh != row || !fresh.usable) throw SafUnavailable()
        return fresh
    }

    override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
        val initialRoot = root(cancellation)
        return Traversal(initialRoot)
    }

    private data class Frame(val parentPath: String, val rows: Iterator<SafDocumentRow>)
    private inner class Traversal(private val initialRoot: SafDocumentRow) : FolderPairInventoryCursor {
        private val dirs = ArrayDeque<Frame>()
        private val seenIds = HashSet<String>().apply { add(binding.rootDocumentId) }
        private val seenKeys = HashSet<String>()
        private val budget = Budget()
        private var started = false
        private var finished = false
        private var failed = false
        private var closed = false

        override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
            require(maxEntries in 1..FolderPairPlanner.MAX_PAGE_SIZE)
            if (closed || failed || finished) return InventoryListingPage(rootId, emptyList(), InventoryListingStatus.INCOMPLETE)
            return try {
                check(cancellation)
                if (!started) {
                    dirs.addLast(Frame("", readDirectory(binding.rootDocumentId, budget, cancellation).iterator()))
                    started = true
                }
                val entries = ArrayList<InventoryListedEntry>(maxEntries)
                while (entries.size < maxEntries && dirs.isNotEmpty()) {
                    check(cancellation)
                    val frame = dirs.peekLast()
                    if (!frame.rows.hasNext()) { dirs.removeLast(); continue }
                    val row = frame.rows.next()
                    val path = if (frame.parentPath.isEmpty()) row.displayName else frame.parentPath + "/" + row.displayName
                    if (!FolderPairPlanner.isRelativePath(path) || path.count { it == '/' } + 1 > limits.maxDepth ||
                        !seenIds.add(row.documentId) || !seenKeys.add(SafTreeBinding.pathKey(path))) throw SafUnavailable()
                    entries.add(InventoryListedEntry(path, row.kind))
                    if (row.kind == PairEntryKind.DIRECTORY) {
                        direct(row, cancellation)
                        dirs.addLast(Frame(path, readDirectory(row.documentId, budget, cancellation).iterator()))
                    }
                }
                while (dirs.isNotEmpty() && !dirs.peekLast().rows.hasNext()) dirs.removeLast()
                if (dirs.isEmpty()) { if (root(cancellation) != initialRoot) throw SafUnavailable(); finished = true }
                InventoryListingPage(rootId, entries,
                    if (finished) InventoryListingStatus.COMPLETE else InventoryListingStatus.MORE)
            } catch (_: IOException) { incomplete() }
              catch (_: RuntimeException) { incomplete() }
        }

        private fun incomplete(): InventoryListingPage {
            failed = true
            dirs.clear()
            return InventoryListingPage(rootId, emptyList(), InventoryListingStatus.INCOMPLETE)
        }

        override fun close() { closed = true; dirs.clear(); seenIds.clear(); seenKeys.clear() }
    }

    override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
        fun unknown() = InventoryPathObservation(relativePath,
            SideEvidence(rootId, EvidenceQuality.UNAVAILABLE, PathObservation.Unknown))
        if (!FolderPairPlanner.isRelativePath(relativePath) || relativePath.count { it == '/' }+1 > limits.maxDepth) return unknown()
        return try {
            val parts = relativePath.split('/')
            if (!parts.all { SafTreeBinding.validLeaf(it) }) return unknown()
            val budget = Budget()
            val initialRoot = root(cancellation)
            var parent = initialRoot
            for ((i, part) in parts.withIndex()) {
                if (parent.kind != PairEntryKind.DIRECTORY) return unknown()
                val rows = readDirectory(parent.documentId, budget, cancellation)
                val key = SafTreeBinding.pathKey(part)
                val match = rows.singleOrNull { SafTreeBinding.pathKey(it.displayName) == key }
                if (match == null) {
                    // Independent provider-specific absence proof, never the
                    // missing row itself. Generic SAF always rejects this.
                    if (i != parts.lastIndex || !reader.verifyMissingChild(parent.documentId, part, cancellation))
                        return unknown()
                    direct(parent, cancellation)
                    if (root(cancellation) != initialRoot) return unknown()
                    return InventoryPathObservation(relativePath,
                        SideEvidence(rootId, EvidenceQuality.VERIFIED, PathObservation.Missing))
                }
                if (match.displayName != part) return unknown() // case/NFC alias
                direct(parent, cancellation)
                val fresh = direct(match, cancellation)
                if (i == parts.lastIndex) {
                    val version = if (fresh.kind == PairEntryKind.FILE) {
                        val size = fresh.sizeBytes ?: return unknown()
                        FileVersion(size, fresh.modifiedMs, timestampPrecisionMs = 2000)
                    } else null
                    if (root(cancellation) != initialRoot) return unknown()
                    return InventoryPathObservation(relativePath, SideEvidence(rootId, EvidenceQuality.VERIFIED,
                        PathObservation.Present(fresh.kind, version)))
                }
                parent = fresh
            }
            unknown()
        } catch (_: IOException) { unknown() }
          catch (_: RuntimeException) { unknown() }
    }
}
