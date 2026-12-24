package com.mounvix.app.data.folderpair

import java.io.IOException
import java.text.Normalizer
import java.util.Collections
import java.util.Locale
import java.util.UUID

/** Cancellation is cooperative. Protocol implementations must also bound/cancel their own I/O. */
fun interface InventoryCancellation {
    fun isCancelled(): Boolean
    companion object { val NONE = InventoryCancellation { false } }
}

/**
 * Read-only adapter contract. Existing StorageSource.listDir/stat/exists collapse
 * absence and errors in several implementations and are not authoritative probes.
 * A production adapter must verify the configured root identity on each operation,
 * distinguish protocol/permission/offline failures from explicit path absence, and
 * close its cursor on cancel/error. No mutation methods are exposed here.
 */
interface FolderPairInventoryEndpoint {
    val rootId: String
    fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor
    fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation
}

interface FolderPairInventoryCursor : AutoCloseable {
    /**
     * Recursive listing (including directory entries), at most maxEntries.
     * COMPLETE means the entire traversal completed without known omission; it is
     * NOT a stable filesystem snapshot or proof of missing paths.
     */
    fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage
}

enum class InventoryListingStatus { MORE, COMPLETE, INCOMPLETE }
data class InventoryListedEntry(val relativePath: String, val kind: PairEntryKind)
data class InventoryListingPage(
    val verifiedRootId: String,
    val entries: List<InventoryListedEntry>,
    val status: InventoryListingStatus
)

/**
 * Explicit path probe, never produced from a missing listing row. Missing is
 * admissible only when its endpoint independently verified the root and path
 * absence authoritatively. A provider returning null/false/403/503/timeout or an
 * incomplete listing must report Unknown unless actual absence was established.
 */
data class InventoryPathObservation(val relativePath: String, val evidence: SideEvidence)

data class InventoryLimits(
    val pageSize: Int = 200,
    val maxPagesPerEndpoint: Int = 512,
    val maxEntriesPerEndpoint: Int = 16_384,
    val maxJoinedEntries: Int = 24_576,
    val maxMetadataBytes: Long = 8L * 1024 * 1024,
    val maxDepth: Int = 32
) {
    init {
        require(pageSize in 1..FolderPairPlanner.MAX_PAGE_SIZE)
        require(maxPagesPerEndpoint in 1..2048)
        require(maxEntriesPerEndpoint in 1..16_384)
        require(maxJoinedEntries in 1..32_768)
        require(maxMetadataBytes in 1..16L * 1024 * 1024)
        require(maxDepth in 1..64)
    }
}

enum class InventoryFailure {
    CANCELLED, WRONG_ENDPOINT, UNAVAILABLE, INCOMPLETE, INVALID_PATH,
    DUPLICATE_ENTRY, PAGE_LIMIT, ENTRY_LIMIT, METADATA_LIMIT, OVERSIZED_PAGE,
    EMPTY_NONFINAL_PAGE, JOIN_LIMIT, HISTORY_CHANGED, INVALID_CURSOR, PROBE_MISMATCH
}

enum class InventoryIssue {
    PATH_ALIAS, ANCESTOR_CONFLICT, UNLISTED_PARENT, UNSUPPORTED_ENTRY,
    TOMBSTONE_REVALIDATION_REQUIRED, UNVERIFIED_PROBE, LISTING_CHANGED
}

sealed interface InventoryBuildResult {
    data class Ready(val index: FolderPairInventoryIndex) : InventoryBuildResult
    data class Blocked(val reason: InventoryFailure) : InventoryBuildResult
}

data class InventoryCandidate(
    val relativePath: String,
    val leftListedKind: PairEntryKind?,
    val rightListedKind: PairEntryKind?,
    val history: PairHistoryRecord?,
    val issues: Set<InventoryIssue>
)

/** In-memory page token only. Never persist as a provider cursor or mutation checkpoint. */
data class InventoryPageToken internal constructor(internal val owner: String, internal val offset: Int)

data class InventoryCandidatePage(
    val candidates: List<InventoryCandidate>,
    val next: InventoryPageToken?
)

sealed interface InventoryEvidenceResult {
    data class Page(val rows: List<InventoryEvidenceRow>, val next: InventoryPageToken?) : InventoryEvidenceResult
    data class Blocked(val reason: InventoryFailure) : InventoryEvidenceResult
}

data class InventoryEvidenceRow(
    val candidate: InventoryCandidate,
    /** Null for blocked/uncertain rows. Never synthesize a PairPathInput for these. */
    val input: PairPathInput?,
    val issues: Set<InventoryIssue>
)

/**
 * Fully collected, bounded candidate index. Cross-page and cross-endpoint aliases,
 * conflicting ancestors, missing directory ancestors and tombstones are checked
 * before any per-path probing. This is a preview index, not execution authority.
 */
class FolderPairInventoryIndex internal constructor(
    val identity: PairIdentity,
    val historyRevision: Long,
    candidates: List<InventoryCandidate>
) {
    private val id = UUID.randomUUID().toString()
    private val ordered = Collections.unmodifiableList(candidates.toList())
    private val byPath by lazy(LazyThreadSafetyMode.PUBLICATION) { ordered.associateBy { it.relativePath } }
    val size: Int get() = ordered.size

    fun page(token: InventoryPageToken? = null, limit: Int = FolderPairPlanner.MAX_PAGE_SIZE): InventoryCandidatePage {
        require(limit in 1..FolderPairPlanner.MAX_PAGE_SIZE)
        val offset = token?.let {
            require(it.owner == id && it.offset in 0 until ordered.size) { "stale/foreign inventory token" }
            it.offset
        } ?: 0
        val end = minOf(offset + limit, ordered.size)
        return InventoryCandidatePage(ordered.subList(offset, end).toList(),
            if (end < ordered.size) InventoryPageToken(id, end) else null)
    }

    /** Selection is local, exact and bounded; no unlisted path can be injected. */
    internal fun selected(paths: List<String>): InventoryCandidatePage {
        require(paths.size in 1..FolderPairPlanner.MAX_PAGE_SIZE && paths.distinct().size == paths.size)
        return InventoryCandidatePage(paths.map { requireNotNull(byPath[it]) { "path outside inventory" } }, null)
    }
}

object FolderPairInventory {
    /**
     * Both endpoints must complete their bounded listings before any index is
     * returned. Partial/aborted scans never yield actionable rows. No file
     * contents are read; protocol adapters are separate work.
     */
    fun build(
        identity: PairIdentity,
        left: FolderPairInventoryEndpoint,
        right: FolderPairInventoryEndpoint,
        history: FolderPairState? = null,
        limits: InventoryLimits = InventoryLimits(),
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): InventoryBuildResult {
        return try {
            checkCancelled(cancellation)
            if (history != null && history.identity != identity) throw Blocked(InventoryFailure.HISTORY_CHANGED)
            if (left.rootId != identity.leftRootId || right.rootId != identity.rightRootId)
                throw Blocked(InventoryFailure.WRONG_ENDPOINT)
            val leftEntries = scan(left, identity.leftRootId, limits, cancellation)
            val rightEntries = scan(right, identity.rightRootId, limits, cancellation)
            val joined = join(leftEntries, rightEntries, history, limits, cancellation)
            checkCancelled(cancellation)
            InventoryBuildResult.Ready(FolderPairInventoryIndex(identity, history?.revision ?: 0L, joined))
        } catch (e: Blocked) {
            InventoryBuildResult.Blocked(e.reason)
        } catch (_: IOException) {
            InventoryBuildResult.Blocked(failureAfterIo(cancellation))
        } catch (_: SecurityException) {
            InventoryBuildResult.Blocked(failureAfterIo(cancellation))
        } catch (_: RuntimeException) {
            // Provider failures are not absences; do not expose raw remote errors.
            InventoryBuildResult.Blocked(failureAfterIo(cancellation))
        }
    }

    private fun scan(
        endpoint: FolderPairInventoryEndpoint,
        expectedRoot: String,
        limits: InventoryLimits,
        cancellation: InventoryCancellation
    ): Map<String, PairEntryKind> {
        checkCancelled(cancellation)
        if (endpoint.rootId != expectedRoot) throw Blocked(InventoryFailure.WRONG_ENDPOINT)
        val result = LinkedHashMap<String, PairEntryKind>()
        var pages = 0
        var bytes = 0L
        endpoint.openInventory(cancellation).use { cursor ->
            while (true) {
                checkCancelled(cancellation)
                if (pages >= limits.maxPagesPerEndpoint) throw Blocked(InventoryFailure.PAGE_LIMIT)
                pages++
                val page = cursor.nextPage(limits.pageSize, cancellation)
                checkCancelled(cancellation)
                if (endpoint.rootId != expectedRoot || page.verifiedRootId != expectedRoot)
                    throw Blocked(InventoryFailure.WRONG_ENDPOINT)
                if (page.entries.size > limits.pageSize) throw Blocked(InventoryFailure.OVERSIZED_PAGE)
                if (page.status == InventoryListingStatus.INCOMPLETE) throw Blocked(InventoryFailure.INCOMPLETE)
                if (page.status == InventoryListingStatus.MORE && page.entries.isEmpty())
                    throw Blocked(InventoryFailure.EMPTY_NONFINAL_PAGE)
                for (entry in page.entries) {
                    checkCancelled(cancellation)
                    if (!valid(entry.relativePath, limits)) throw Blocked(InventoryFailure.INVALID_PATH)
                    if (entry.relativePath in result) throw Blocked(InventoryFailure.DUPLICATE_ENTRY)
                    if (result.size >= limits.maxEntriesPerEndpoint) throw Blocked(InventoryFailure.ENTRY_LIMIT)
                    bytes += pathBytes(entry.relativePath)
                    if (bytes > limits.maxMetadataBytes) throw Blocked(InventoryFailure.METADATA_LIMIT)
                    result[entry.relativePath] = entry.kind
                }
                if (page.status == InventoryListingStatus.COMPLETE) break
            }
        }
        checkCancelled(cancellation)
        if (endpoint.rootId != expectedRoot) throw Blocked(InventoryFailure.WRONG_ENDPOINT)
        return result
    }

    private fun join(
        left: Map<String, PairEntryKind>,
        right: Map<String, PairEntryKind>,
        history: FolderPairState?,
        limits: InventoryLimits,
        cancellation: InventoryCancellation
    ): List<InventoryCandidate> {
        // Validate history entries and cap before materializing the union.
        val paths = LinkedHashSet<String>()
        var bytes = 0L
        fun add(path: String) {
            checkCancelled(cancellation)
            if (!valid(path, limits)) throw Blocked(InventoryFailure.INVALID_PATH)
            if (path in paths) return
            if (paths.size >= limits.maxJoinedEntries) throw Blocked(InventoryFailure.JOIN_LIMIT)
            bytes += pathBytes(path)
            if (bytes > limits.maxMetadataBytes) throw Blocked(InventoryFailure.METADATA_LIMIT)
            paths.add(path)
        }
        for (path in left.keys) add(path)
        for (path in right.keys) add(path)
        for ((path, record) in history?.history.orEmpty()) {
            if (record.identity != history?.identity || record.relativePath != path)
                throw Blocked(InventoryFailure.HISTORY_CHANGED)
            add(path)
        }

        val aliases = paths.groupBy(::canonicalPath)
        val issues = HashMap<String, MutableSet<InventoryIssue>>()
        fun issue(path: String, reason: InventoryIssue) {
            issues.getOrPut(path) { linkedSetOf() }.add(reason)
        }
        for (group in aliases.values) {
            checkCancelled(cancellation)
            if (group.size > 1) for (path in group) issue(path, InventoryIssue.PATH_ALIAS)
        }
        val nonDirectories = (left.asSequence() + right.asSequence())
            .filter { it.value != PairEntryKind.DIRECTORY }.map { canonicalPath(it.key) }.toSet()
        for (path in paths) {
            checkCancelled(cancellation)
            var key = canonicalPath(path)
            while ('/' in key) {
                key = key.substringBeforeLast('/')
                if (key in nonDirectories || (aliases[key]?.size ?: 0) > 1) {
                    issue(path, InventoryIssue.ANCESTOR_CONFLICT)
                    for (ancestor in aliases[key].orEmpty()) issue(ancestor, InventoryIssue.ANCESTOR_CONFLICT)
                }
            }
        }
        // A recursive provider must enumerate directory parents on the same side.
        // Never invent an implicit parent or replace it with an ambient path.
        for (entries in listOf(left, right)) {
            for ((path, kind) in entries) {
                checkCancelled(cancellation)
                if (kind == PairEntryKind.UNSUPPORTED) issue(path, InventoryIssue.UNSUPPORTED_ENTRY)
                var parent = path.substringBeforeLast('/', "")
                while (parent.isNotEmpty()) {
                    if (entries[parent] != PairEntryKind.DIRECTORY) {
                        issue(path, InventoryIssue.UNLISTED_PARENT)
                        if (parent in entries) issue(parent, InventoryIssue.ANCESTOR_CONFLICT)
                    }
                    parent = parent.substringBeforeLast('/', "")
                }
            }
        }
        return paths.sorted().map { path ->
            checkCancelled(cancellation)
            val record = history?.history?.get(path)
            if (record is PairHistoryRecord.Tombstone) issue(path, InventoryIssue.TOMBSTONE_REVALIDATION_REQUIRED)
            InventoryCandidate(path, left[path], right[path], record,
                Collections.unmodifiableSet(LinkedHashSet(issues[path].orEmpty())))
        }
    }

    /**
     * Probe only one bounded index page. A changed listing/probe relationship,
     * wrong path/root, unavailable/partial response, cancellation or tombstone
     * cannot yield an actionable PairPathInput. Caller must reload history and
     * pass its current revision. Fresh probes still do not provide conditional
     * commit or permission to write.
     */
    fun observePage(
        index: FolderPairInventoryIndex,
        left: FolderPairInventoryEndpoint,
        right: FolderPairInventoryEndpoint,
        historyRevisionNow: Long,
        token: InventoryPageToken? = null,
        limit: Int = 100,
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): InventoryEvidenceResult =
        observe(index, left, right, historyRevisionNow, cancellation) { index.page(token, limit) }

    /** Re-probe reviewed paths only, after building a fresh complete cross-page index. */
    fun observePaths(
        index: FolderPairInventoryIndex,
        left: FolderPairInventoryEndpoint,
        right: FolderPairInventoryEndpoint,
        historyRevisionNow: Long,
        paths: List<String>,
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): InventoryEvidenceResult =
        observe(index, left, right, historyRevisionNow, cancellation) { index.selected(paths) }

    private fun observe(
        index: FolderPairInventoryIndex,
        left: FolderPairInventoryEndpoint,
        right: FolderPairInventoryEndpoint,
        historyRevisionNow: Long,
        cancellation: InventoryCancellation,
        select: () -> InventoryCandidatePage
    ): InventoryEvidenceResult {
        return try {
            checkCancelled(cancellation)
            if (historyRevisionNow != index.historyRevision) throw Blocked(InventoryFailure.HISTORY_CHANGED)
            if (left.rootId != index.identity.leftRootId || right.rootId != index.identity.rightRootId)
                throw Blocked(InventoryFailure.WRONG_ENDPOINT)
            val page = try { select() }
            catch (_: IllegalArgumentException) { throw Blocked(InventoryFailure.INVALID_CURSOR) }
            val rows = page.candidates.map { candidate ->
                checkCancelled(cancellation)
                if (candidate.issues.isNotEmpty()) {
                    InventoryEvidenceRow(candidate, null, candidate.issues)
                } else {
                    val l = probe(left, index.identity.leftRootId, candidate.relativePath, cancellation)
                    val r = probe(right, index.identity.rightRootId, candidate.relativePath, cancellation)
                    val observed = linkedSetOf<InventoryIssue>()
                    fun check(evidence: SideEvidence, listed: PairEntryKind?) {
                        if (evidence.quality != EvidenceQuality.VERIFIED || evidence.observation == PathObservation.Unknown) {
                            observed.add(InventoryIssue.UNVERIFIED_PROBE)
                        } else {
                            val actual = (evidence.observation as? PathObservation.Present)?.kind
                            if (actual != listed) observed.add(InventoryIssue.LISTING_CHANGED)
                            if (actual == PairEntryKind.UNSUPPORTED) observed.add(InventoryIssue.UNSUPPORTED_ENTRY)
                        }
                    }
                    check(l, candidate.leftListedKind)
                    check(r, candidate.rightListedKind)
                    val input = if (observed.isEmpty()) PairPathInput(candidate.relativePath, l, r,
                        (candidate.history as? PairHistoryRecord.Common)?.receipt) else null
                    InventoryEvidenceRow(candidate, input, Collections.unmodifiableSet(observed))
                }
            }
            checkCancelled(cancellation)
            if (left.rootId != index.identity.leftRootId || right.rootId != index.identity.rightRootId)
                throw Blocked(InventoryFailure.WRONG_ENDPOINT)
            InventoryEvidenceResult.Page(rows, page.next)
        } catch (e: Blocked) {
            InventoryEvidenceResult.Blocked(e.reason)
        } catch (_: IOException) {
            InventoryEvidenceResult.Blocked(failureAfterIo(cancellation))
        } catch (_: RuntimeException) {
            InventoryEvidenceResult.Blocked(failureAfterIo(cancellation))
        }
    }

    private fun probe(
        endpoint: FolderPairInventoryEndpoint,
        expectedRoot: String,
        path: String,
        cancellation: InventoryCancellation
    ): SideEvidence {
        checkCancelled(cancellation)
        if (endpoint.rootId != expectedRoot) throw Blocked(InventoryFailure.WRONG_ENDPOINT)
        val result = try { endpoint.observe(path, cancellation) }
        catch (_: IOException) { null }
        catch (_: SecurityException) { null }
        checkCancelled(cancellation)
        if (endpoint.rootId != expectedRoot) throw Blocked(InventoryFailure.WRONG_ENDPOINT)
        if (result == null) return SideEvidence(expectedRoot, EvidenceQuality.UNAVAILABLE, PathObservation.Unknown)
        if (result.relativePath != path) throw Blocked(InventoryFailure.PROBE_MISMATCH)
        if (result.evidence.rootId != expectedRoot) throw Blocked(InventoryFailure.WRONG_ENDPOINT)
        return if (result.evidence.quality == EvidenceQuality.VERIFIED) result.evidence
            else SideEvidence(expectedRoot, result.evidence.quality, PathObservation.Unknown)
    }

    private fun valid(path: String, limits: InventoryLimits) =
        FolderPairPlanner.isRelativePath(path) && path.count { it == '/' } < limits.maxDepth && validUnicode(path)

    private fun validUnicode(path: String): Boolean {
        var i = 0
        while (i < path.length) {
            val c = path[i++]
            if (c.isHighSurrogate()) {
                if (i >= path.length || !path[i++].isLowSurrogate()) return false
            } else if (c.isLowSurrogate()) return false
        }
        return true
    }

    private fun failureAfterIo(cancellation: InventoryCancellation) =
        if (cancellation.isCancelled()) InventoryFailure.CANCELLED else InventoryFailure.UNAVAILABLE

    private fun pathBytes(path: String): Long = path.toByteArray(Charsets.UTF_8).size.toLong()
    private fun checkCancelled(cancellation: InventoryCancellation) {
        if (cancellation.isCancelled()) throw Blocked(InventoryFailure.CANCELLED)
    }
    private class Blocked(val reason: InventoryFailure) : RuntimeException()
}

private fun canonicalPath(path: String) = Normalizer.normalize(
    Normalizer.normalize(path, Normalizer.Form.NFC).lowercase(Locale.ROOT), Normalizer.Form.NFC)
