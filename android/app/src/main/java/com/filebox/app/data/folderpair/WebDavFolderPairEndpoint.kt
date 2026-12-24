package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI

/**
 * No credentials or write method here. The eventual authenticated profile
 * transport must enforce TLS, timeout/cancellation, never follow redirects,
 * and bound decoded response streams. The caller must independently verify
 * the configured root binding (including storage identity, not merely a URL).
 */
fun interface WebDavPropfindTransport {
    @Throws(IOException::class)
    fun propfind(request: WebDavPropfindRequest, cancellation: InventoryCancellation): WebDavPropfindResponse
}

data class WebDavPropfindRequest internal constructor(
    val uri: URI,
    val depth: Int,
    val xmlBody: String,
    val timeoutMs: Int,
    val maxResponseBytes: Int
)

/**
 * Explicit transport evidence is required. verifiedRootId means the authenticated
 * configured root was verified for this response, not a string copied from a
 * profile. authoritativeNotFound may be true only for a path-level HTTP 404 in
 * that root, not proxy/auth/unmounted failure disguised as absence.
 * completeDepthListing confirms a complete Depth:1 body with no provider-specific
 * paging/truncation. Generic WebDAV without these capabilities fails closed.
 * declaredDecodedBytes is the decoded body length if known (otherwise null).
 * close() must close the body and underlying response.
 */
interface WebDavPropfindResponse : AutoCloseable {
    val effectiveUri: URI
    val redirected: Boolean
    val statusCode: Int
    val verifiedRootId: String?
    val authoritativeNotFound: Boolean
    val completeDepthListing: Boolean
    val declaredDecodedBytes: Long?
    val body: InputStream?
}

data class WebDavInventoryLimits(
    val maxResponseBytes: Int = 1024 * 1024,
    val maxDirectoryEntries: Int = 512,
    val maxRequestsPerTraversal: Int = 2048,
    val maxTotalResponseBytes: Long = 64L * 1024 * 1024,
    val maxBufferedEntries: Int = 4096,
    val maxBufferedPathBytes: Long = 4L * 1024 * 1024,
    val maxDepth: Int = 32,
    val timeoutMs: Int = 15_000
) {
    init {
        require(maxResponseBytes in 128..4 * 1024 * 1024)
        require(maxDirectoryEntries in 1..2048)
        require(maxRequestsPerTraversal in 3..4096)
        require(maxTotalResponseBytes in 128..128L * 1024 * 1024)
        require(maxBufferedEntries in 1..16_384)
        require(maxBufferedPathBytes in 1..16L * 1024 * 1024)
        require(maxDepth in 1..64)
        require(timeoutMs in 100..60_000)
    }
}

/**
 * Independent WebDAV read-only FolderPair endpoint. Depth:1 WebDAV has no
 * standard server pagination; a bounded complete directory response is required,
 * otherwise the entire inventory is INCOMPLETE. The DFS cursor emits bounded
 * client pages and never follows hrefs outside the configured root.
 */
class WebDavFolderPairEndpoint(
    override val rootId: String,
    baseUri: URI,
    private val transport: WebDavPropfindTransport,
    private val limits: WebDavInventoryLimits = WebDavInventoryLimits(),
    allowCleartext: Boolean = false
) : FolderPairInventoryEndpoint {
    private val binding = DavRootBinding(baseUri, allowCleartext)

    init { require(rootId.isNotBlank() && rootId.length <= 512) }

    override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
        davCheckCancellation(cancellation)
        return Cursor()
    }

    override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
        fun unknown() = InventoryPathObservation(relativePath,
            SideEvidence(rootId, EvidenceQuality.UNAVAILABLE, PathObservation.Unknown))
        if (!binding.validRelative(relativePath) || depth(relativePath) > limits.maxDepth) return unknown()
        return try {
            val budget = Budget()
            verifyRoot(budget, cancellation)
            when (val result = fetch(binding.request(relativePath, false), 0, budget, cancellation)) {
                DavResult.Missing -> {
                    verifyRoot(budget, cancellation)
                    InventoryPathObservation(relativePath,
                        SideEvidence(rootId, EvidenceQuality.VERIFIED, PathObservation.Missing))
                }
                is DavResult.Entries -> {
                    val entry = result.entries.singleOrNull() ?: throw DavUnavailable()
                    if (entry.relativePath != relativePath) throw DavUnavailable()
                    verifyRoot(budget, cancellation)
                    InventoryPathObservation(relativePath,
                        SideEvidence(rootId, EvidenceQuality.VERIFIED, entry.present))
                }
            }
        } catch (_: IOException) { unknown() }
        catch (_: RuntimeException) { unknown() }
    }

    private inner class Budget {
        var requests = 0
        var bytes = 0L
        fun admit() {
            if (requests >= limits.maxRequestsPerTraversal) throw DavUnavailable()
            requests++
        }
        fun remaining(): Int =
            minOf(limits.maxResponseBytes.toLong(), limits.maxTotalResponseBytes - bytes).toInt().coerceAtLeast(0)
        fun received(n: Int) {
            if (n.toLong() > limits.maxTotalResponseBytes - bytes) throw DavUnavailable()
            bytes += n
        }
    }

    private fun fetch(uri: URI, depth: Int, budget: Budget, cancellation: InventoryCancellation): DavResult {
        davCheckCancellation(cancellation)
        budget.admit()
        val cap = budget.remaining()
        if (cap <= 0) throw DavUnavailable()
        val request = WebDavPropfindRequest(uri, depth, PROPFIND_BODY, limits.timeoutMs, cap)
        transport.propfind(request, cancellation).use { response ->
            davCheckCancellation(cancellation)
            if (response.redirected || response.effectiveUri != uri || response.verifiedRootId != rootId)
                throw DavUnavailable()
            if (response.statusCode == 404 && depth == 0 && response.authoritativeNotFound) return DavResult.Missing
            if (response.statusCode != 207 || depth == 1 && !response.completeDepthListing) throw DavUnavailable()
            val declared = response.declaredDecodedBytes
            if (declared != null && declared !in 0L..cap.toLong()) throw DavUnavailable()
            val bytes = boundedBody(response.body ?: throw DavUnavailable(), cap, cancellation)
            if (declared != null && declared != bytes.size.toLong()) throw DavUnavailable()
            budget.received(bytes.size)
            val entries = parseDavMultistatus(bytes, binding, if (depth == 0) 1 else limits.maxDirectoryEntries + 1,
                cancellation)
            davCheckCancellation(cancellation)
            return DavResult.Entries(entries)
        }
    }

    private fun verifyRoot(budget: Budget, cancellation: InventoryCancellation) {
        val result = fetch(binding.request("", true), 0, budget, cancellation) as? DavResult.Entries
            ?: throw DavUnavailable()
        val entry = result.entries.singleOrNull() ?: throw DavUnavailable()
        if (entry.relativePath.isNotEmpty() || entry.present.kind != PairEntryKind.DIRECTORY) throw DavUnavailable()
    }

    private fun listDirectory(path: String, budget: Budget, cancellation: InventoryCancellation): List<DavEntry> {
        val result = fetch(binding.request(path, true), 1, budget, cancellation) as? DavResult.Entries ?: throw DavUnavailable()
        val seen = HashSet<String>()
        val children = ArrayList<DavEntry>()
        var self = false
        for (entry in result.entries) {
            davCheckCancellation(cancellation)
            if (!seen.add(entry.relativePath)) throw DavUnavailable()
            if (entry.relativePath == path) {
                if (entry.present.kind != PairEntryKind.DIRECTORY) throw DavUnavailable()
                self = true
            } else {
                if (entry.relativePath.isEmpty() || entry.relativePath.substringBeforeLast('/', "") != path ||
                    depth(entry.relativePath) > limits.maxDepth) throw DavUnavailable()
                if (children.size >= limits.maxDirectoryEntries) throw DavUnavailable()
                children.add(entry)
            }
        }
        if (!self) throw DavUnavailable()
        return children.sortedBy { it.relativePath }
    }

    private data class Frame(val entries: List<DavEntry>, val pathBytes: Long, var position: Int = 0)

    private inner class Cursor : FolderPairInventoryCursor {
        private val budget = Budget()
        private val frames = ArrayDeque<Frame>()
        private var pendingDirectory: String? = ""
        private var started = false
        private var finished = false
        private var buffered = 0
        private var bufferedBytes = 0L

        private fun push(path: String, cancellation: InventoryCancellation) {
            val entries = listDirectory(path, budget, cancellation)
            val bytes = entries.sumOf { it.relativePath.toByteArray(Charsets.UTF_8).size.toLong() }
            if (entries.size > limits.maxBufferedEntries - buffered ||
                bytes > limits.maxBufferedPathBytes - bufferedBytes) throw DavUnavailable()
            frames.addLast(Frame(entries, bytes))
            buffered += entries.size
            bufferedBytes += bytes
        }

        private fun dropFinishedFrames() {
            while (frames.isNotEmpty() && frames.last().position == frames.last().entries.size) {
                val frame = frames.removeLast()
                buffered -= frame.entries.size
                bufferedBytes -= frame.pathBytes
            }
        }

        override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
            require(maxEntries in 1..FolderPairPlanner.MAX_PAGE_SIZE)
            if (finished) throw DavUnavailable()
            return try {
                davCheckCancellation(cancellation)
                if (!started) {
                    verifyRoot(budget, cancellation)
                    started = true
                }
                val rows = ArrayList<InventoryListedEntry>(maxEntries)
                while (rows.size < maxEntries) {
                    davCheckCancellation(cancellation)
                    pendingDirectory?.let { push(it, cancellation); pendingDirectory = null }
                    dropFinishedFrames()
                    if (frames.isEmpty()) break
                    val frame = frames.last()
                    val entry = frame.entries[frame.position++]
                    rows.add(InventoryListedEntry(entry.relativePath, entry.present.kind))
                    if (entry.present.kind == PairEntryKind.DIRECTORY) pendingDirectory = entry.relativePath
                }
                if (pendingDirectory == null) dropFinishedFrames()
                if (frames.isEmpty() && pendingDirectory == null) {
                    verifyRoot(budget, cancellation)
                    finished = true
                    InventoryListingPage(rootId, rows, InventoryListingStatus.COMPLETE)
                } else InventoryListingPage(rootId, rows, InventoryListingStatus.MORE)
            } catch (_: IOException) {
                close()
                InventoryListingPage(rootId, emptyList(), InventoryListingStatus.INCOMPLETE)
            } catch (_: RuntimeException) {
                close()
                InventoryListingPage(rootId, emptyList(), InventoryListingStatus.INCOMPLETE)
            }
        }

        override fun close() {
            frames.clear()
            pendingDirectory = null
            buffered = 0
            bufferedBytes = 0
            finished = true
        }
    }
}

internal const val PROPFIND_BODY =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\"><d:prop>" +
        "<d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>"

internal class DavUnavailable : IOException("WebDAV inventory unavailable")
internal fun davCheckCancellation(cancellation: InventoryCancellation) {
    if (cancellation.isCancelled()) throw DavUnavailable()
}
private fun depth(path: String) = if (path.isEmpty()) 0 else path.count { it == '/' } + 1

private sealed interface DavResult {
    data class Entries(val entries: List<DavEntry>) : DavResult
    data object Missing : DavResult
}
internal data class DavEntry(val relativePath: String, val present: PathObservation.Present)

private fun boundedBody(stream: InputStream, cap: Int, cancellation: InventoryCancellation): ByteArray {
    val out = ByteArrayOutputStream(minOf(cap, 8192))
    val buffer = ByteArray(8192)
    while (true) {
        davCheckCancellation(cancellation)
        val count = stream.read(buffer, 0, minOf(buffer.size, cap - out.size() + 1))
        if (count < 0) break
        if (count == 0 || count > cap - out.size()) throw DavUnavailable()
        out.write(buffer, 0, count)
    }
    davCheckCancellation(cancellation)
    return out.toByteArray()
}
