package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.nio.file.DirectoryStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes

class FolderPairInventoryTest {
    @get:Rule val temporary = TemporaryFolder()
    private val id = PairIdentity("pair", "local-id", "remote-id")
    private val old = FileVersion(1, sha256 = "a".repeat(64))
    private fun entry(path: String, kind: PairEntryKind = PairEntryKind.FILE) = InventoryListedEntry(path, kind)
    private fun file(v: FileVersion = old) = PathObservation.Present(PairEntryKind.FILE, v)

    private class Endpoint(
        override var rootId: String,
        private val pages: List<InventoryListingPage>,
        private val probes: Map<String, InventoryPathObservation> = emptyMap(),
        private val afterPage: (() -> Unit)? = null,
        private val failProbe: Boolean = false
    ) : FolderPairInventoryEndpoint {
        var opened = 0
        var closed = 0
        var calls = 0
        var probeCalls = 0
        override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
            opened++
            return object : FolderPairInventoryCursor {
                override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
                    val result = pages[calls++]
                    afterPage?.invoke()
                    return result
                }
                override fun close() { closed++ }
            }
        }
        override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
            probeCalls++
            if (failProbe) throw IOException("synthetic transport error")
            return probes[relativePath] ?: InventoryPathObservation(relativePath,
                SideEvidence(rootId, EvidenceQuality.UNAVAILABLE, PathObservation.Unknown))
        }
    }

    private fun complete(root: String, vararg entries: InventoryListedEntry) =
        InventoryListingPage(root, entries.toList(), InventoryListingStatus.COMPLETE)
    private fun more(root: String, vararg entries: InventoryListedEntry) =
        InventoryListingPage(root, entries.toList(), InventoryListingStatus.MORE)
    private fun verified(root: String, path: String, observation: PathObservation) =
        InventoryPathObservation(path, SideEvidence(root, EvidenceQuality.VERIFIED, observation))
    private fun ready(left: FolderPairInventoryEndpoint, right: FolderPairInventoryEndpoint,
                      history: FolderPairState? = null, limits: InventoryLimits = InventoryLimits()) =
        (FolderPairInventory.build(id, left, right, history, limits) as InventoryBuildResult.Ready).index

    /** Disposable JVM fixture only; not a production Android local/SAF mount guard. */
    private class LocalFixture(override val rootId: String, suppliedRoot: Path) : FolderPairInventoryEndpoint {
        private val root = suppliedRoot.toRealPath()
        private val fileKey = attrs(root).fileKey()
        private fun attrs(path: Path) = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        private fun ensureRoot() {
            val current = attrs(root)
            if (!current.isDirectory || root.toRealPath() != root || current.fileKey() != fileKey)
                throw IOException("fixture root changed")
        }
        private fun kind(a: BasicFileAttributes) = when {
            a.isSymbolicLink -> PairEntryKind.UNSUPPORTED
            a.isDirectory -> PairEntryKind.DIRECTORY
            a.isRegularFile -> PairEntryKind.FILE
            else -> PairEntryKind.UNSUPPORTED
        }
        private data class Frame(val path: Path, val stream: DirectoryStream<Path>, val iterator: Iterator<Path>)
        override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
            ensureRoot()
            return object : FolderPairInventoryCursor {
                private val stack = ArrayDeque<Frame>()
                init { push(root) }
                private fun push(path: Path) {
                    val stream = Files.newDirectoryStream(path)
                    stack.addLast(Frame(path, stream, stream.iterator()))
                }
                override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
                    ensureRoot()
                    val rows = ArrayList<InventoryListedEntry>()
                    while (stack.isNotEmpty() && rows.size < maxEntries) {
                        if (cancellation.isCancelled()) throw IOException("cancelled")
                        val frame = stack.last()
                        if (!frame.iterator.hasNext()) {
                            stack.removeLast().stream.close()
                            continue
                        }
                        val child = frame.iterator.next()
                        val relative = root.relativize(child).joinToString("/") { it.toString() }
                        val type = kind(attrs(child))
                        rows.add(InventoryListedEntry(relative, type))
                        if (type == PairEntryKind.DIRECTORY) push(child)
                    }
                    ensureRoot()
                    return InventoryListingPage(rootId, rows,
                        if (stack.isEmpty()) InventoryListingStatus.COMPLETE else InventoryListingStatus.MORE)
                }
                override fun close() {
                    while (stack.isNotEmpty()) stack.removeLast().stream.close()
                }
            }
        }
        override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
            require(FolderPairPlanner.isRelativePath(relativePath))
            ensureRoot()
            var current = root
            val parts = relativePath.split('/')
            for ((i, part) in parts.withIndex()) {
                if (cancellation.isCancelled()) throw IOException("cancelled")
                current = current.resolve(part)
                val a = try { attrs(current) } catch (_: NoSuchFileException) {
                    ensureRoot()
                    return InventoryPathObservation(relativePath,
                        SideEvidence(rootId, EvidenceQuality.VERIFIED, PathObservation.Missing))
                }
                val type = kind(a)
                if (i < parts.lastIndex && type != PairEntryKind.DIRECTORY)
                    return InventoryPathObservation(relativePath,
                        SideEvidence(rootId, EvidenceQuality.PARTIAL, PathObservation.Unknown))
                if (i == parts.lastIndex) {
                    ensureRoot()
                    val version = if (type == PairEntryKind.FILE)
                        FileVersion(a.size(), a.lastModifiedTime().toMillis().takeIf { it >= 0 }) else null
                    return InventoryPathObservation(relativePath,
                        SideEvidence(rootId, EvidenceQuality.VERIFIED, PathObservation.Present(type, version)))
                }
            }
            throw IOException("invalid path")
        }
    }

    @Test fun disposableLocalFixturePagesAndDirectProbesWithoutWritingFiles() {
        val l = temporary.newFolder().toPath()
        val r = temporary.newFolder().toPath()
        Files.createDirectory(l.resolve("dir"))
        Files.createDirectory(r.resolve("dir"))
        Files.write(l.resolve("dir").resolve("a.bin"), byteArrayOf(1))
        Files.write(l.resolve("dir").resolve("b.bin"), byteArrayOf(2))
        Files.write(r.resolve("dir").resolve("a.bin"), byteArrayOf(3))
        val left = LocalFixture(id.leftRootId, l)
        val right = LocalFixture(id.rightRootId, r)
        val index = ready(left, right, limits = InventoryLimits(pageSize = 1))
        assertEquals(3, index.size)
        val page1 = index.page(limit = 2)
        assertEquals(listOf("dir", "dir/a.bin"), page1.candidates.map { it.relativePath })
        val second = FolderPairInventory.observePage(index, left, right, 0, page1.next, 2) as InventoryEvidenceResult.Page
        val input = second.rows.single().input!!
        assertEquals("dir/b.bin", input.relativePath)
        assertEquals(PathObservation.Missing, input.right.observation)
        assertEquals(EvidenceQuality.VERIFIED, input.right.quality)
        val result = FolderPairPlanner.plan(FolderPairPolicy(id, PairDirection.BIDIRECTIONAL), listOf(input), 100_000)
        assertEquals(PairAction.CREATE_RIGHT, result.rows.single().action)
        assertArrayEquals(byteArrayOf(2), Files.readAllBytes(l.resolve("dir").resolve("b.bin")))
        assertArrayEquals(byteArrayOf(3), Files.readAllBytes(r.resolve("dir").resolve("a.bin")))
        assertFalse(Files.exists(r.resolve("dir").resolve("b.bin")))
    }

    @Test fun incompleteListingCannotProduceEvidenceOrInferAbsence() {
        val left = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"))))
        val right = Endpoint(id.rightRootId, listOf(
            InventoryListingPage(id.rightRootId, emptyList(), InventoryListingStatus.INCOMPLETE)))
        val result = FolderPairInventory.build(id, left, right)
        assertEquals(InventoryBuildResult.Blocked(InventoryFailure.INCOMPLETE), result)
        assertEquals(1, left.closed)
        assertEquals(1, right.closed)
        assertEquals(0, left.probeCalls)
        assertEquals(0, right.probeCalls)
    }

    @Test fun crossPageAndEndpointAliasesAndFileAncestorsBlockAllAffectedRows() {
        val left = Endpoint(id.leftRootId, listOf(more(id.leftRootId, entry("A.jpg")),
            more(id.leftRootId, entry("folder")), complete(id.leftRootId, entry("e\u0301.jpg"))))
        val right = Endpoint(id.rightRootId, listOf(more(id.rightRootId, entry("a.jpg")),
            more(id.rightRootId, entry("folder", PairEntryKind.DIRECTORY)),
            more(id.rightRootId, entry("folder/child.bin")), complete(id.rightRootId, entry("\u00e9.jpg"))))
        val index = ready(left, right, limits = InventoryLimits(pageSize = 1))
        val rows = index.page(limit = 20).candidates
        assertTrue(rows.filter { it.relativePath.endsWith(".jpg") }.all { InventoryIssue.PATH_ALIAS in it.issues })
        assertTrue(rows.filter { it.relativePath.startsWith("folder") }.all { InventoryIssue.ANCESTOR_CONFLICT in it.issues })
        val observed = FolderPairInventory.observePage(index, left, right, 0) as InventoryEvidenceResult.Page
        assertTrue(observed.rows.all { it.input == null })
        assertEquals(0, left.probeCalls)
        assertEquals(0, right.probeCalls)
    }

    @Test fun missingParentAndUnsupportedEntryAreBlockedNotInvented() {
        val left = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("missing/child.bin"),
            entry("link", PairEntryKind.UNSUPPORTED))))
        val right = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)))
        val rows = ready(left, right).page().candidates
        assertTrue(InventoryIssue.UNLISTED_PARENT in rows.single { it.relativePath == "missing/child.bin" }.issues)
        assertTrue(InventoryIssue.UNSUPPORTED_ENTRY in rows.single { it.relativePath == "link" }.issues)
        assertFalse(rows.any { it.relativePath == "missing" })
    }

    @Test fun pageBoundsAndInvalidDuplicatePathsFailClosedAndCloseCursor() {
        val right = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)))
        fun blocked(pages: List<InventoryListingPage>, failure: InventoryFailure,
                    limits: InventoryLimits = InventoryLimits(pageSize = 1)) {
            val left = Endpoint(id.leftRootId, pages)
            assertEquals(InventoryBuildResult.Blocked(failure), FolderPairInventory.build(id, left, right, limits = limits))
            assertEquals(1, left.closed)
        }
        blocked(listOf(complete(id.leftRootId, entry("a"), entry("b"))), InventoryFailure.OVERSIZED_PAGE)
        blocked(listOf(more(id.leftRootId, entry("a")), complete(id.leftRootId, entry("a"))), InventoryFailure.DUPLICATE_ENTRY)
        blocked(listOf(complete(id.leftRootId, entry("../bad"))), InventoryFailure.INVALID_PATH)
        blocked(listOf(complete(id.leftRootId, entry("bad\uD800"))), InventoryFailure.INVALID_PATH)
        blocked(listOf(more(id.leftRootId)), InventoryFailure.EMPTY_NONFINAL_PAGE)
        blocked(listOf(more(id.leftRootId, entry("a")), complete(id.leftRootId, entry("b"))),
            InventoryFailure.PAGE_LIMIT, InventoryLimits(pageSize = 1, maxPagesPerEndpoint = 1))
        blocked(listOf(more(id.leftRootId, entry("a")), complete(id.leftRootId, entry("b"))),
            InventoryFailure.ENTRY_LIMIT, InventoryLimits(pageSize = 1, maxEntriesPerEndpoint = 1))
        blocked(listOf(complete(id.leftRootId, entry("long"))), InventoryFailure.METADATA_LIMIT,
            InventoryLimits(pageSize = 1, maxMetadataBytes = 3))
        blocked(listOf(complete(id.leftRootId, entry("a/b"))), InventoryFailure.INVALID_PATH,
            InventoryLimits(pageSize = 1, maxDepth = 1))
        blocked(listOf(complete("foreign", entry("a"))), InventoryFailure.WRONG_ENDPOINT)
        val left = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"))))
        val other = Endpoint(id.rightRootId, listOf(complete(id.rightRootId, entry("b"))))
        assertEquals(InventoryBuildResult.Blocked(InventoryFailure.JOIN_LIMIT),
            FolderPairInventory.build(id, left, other, limits = InventoryLimits(maxJoinedEntries = 1)))
    }

    @Test fun cancellationClosesCursorAndReturnsNoIndexOrEvidencePage() {
        var cancelled = false
        val left = Endpoint(id.leftRootId, listOf(more(id.leftRootId, entry("a"))), afterPage = { cancelled = true })
        val right = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)))
        assertEquals(InventoryBuildResult.Blocked(InventoryFailure.CANCELLED),
            FolderPairInventory.build(id, left, right, cancellation = InventoryCancellation { cancelled }))
        assertEquals(1, left.closed)
        assertEquals(0, right.opened)
        val l = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"))))
        val r = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)))
        val index = ready(l, r)
        assertEquals(InventoryEvidenceResult.Blocked(InventoryFailure.CANCELLED),
            FolderPairInventory.observePage(index, l, r, 0, cancellation = InventoryCancellation { true }))
        assertEquals(0, l.probeCalls)
    }

    @Test fun omittedUnverifiedAndChangedListingRowsNeverBecomeMissingEvidence() {
        val left = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"), entry("b"), entry("c"))),
            mapOf("a" to verified(id.leftRootId, "a", file()),
                "b" to verified(id.leftRootId, "b", PathObservation.Missing),
                "c" to verified(id.leftRootId, "c", file())))
        val right = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)),
            mapOf("a" to InventoryPathObservation("a", SideEvidence(id.rightRootId, EvidenceQuality.PARTIAL, PathObservation.Missing)),
                "b" to verified(id.rightRootId, "b", PathObservation.Missing),
                "c" to verified(id.rightRootId, "c", file())))
        val result = FolderPairInventory.observePage(ready(left, right), left, right, 0) as InventoryEvidenceResult.Page
        assertTrue(result.rows.all { it.input == null })
        assertTrue(InventoryIssue.UNVERIFIED_PROBE in result.rows[0].issues)
        assertTrue(InventoryIssue.LISTING_CHANGED in result.rows[1].issues)
        assertTrue(InventoryIssue.LISTING_CHANGED in result.rows[2].issues)
    }

    @Test fun probeFailuresAreUnknownAndWrongPathOrEndpointRejectWholePage() {
        val left = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"))),
            mapOf("a" to verified(id.leftRootId, "a", file())))
        val broken = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)), failProbe = true)
        val failed = FolderPairInventory.observePage(ready(left, broken), left, broken, 0) as InventoryEvidenceResult.Page
        assertNull(failed.rows.single().input)
        assertTrue(InventoryIssue.UNVERIFIED_PROBE in failed.rows.single().issues)
        val l2 = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"))),
            mapOf("a" to verified(id.leftRootId, "a", file())))
        val wrongPath = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)),
            mapOf("a" to verified(id.rightRootId, "wrong", PathObservation.Missing)))
        assertEquals(InventoryEvidenceResult.Blocked(InventoryFailure.PROBE_MISMATCH),
            FolderPairInventory.observePage(ready(l2, wrongPath), l2, wrongPath, 0))
        val l3 = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"))))
        val wrongRoot = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)),
            mapOf("a" to verified("foreign", "a", PathObservation.Missing)))
        assertEquals(InventoryEvidenceResult.Blocked(InventoryFailure.WRONG_ENDPOINT),
            FolderPairInventory.observePage(ready(l3, wrongRoot), l3, wrongRoot, 0))
    }

    @Test fun historyOnlyPathsRequireDirectProofAndTombstoneNeverBecomesFirstSync() {
        val store = FolderPairStateStore(temporary.newFolder().toPath())
        val common = LastCommonReceipt(id, "a", old, old)
        val tomb = LastCommonReceipt(id, "z", old, old)
        val first = store.commit(id, 0, listOf(HistoryMutation.RecordCommon(common), HistoryMutation.RecordCommon(tomb))).state
        val history = store.commit(id, first.revision, listOf(HistoryMutation.ConfirmTrash(
            ConfirmedTrashReceipt(tomb, PairSide.RIGHT, "trash-local", 10)))).state
        val left = Endpoint(id.leftRootId, listOf(complete(id.leftRootId)),
            mapOf("a" to verified(id.leftRootId, "a", PathObservation.Missing)))
        val right = Endpoint(id.rightRootId, listOf(complete(id.rightRootId, entry("a"))),
            mapOf("a" to verified(id.rightRootId, "a", file())))
        val index = ready(left, right, history)
        val result = FolderPairInventory.observePage(index, left, right, history.revision) as InventoryEvidenceResult.Page
        val a = result.rows.single { it.candidate.relativePath == "a" }
        assertEquals(common, a.input!!.receipt)
        assertEquals(PairAction.KEEP_PRESENT, FolderPairPlanner.plan(FolderPairPolicy(id, PairDirection.BIDIRECTIONAL),
            listOf(checkNotNull(a.input)), 100).rows.single().action)
        val z = result.rows.single { it.candidate.relativePath == "z" }
        assertNull(z.input)
        assertTrue(InventoryIssue.TOMBSTONE_REVALIDATION_REQUIRED in z.issues)
        assertEquals(1, left.probeCalls)
        assertEquals(1, right.probeCalls)
        assertEquals(InventoryEvidenceResult.Blocked(InventoryFailure.HISTORY_CHANGED),
            FolderPairInventory.observePage(index, left, right, history.revision + 1))
    }

    @Test fun foreignPageTokenDoesNotProbeOrRevealAnotherIndex() {
        val l1 = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("a"), entry("b"))))
        val r1 = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)))
        val token = ready(l1, r1).page(limit = 1).next!!
        val l2 = Endpoint(id.leftRootId, listOf(complete(id.leftRootId, entry("c"), entry("d"))))
        val r2 = Endpoint(id.rightRootId, listOf(complete(id.rightRootId)))
        val second = ready(l2, r2)
        assertEquals(InventoryEvidenceResult.Blocked(InventoryFailure.INVALID_CURSOR),
            FolderPairInventory.observePage(second, l2, r2, 0, token))
        assertEquals(0, l2.probeCalls)
    }
}
