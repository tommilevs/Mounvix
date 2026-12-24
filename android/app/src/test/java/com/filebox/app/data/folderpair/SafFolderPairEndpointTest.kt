package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class SafFolderPairEndpointTest {
    private val binding = SafTreeBinding(SafTreeBinding.LOCAL_AUTHORITY, "primary:Granted")
    private fun row(name: String, kind: PairEntryKind = PairEntryKind.FILE, parent: String = binding.rootDocumentId,
                    size: Long? = 10, modified: Long? = 1000) =
        SafDocumentRow(binding.childId(parent, name), name, kind, size, modified)
    private val root = SafDocumentRow(binding.rootDocumentId, "Granted", PairEntryKind.DIRECTORY, null, 1000)
    private val file = row("a.txt")
    private val directory = row("folder", PairEntryKind.DIRECTORY, size = null)
    private val nested = row("b.zip", parent = directory.documentId)

    private inner class Fixture : SafReadOnlyTree {
        override val binding = this@SafFolderPairEndpointTest.binding
        var grant = true
        var rootRow = root
        val documents = mutableMapOf(file.documentId to file, directory.documentId to directory, nested.documentId to nested)
        val listings = mutableMapOf(binding.rootDocumentId to listOf(directory, file), directory.documentId to listOf(nested))
        val explicitMissing = HashSet<Pair<String, String>>()
        var opens = 0
        var closes = 0
        var incomplete = false
        var failAfter = Int.MAX_VALUE
        var onRow: (() -> Unit)? = null

        override fun hasReadGrant() = grant
        override fun document(id: String, cancellation: InventoryCancellation): SafDocumentRow? =
            if (id == binding.rootDocumentId) rootRow else documents[id]

        override fun children(id: String, cancellation: InventoryCancellation): SafChildRows {
            val rows = listings[id] ?: throw IOException("unavailable")
            opens++
            return object : SafChildRows {
                var i = 0
                var eof = false
                override fun next(): SafDocumentRow? {
                    if (i >= failAfter) throw IOException("partial cursor")
                    if (i == rows.size) { eof = true; return null }
                    return rows[i++].also { onRow?.invoke() }
                }
                override fun complete() = eof && !incomplete
                override fun close() { closes++ }
            }
        }

        override fun verifyMissingChild(parentId: String, name: String, cancellation: InventoryCancellation) =
            parentId to name in explicitMissing
    }

    private fun pages(f: Fixture, limits: SafInventoryLimits = SafInventoryLimits()): List<InventoryListingPage> {
        val result = ArrayList<InventoryListingPage>()
        SafFolderPairEndpoint(f, limits).openInventory(InventoryCancellation.NONE).use { cursor ->
            repeat(10) {
                val page = cursor.nextPage(1, InventoryCancellation.NONE)
                result.add(page)
                if (page.status != InventoryListingStatus.MORE) return result
            }
        }
        error("unexpected unbounded fixture")
    }

    @Test fun pagedTreeAndExactVerifiedPresentMetadata() {
        val f = Fixture()
        val p = pages(f)
        assertEquals(InventoryListingStatus.COMPLETE, p.last().status)
        assertEquals(listOf("a.txt", "folder", "folder/b.zip"), p.flatMap { it.entries }.map { it.relativePath })
        assertEquals(f.opens, f.closes)
        val endpoint = SafFolderPairEndpoint(f)
        val evidence = endpoint.observe("folder/b.zip", InventoryCancellation.NONE).evidence
        assertEquals(EvidenceQuality.VERIFIED, evidence.quality)
        val v = (evidence.observation as PathObservation.Present).version!!
        assertEquals(10L, v.sizeBytes)
        assertEquals(2000L, v.timestampPrecisionMs)
        assertNull(v.sha256)
        assertNull(v.contentRevision)
        assertEquals(PathObservation.Unknown, endpoint.observe("A.txt", InventoryCancellation.NONE).evidence.observation)
        assertEquals(PathObservation.Unknown, endpoint.observe("missing.txt", InventoryCancellation.NONE).evidence.observation)
    }

    @Test fun noInferredAbsenceEvenWithEmptyCompleteListingAndOnlyExplicitProofAllowed() {
        val f = Fixture()
        val endpoint = SafFolderPairEndpoint(f)
        f.listings[binding.rootDocumentId] = emptyList()
        assertEquals(PathObservation.Unknown, endpoint.observe("a.txt", InventoryCancellation.NONE).evidence.observation)
        f.explicitMissing.add(binding.rootDocumentId to "absent.txt")
        assertEquals(PathObservation.Missing, endpoint.observe("absent.txt", InventoryCancellation.NONE).evidence.observation)
        f.incomplete = true
        assertEquals(PathObservation.Unknown, endpoint.observe("absent.txt", InventoryCancellation.NONE).evidence.observation)
        f.incomplete = false
        f.grant = false
        assertEquals(PathObservation.Unknown, endpoint.observe("absent.txt", InventoryCancellation.NONE).evidence.observation)
        assertThrows(IOException::class.java) { endpoint.openInventory(InventoryCancellation.NONE) }
    }

    @Test fun flagsAliasesChildIdentityAndDuplicateNamesBlockWholeDirectory() {
        for (bad in listOf(
            file.copy(documentId = binding.rootDocumentId), // cycle/root alias
            file.copy(documentId = "primary:Outside/a.txt"),
            file.copy(documentId = directory.documentId), // duplicate ID/different name
            file.copy(usable = false),
            file.copy(displayName = "../a"),
            file.copy(displayName = ".mounvix-volume-id"),
            file.copy(kind = PairEntryKind.UNSUPPORTED),
            file.copy(sizeBytes = -1)
        )) {
            val f = Fixture()
            f.listings[binding.rootDocumentId] = listOf(directory, bad)
            assertEquals(InventoryListingStatus.INCOMPLETE, pages(f).last().status)
            assertEquals(f.opens, f.closes)
        }
        for (rows in listOf(listOf(file, file), listOf(file, row("A.TXT")), listOf(row("é"), row("e\u0301")))) {
            val f = Fixture()
            f.listings[binding.rootDocumentId] = rows
            assertEquals(InventoryListingStatus.INCOMPLETE, pages(f).last().status)
        }
    }

    @Test fun partialErrorCancellationAndLimitsAreIncompleteWithCursorClosed() {
        for (configure in listOf<(Fixture) -> Unit>({ it.incomplete = true }, { it.failAfter = 1 }, { it.onRow = { it.grant = false } })) {
            val f = Fixture()
            configure(f)
            assertEquals(InventoryListingStatus.INCOMPLETE, pages(f).last().status)
            assertEquals(f.opens, f.closes)
        }
        val f = Fixture()
        assertEquals(InventoryListingStatus.INCOMPLETE, pages(f, SafInventoryLimits(maxDirectoryRows = 1)).last().status)
        assertEquals(InventoryListingStatus.INCOMPLETE, pages(Fixture(), SafInventoryLimits(maxRows = 2)).last().status)
        assertEquals(InventoryListingStatus.INCOMPLETE, pages(Fixture(), SafInventoryLimits(maxDepth = 1)).last().status)
        assertEquals(InventoryListingStatus.INCOMPLETE, pages(Fixture(), SafInventoryLimits(maxMetadataChars = 1)).last().status)
        var cancelled = false
        val cancel = Fixture()
        cancel.onRow = { cancelled = true }
        SafFolderPairEndpoint(cancel).openInventory(InventoryCancellation.NONE).use {
            assertEquals(InventoryListingStatus.INCOMPLETE, it.nextPage(1, InventoryCancellation { cancelled }).status)
        }
        assertEquals(cancel.opens, cancel.closes)
    }

    @Test fun independentProbeRequiresMatchingDirectMetadataRootAndGrant() {
        val f = Fixture()
        val endpoint = SafFolderPairEndpoint(f)
        f.documents[file.documentId] = file.copy(sizeBytes = 20)
        assertEquals(PathObservation.Unknown, endpoint.observe("a.txt", InventoryCancellation.NONE).evidence.observation)
        f.documents[file.documentId] = file.copy(sizeBytes = null)
        f.listings[binding.rootDocumentId] = listOf(f.documents[file.documentId]!!)
        assertEquals(PathObservation.Unknown, endpoint.observe("a.txt", InventoryCancellation.NONE).evidence.observation)
        f.documents[file.documentId] = file
        f.listings[binding.rootDocumentId] = listOf(file)
        f.onRow = { f.rootRow = root.copy(modifiedMs = 3000) }
        assertEquals(PathObservation.Unknown, endpoint.observe("a.txt", InventoryCancellation.NONE).evidence.observation)
    }

    @Test fun treeBindingRejectsNonLocalAndAmbiguousRootAndKeepsOpaqueIdentity() {
        assertThrows(IllegalArgumentException::class.java) { SafTreeBinding("foreign", "primary:Granted") }
        for (id in listOf("primary:../outside", "primary:Granted//x", "primary:x:y", "primary:Granted/.mounvix-volume-id")) {
            assertThrows(IllegalArgumentException::class.java) { SafTreeBinding(SafTreeBinding.LOCAL_AUTHORITY, id) }
        }
        assertEquals("primary:Granted/a.txt", binding.childId(binding.rootDocumentId, "a.txt"))
        assertFalse(binding.contains("primary:GrantedX/a.txt"))
        assertFalse(binding.contains("primary:Granted/../outside"))
        assertNotEquals(binding.rootId, SafTreeBinding(SafTreeBinding.LOCAL_AUTHORITY, "primary:Other").rootId)
        assertFalse(binding.rootId.contains(binding.rootDocumentId))
    }
}
