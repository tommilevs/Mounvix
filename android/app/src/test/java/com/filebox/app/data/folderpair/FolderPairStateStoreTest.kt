package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.channels.FileChannel

class FolderPairStateStoreTest {
    @get:Rule val temporary = TemporaryFolder()
    private val id = PairIdentity("pair", "local-id", "remote-id")
    private val version = FileVersion(123, 1234, 2000, "a".repeat(64), "left-v1")
    private fun receipt(path: String = "a.bin", identity: PairIdentity = id, revision: String = "v1") =
        LastCommonReceipt(identity, path, version.copy(contentRevision = "left-$revision"),
            version.copy(contentRevision = "right-$revision"))

    private fun root(): Path = temporary.newFolder().toPath()
    private fun checkpoint(identity: PairIdentity = id, run: String = "run-1", rows: Long = 1,
                           time: Long = 100L, phase: CheckpointPhase = CheckpointPhase.PREVIEW_SCAN) =
        FolderPairCheckpoint(identity, run, phase, if (rows == 0L) null else "a.bin", rows, time)

    private inline fun <reified E : Exception> rejects(block: () -> Unit) {
        try {
            block()
            fail("expected " + E::class.java.simpleName)
        } catch (e: Exception) {
            assertTrue("expected " + E::class.java.simpleName + ", got " + e::class.java.simpleName, e is E)
        }
    }

    private fun stateFile(root: Path): Path = Files.newDirectoryStream(root, "*.state").use { it.single() }
    private fun lockFile(root: Path): Path = Files.newDirectoryStream(root, "*.lock").use { it.single() }

    @Test fun restartRetainsEndpointBoundCommonReceiptAndRecoveryCheckpoint() {
        val dir = root()
        val store = FolderPairStateStore(dir)
        assertEquals(0L, store.load(id).revision)
        val a = receipt()
        val cp = checkpoint()
        val first = store.commit(id, 0, listOf(HistoryMutation.RecordCommon(a)), CheckpointMutation.Set(cp))
        assertEquals(1L, first.state.revision)
        assertEquals(PairHistoryRecord.Common(a), first.state.record(a.relativePath))
        assertEquals(cp, first.state.checkpoint)
        val reopened = FolderPairStateStore(dir)
        assertEquals(first.state, reopened.load(id))
        val recovered = cp.copy(phase = CheckpointPhase.RECOVERY_REVALIDATE, rowsObserved = 2, updatedAtMs = 200)
        val second = reopened.commit(id, 1, emptyList(), CheckpointMutation.Set(recovered))
        assertEquals(2L, second.state.revision)
        assertEquals(recovered, FolderPairStateStore(dir).load(id).checkpoint)
        assertEquals(first.state.history, second.state.history)
        assertEquals(0, Files.newDirectoryStream(dir, "*.tmp-*").use { it.count() })
    }

    @Test fun tombstoneRequiresExactPriorAndExplicitRecreationPersistsAcrossRestart() {
        val dir = root()
        val store = FolderPairStateStore(dir)
        val old = receipt()
        val trash = ConfirmedTrashReceipt(old, PairSide.RIGHT, "local-trash-1", 500)
        rejects<PairStateConflict> { store.commit(id, 0, listOf(HistoryMutation.ConfirmTrash(trash))) }
        store.commit(id, 0, listOf(HistoryMutation.RecordCommon(old)))
        val stale = trash.copy(lastCommon = receipt(revision = "stale"))
        rejects<PairStateConflict> { store.commit(id, 1, listOf(HistoryMutation.ConfirmTrash(stale))) }
        val marked = store.commit(id, 1, listOf(HistoryMutation.ConfirmTrash(trash)))
        assertEquals(PairHistoryRecord.Tombstone(trash), marked.state.record("a.bin"))
        val reopened = FolderPairStateStore(dir)
        assertEquals(marked.state, reopened.load(id))
        rejects<PairStateConflict> { reopened.commit(id, 2, listOf(HistoryMutation.RecordCommon(receipt(revision = "new")))) }
        rejects<PairStateConflict> {
            reopened.commit(id, 2, listOf(HistoryMutation.ConfirmRecreated(trash.copy(localTrashReceiptId = "wrong"), old)))
        }
        val recreated = receipt(revision = "new")
        val committed = reopened.commit(id, 2, listOf(HistoryMutation.ConfirmRecreated(trash, recreated)))
        assertEquals(PairHistoryRecord.Common(recreated), committed.state.record("a.bin"))
        assertEquals(3L, committed.state.revision)
        assertEquals(committed.state, FolderPairStateStore(dir).load(id))
    }

    @Test fun staleWriterAndEndpointReuseFailWithoutOverwritingAnotherPair() {
        val dir = root()
        val store = FolderPairStateStore(dir)
        val otherStore = FolderPairStateStore(dir)
        val first = store.commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt())))
        rejects<PairStateConflict> {
            otherStore.commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt("late.bin"))))
        }
        val changedEndpoint = id.copy(rightRootId = "different-remote")
        rejects<PairStateIdentityMismatch> { otherStore.load(changedEndpoint) }
        rejects<PairStateIdentityMismatch> {
            otherStore.commit(changedEndpoint, 1, listOf(HistoryMutation.RecordCommon(receipt(identity = changedEndpoint))))
        }
        rejects<PairStateIdentityMismatch> {
            store.commit(id, 1, listOf(HistoryMutation.RecordCommon(receipt(identity = changedEndpoint))))
        }
        val separate = id.copy(pairId = "other-pair")
        val independent = otherStore.commit(separate, 0, listOf(HistoryMutation.RecordCommon(receipt(identity = separate))))
        assertEquals(first.state, store.load(id))
        assertEquals(independent.state, store.load(separate))
    }

    @Test fun checksumCorruptionAndTruncationFailClosedWithoutStateReplacement() {
        val dir = root()
        val store = FolderPairStateStore(dir)
        store.commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt())))
        val file = stateFile(dir)
        val original = Files.readAllBytes(file)
        for (corrupt in listOf(original.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() },
            original.copyOf(10), original.copyOf().also { it[0] = 0 })) {
            Files.write(file, corrupt, StandardOpenOption.TRUNCATE_EXISTING)
            val reopened = FolderPairStateStore(dir)
            rejects<PairStateCorrupt> { reopened.load(id) }
            rejects<PairStateCorrupt> { reopened.commit(id, 1, listOf(HistoryMutation.RecordCommon(receipt("b.bin")))) }
            assertArrayEquals(corrupt, Files.readAllBytes(file))
        }
    }

    @Test fun recordAndByteCapsAndAliasMutationsDoNotEvictOrRewritePriorState() {
        val dir = root()
        val store = FolderPairStateStore(dir, maxRecords = 1)
        val before = store.commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt())))
        val bytes = Files.readAllBytes(stateFile(dir))
        rejects<PairStateCapacity> { store.commit(id, 1, listOf(HistoryMutation.RecordCommon(receipt("b.bin")))) }
        rejects<PairStateConflict> { store.commit(id, 1, listOf(HistoryMutation.RecordCommon(receipt("A.BIN")))) }
        rejects<PairStateConflict> { store.load(id).record("A.BIN") }
        rejects<PairStateConflict> {
            store.commit(id, 1, listOf(HistoryMutation.RecordCommon(receipt()), HistoryMutation.RecordCommon(receipt())))
        }
        assertEquals(before.state, store.load(id))
        assertArrayEquals(bytes, Files.readAllBytes(stateFile(dir)))

        val byteDir = root()
        val small = FolderPairStateStore(byteDir, maxFileBytes = 1024)
        val smallBefore = small.commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt())))
        val lengthy = LastCommonReceipt(id, "b.bin", version.copy(contentRevision = "x".repeat(512)),
            version.copy(contentRevision = "y".repeat(512)))
        val smallBytes = Files.readAllBytes(stateFile(byteDir))
        rejects<PairStateCapacity> { small.commit(id, 1, listOf(HistoryMutation.RecordCommon(lengthy))) }
        assertEquals(smallBefore.state, small.load(id))
        assertArrayEquals(smallBytes, Files.readAllBytes(stateFile(byteDir)))
    }

    @Test fun checkpointCannotGoBackwardOrBeReusedAcrossRunsOrPairs() {
        val store = FolderPairStateStore(root())
        val first = store.commit(id, 0, emptyList(), CheckpointMutation.Set(checkpoint(rows = 10)))
        rejects<PairStateConflict> { store.commit(id, 1, emptyList(), CheckpointMutation.Set(checkpoint(rows = 9))) }
        rejects<PairStateConflict> { store.commit(id, 1, emptyList(), CheckpointMutation.Set(checkpoint(run = "other"))) }
        rejects<PairStateIdentityMismatch> {
            store.commit(id, 1, emptyList(), CheckpointMutation.Set(checkpoint(identity = id.copy(pairId = "foreign"))))
        }
        assertEquals(first.state, store.load(id))
        val recovery = checkpoint(rows = 10, time = 200, phase = CheckpointPhase.RECOVERY_REVALIDATE)
        store.commit(id, 1, emptyList(), CheckpointMutation.Set(recovery))
        rejects<PairStateConflict> { store.commit(id, 2, emptyList(), CheckpointMutation.Set(checkpoint(rows = 11, time = 300))) }
        store.commit(id, 2, emptyList(), CheckpointMutation.Clear)
        val other = checkpoint(run = "other", rows = 0, time = 300)
        assertEquals(other, store.commit(id, 3, emptyList(), CheckpointMutation.Set(other)).state.checkpoint)
    }

    @Test fun interruptedPublicationPreservesScratchAndPriorStateWithoutCreatingAnotherScratch() {
        val dir = root()
        val store = FolderPairStateStore(dir)
        store.commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt())))
        val file = stateFile(dir)
        val before = Files.readAllBytes(file)
        val scratch = dir.resolve(file.fileName.toString() + ".tmp-orphan")
        val evidence = byteArrayOf(1, 2, 3)
        Files.write(scratch, evidence)
        val reopened = FolderPairStateStore(dir)
        rejects<PairStateConflict> { reopened.load(id) }
        rejects<PairStateConflict> { reopened.commit(id, 1, listOf(HistoryMutation.RecordCommon(receipt("b.bin")))) }
        assertArrayEquals(before, Files.readAllBytes(file))
        assertArrayEquals(evidence, Files.readAllBytes(scratch))
        assertEquals(1, Files.newDirectoryStream(dir, "*.tmp-*").use { it.count() })
    }

    @Test fun competingLockFailsClosedAndNoStateFileIsCreated() {
        val dir = root()
        val store = FolderPairStateStore(dir)
        store.load(id)
        FileChannel.open(lockFile(dir), StandardOpenOption.WRITE).use { channel ->
            channel.lock().use {
                rejects<PairStateBusy> { FolderPairStateStore(dir).load(id) }
                rejects<PairStateBusy> {
                    FolderPairStateStore(dir).commit(id, 0, listOf(HistoryMutation.RecordCommon(receipt())))
                }
            }
        }
        assertEquals(0, Files.newDirectoryStream(dir, "*.state").use { it.count() })
        assertEquals(0L, store.load(id).revision)
    }
}
