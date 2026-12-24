package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.util.UUID

/** Pure metadata fixtures only. No actual key, crypto, source/sink,
 * recovery drill, quarantine access, provider or authority invocation.
 */
class SelectedEncryptionRecoveryPreflightTest {
    private val profile = "a".repeat(64)
    private val plainHash = "b".repeat(64)
    private val cipherHash = "c".repeat(64)
    private val standard = TinkSelectedFileEncryptionProvider.REVIEWED_STANDARD_ID
    private val binding = TinkEnrolledKeyBinding(profile, UUID.randomUUID(), 1, -2)
    private fun intent(size: Long = 17): SelectedFileEncryptionIntent {
        val selection = CacheContentKey(CacheOwner(profile, "fixture-root", "data.bin"),
            FileVersion(size, sha256 = plainHash), plainHash)
        return SelectedFileEncryptionIntent(selection, UUID.randomUUID(), true)
    }
    private fun source(i: SelectedFileEncryptionIntent) = CacheSourceObservation(i.selection.owner,
        SideEvidence(i.selection.owner.rootId, EvidenceQuality.VERIFIED, PathObservation.Present(PairEntryKind.FILE, i.selection.version)))
    private fun key(b: TinkEnrolledKeyBinding = binding, id: String = standard) =
        SelectedEncryptionKeyRead.Verified(b, id)
    private fun proof(b: TinkEnrolledKeyBinding = binding, id: String = standard, at: Long = 10) =
        SelectedEncryptionRecoverabilityRead.Verified(b, id, at)
    private fun seal(i: SelectedFileEncryptionIntent, keyEvidence: SelectedEncryptionKeyRead = key(),
        recovery: SelectedEncryptionRecoverabilityRead = proof(), current: CacheSourceObservation? = source(i),
        profileKey: String? = profile, expected: TinkEnrolledKeyBinding? = binding,
        quarantine: EncryptionQuarantineRecovery = EncryptionQuarantineRecovery.EMPTY, explicit: Boolean = true) =
        SelectedEncryptionRecoveryPreflight.seal(i, profileKey, current, expected, keyEvidence, recovery, quarantine, 20, explicit)
    private fun blocked(reason: SelectedEncryptionPreflightBlock, result: SelectedEncryptionPreflightResult) =
        assertEquals(SelectedEncryptionPreflightResult.Blocked(reason), result)
    private fun creation(i: SelectedFileEncryptionIntent = intent()) = EncryptionQuarantineSpec(i, binding, TinkSelectedOperation.SEAL)
    private fun descriptor(c: EncryptionQuarantineSpec, id: String = standard,
        bytes: Long = c.expectedBytes!!, hash: String = cipherHash) =
        SelectedCiphertextDescriptorRead.Verified(c, id, bytes, hash)
    private fun open(c: EncryptionQuarantineSpec, descriptor: SelectedCiphertextDescriptorRead = descriptor(c),
        ciphertext: SelectedCiphertextRead = SelectedCiphertextRead.Verified(c.expectedBytes!!, cipherHash),
        keyEvidence: SelectedEncryptionKeyRead = key(), recovery: SelectedEncryptionRecoverabilityRead = proof(),
        profileKey: String? = profile, quarantine: EncryptionQuarantineRecovery = EncryptionQuarantineRecovery.EMPTY,
        explicit: Boolean = true) =
        SelectedEncryptionRecoveryPreflight.open(c, profileKey, descriptor, ciphertext, keyEvidence, recovery, quarantine, 20, explicit)

    @Test fun explicitSealNeedsCurrentStrongSourceAndVerifiedExactRecoveryPrerequisites() {
        val i = intent()
        blocked(SelectedEncryptionPreflightBlock.OPT_IN_REQUIRED,
            SelectedEncryptionRecoveryPreflight.seal(i, profile, source(i), binding, key(), proof(), EncryptionQuarantineRecovery.EMPTY, 20))
        blocked(SelectedEncryptionPreflightBlock.OPT_IN_REQUIRED, seal(i.copy(explicitlySelected = false)))
        blocked(SelectedEncryptionPreflightBlock.PROFILE_MISMATCH, seal(i, profileKey = "d".repeat(64)))
        blocked(SelectedEncryptionPreflightBlock.SOURCE_UNVERIFIED, seal(i, current = null))
        blocked(SelectedEncryptionPreflightBlock.SOURCE_UNVERIFIED,
            seal(i, current = source(i).copy(evidence = SideEvidence("fixture-root", EvidenceQuality.PARTIAL, PathObservation.Unknown))))
        blocked(SelectedEncryptionPreflightBlock.KEY_UNVERIFIED, seal(i, expected = null))
        blocked(SelectedEncryptionPreflightBlock.KEY_UNVERIFIED, seal(i, keyEvidence = SelectedEncryptionKeyRead.Missing))
        blocked(SelectedEncryptionPreflightBlock.RECOVERABILITY_UNVERIFIED, seal(i, recovery = SelectedEncryptionRecoverabilityRead.Unavailable))
        blocked(SelectedEncryptionPreflightBlock.RECOVERABILITY_UNVERIFIED, seal(i, recovery = proof(at = 21)))
        val ready = seal(i) as SelectedEncryptionPreflightResult.ReadyForReview
        assertEquals(TinkSelectedOperation.SEAL, ready.operation)
        assertEquals(17L, ready.inputBytes)
        assertEquals(TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(17), ready.outputBytes)
        blocked(SelectedEncryptionPreflightBlock.LIMIT, seal(intent(256L * 1024 * 1024)))
    }

    @Test fun rotatedUnknownOrUnreviewedKeyAndResidualQuarantineFailClosed() {
        val i = intent()
        for (different in listOf(binding.copy(keyVersion = 2), binding.copy(keyReference = UUID.randomUUID()), binding.copy(tinkPrimaryId = 3))) {
            blocked(SelectedEncryptionPreflightBlock.KEY_MISMATCH, seal(i, keyEvidence = key(different)))
            blocked(SelectedEncryptionPreflightBlock.RECOVERABILITY_MISMATCH, seal(i, recovery = proof(different)))
        }
        blocked(SelectedEncryptionPreflightBlock.STANDARD_MISMATCH, seal(i, keyEvidence = key(id = "unknown")))
        blocked(SelectedEncryptionPreflightBlock.STANDARD_MISMATCH, seal(i, recovery = proof(id = "unknown")))
        for ((state, reason) in listOf(EncryptionQuarantineRecovery.RESIDUAL to SelectedEncryptionPreflightBlock.QUARANTINE_RESIDUAL,
            EncryptionQuarantineRecovery.UNSUPPORTED to SelectedEncryptionPreflightBlock.QUARANTINE_UNSUPPORTED,
            EncryptionQuarantineRecovery.UNAVAILABLE to SelectedEncryptionPreflightBlock.QUARANTINE_UNAVAILABLE)) {
            blocked(reason, seal(i, quarantine = state))
            blocked(reason, open(creation(i), quarantine = state))
        }
    }

    @Test fun openReviewRequiresOriginalCreationAndExactOldKeyWithoutPlaintextSource() {
        val c = creation()
        blocked(SelectedEncryptionPreflightBlock.OPT_IN_REQUIRED,
            SelectedEncryptionRecoveryPreflight.open(c, profile, descriptor(c), SelectedCiphertextRead.Verified(c.expectedBytes!!, cipherHash),
                key(), proof(), EncryptionQuarantineRecovery.EMPTY, 20))
        val ready = open(c) as SelectedEncryptionPreflightResult.ReadyForReview
        assertEquals(TinkSelectedOperation.OPEN, ready.operation)
        assertEquals(c.expectedBytes, ready.inputBytes)
        assertEquals(c.intent.selection.version.sizeBytes, ready.outputBytes)
        blocked(SelectedEncryptionPreflightBlock.PROFILE_MISMATCH, open(c, profileKey = "d".repeat(64)))
        blocked(SelectedEncryptionPreflightBlock.KEY_MISMATCH, open(c, keyEvidence = key(binding.copy(keyVersion = 2))))
        blocked(SelectedEncryptionPreflightBlock.RECOVERABILITY_MISMATCH, open(c, recovery = proof(binding.copy(keyVersion = 2))))
        blocked(SelectedEncryptionPreflightBlock.RECOVERABILITY_UNVERIFIED, open(c, recovery = SelectedEncryptionRecoverabilityRead.Missing))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_UNVERIFIED, open(c, descriptor = SelectedCiphertextDescriptorRead.Missing))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_UNVERIFIED, open(c, descriptor = SelectedCiphertextDescriptorRead.Unavailable))
        val changedOp = c.copy(intent = c.intent.copy(operationId = UUID.randomUUID()))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH, open(c, descriptor = descriptor(changedOp)))
        val changedSelection = c.copy(intent = c.intent.copy(selection = c.intent.selection.copy(
            owner = c.intent.selection.owner.copy(relativePath = "different.bin"))))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH, open(c, descriptor = descriptor(changedSelection)))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH, open(c.copy(operation = TinkSelectedOperation.OPEN)))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH, open(c,
            descriptor = descriptor(c.copy(key = binding.copy(keyVersion = 2)))))
    }

    @Test fun descriptorAndCurrentCiphertextMustMatchExactStandardLengthAndDigest() {
        val c = creation()
        val n = c.expectedBytes!!
        blocked(SelectedEncryptionPreflightBlock.STANDARD_MISMATCH, open(c, descriptor = descriptor(c, id = "unreviewed")))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH, open(c, descriptor = descriptor(c, bytes = n + 1)))
        blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH, open(c, descriptor = descriptor(c, hash = "not-a-digest")))
        blocked(SelectedEncryptionPreflightBlock.CIPHERTEXT_UNVERIFIED, open(c, ciphertext = SelectedCiphertextRead.Unavailable))
        blocked(SelectedEncryptionPreflightBlock.CIPHERTEXT_MISMATCH, open(c, ciphertext = SelectedCiphertextRead.Verified(n - 1, cipherHash)))
        blocked(SelectedEncryptionPreflightBlock.CIPHERTEXT_MISMATCH, open(c, ciphertext = SelectedCiphertextRead.Verified(n, "d".repeat(64))))
        val empty = creation(intent(0))
        val ready = open(empty) as SelectedEncryptionPreflightResult.ReadyForReview
        assertEquals(0L, ready.outputBytes) // exact authenticated empty stream still has ciphertext overhead
        assertTrue(ready.inputBytes > 0)
    }
}
