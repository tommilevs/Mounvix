package com.mounvix.app.data.folderpair

/** Evidence inputs from a future independent trusted verifier only. No
 * producer, key handle, key bytes, serialization, or test recovery routine.
 * Matching labels/primary IDs are not evidence of exact key presence.
 */
internal sealed interface SelectedEncryptionKeyRead {
    data object Missing : SelectedEncryptionKeyRead
    data object Unavailable : SelectedEncryptionKeyRead
    class Verified(val binding: TinkEnrolledKeyBinding, val standardId: String) : SelectedEncryptionKeyRead
}

/** Positive evidence requires independent recovery of the exact enrolled
 * key AND a verified durable creation-descriptor retention/recovery mechanism
 * across restart, using the reviewed provider. For a new seal this is a
 * prerequisite, not proof the not-yet-created descriptor was persisted.
 * The caller must attest it remains valid for this exact binding; the
 * actual future operation must verify its own descriptor before release.
 * This type performs no drill or inference from local key presence.
 */
internal sealed interface SelectedEncryptionRecoverabilityRead {
    data object Missing : SelectedEncryptionRecoverabilityRead
    data object Unavailable : SelectedEncryptionRecoverabilityRead
    class Verified(val binding: TinkEnrolledKeyBinding, val standardId: String,
                   val verifiedAtMs: Long) : SelectedEncryptionRecoverabilityRead
}

/** A trusted independent durable descriptor read must authenticate the
 * entire original SEAL operation, exact key binding, standard and ciphertext
 * length/hash. A quarantine receipt or visible stage alone is NOT enough.
 * No format, migration, persistence, path or receipt authority is defined.
 */
internal sealed interface SelectedCiphertextDescriptorRead {
    data object Missing : SelectedCiphertextDescriptorRead
    data object Unavailable : SelectedCiphertextDescriptorRead
    class Verified(val creation: EncryptionQuarantineSpec, val standardId: String,
                   val ciphertextBytes: Long, val ciphertextSha256: String) : SelectedCiphertextDescriptorRead
}

/** Exact current independently verified ciphertext bytes, not a mere size,
 * unverified listing or inferred absence. No source stream is accepted.
 */
internal sealed interface SelectedCiphertextRead {
    data object Unavailable : SelectedCiphertextRead
    class Verified(val bytes: Long, val sha256: String) : SelectedCiphertextRead
}

internal enum class SelectedEncryptionPreflightBlock {
    OPT_IN_REQUIRED, PROFILE_MISMATCH, SOURCE_UNVERIFIED, LIMIT,
    KEY_UNVERIFIED, KEY_MISMATCH, STANDARD_MISMATCH,
    RECOVERABILITY_UNVERIFIED, RECOVERABILITY_MISMATCH,
    DESCRIPTOR_UNVERIFIED, DESCRIPTOR_MISMATCH, CIPHERTEXT_UNVERIFIED, CIPHERTEXT_MISMATCH,
    QUARANTINE_RESIDUAL, QUARANTINE_UNSUPPORTED, QUARANTINE_UNAVAILABLE
}

internal sealed interface SelectedEncryptionPreflightResult {
    data class Blocked(val reason: SelectedEncryptionPreflightBlock) : SelectedEncryptionPreflightResult
    /** Advisory sizes only; not a key handle, recovery success, operation
     * claim, authorization, destination, descriptor or executable token.
     */
    data class ReadyForReview(val operation: TinkSelectedOperation, val inputBytes: Long,
                              val outputBytes: Long) : SelectedEncryptionPreflightResult
}

/** Pure preflight for explicit selected-file encryption/recovery. The
 * current trusted provider/atomic claim authorities and private quarantine
 * must still independently revalidate at actual use. No implementation
 * produces the positive recovery evidence in production; default remains
 * disabled. No key access, crypto operation, store or provider is invoked.
 */
internal object SelectedEncryptionRecoveryPreflight {
    fun seal(
        intent: SelectedFileEncryptionIntent,
        currentProfileKey: String?,
        currentSource: CacheSourceObservation?,
        expectedBinding: TinkEnrolledKeyBinding?,
        key: SelectedEncryptionKeyRead,
        recoverability: SelectedEncryptionRecoverabilityRead,
        quarantine: EncryptionQuarantineRecovery,
        nowMs: Long,
        explicitOptIn: Boolean = false
    ): SelectedEncryptionPreflightResult {
        if (!explicitOptIn || !intent.explicitlySelected) return blocked(SelectedEncryptionPreflightBlock.OPT_IN_REQUIRED)
        val profile = currentProfileKey ?: return blocked(SelectedEncryptionPreflightBlock.PROFILE_MISMATCH)
        if (profile != intent.selection.owner.profileKey) return blocked(SelectedEncryptionPreflightBlock.PROFILE_MISMATCH)
        if (!intent.admitted(profile, currentSource)) return blocked(SelectedEncryptionPreflightBlock.SOURCE_UNVERIFIED)
        val plainBytes = intent.selection.version.sizeBytes
        val cipherBytes = TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(plainBytes)
            ?: return blocked(SelectedEncryptionPreflightBlock.LIMIT)
        val binding = expectedBinding ?: return blocked(SelectedEncryptionPreflightBlock.KEY_UNVERIFIED)
        if (binding.profileKey != profile) return blocked(SelectedEncryptionPreflightBlock.PROFILE_MISMATCH)
        prerequisites(binding, key, recoverability, quarantine, nowMs)?.let { return blocked(it) }
        return SelectedEncryptionPreflightResult.ReadyForReview(TinkSelectedOperation.SEAL, plainBytes, cipherBytes)
    }

    /** Recovery must retain the original creation operationId, selection and
     * old exact key. Do not generate a new creation intent or require the
     * original plaintext source to still exist. Authentication is a later,
     * separate vetted provider step, never established by SHA metadata.
     */
    fun open(
        expectedCreation: EncryptionQuarantineSpec,
        currentProfileKey: String?,
        descriptor: SelectedCiphertextDescriptorRead,
        ciphertext: SelectedCiphertextRead,
        key: SelectedEncryptionKeyRead,
        recoverability: SelectedEncryptionRecoverabilityRead,
        quarantine: EncryptionQuarantineRecovery,
        nowMs: Long,
        explicitOptIn: Boolean = false
    ): SelectedEncryptionPreflightResult {
        if (!explicitOptIn || !expectedCreation.intent.explicitlySelected)
            return blocked(SelectedEncryptionPreflightBlock.OPT_IN_REQUIRED)
        if (currentProfileKey != expectedCreation.key.profileKey ||
            currentProfileKey != expectedCreation.intent.selection.owner.profileKey)
            return blocked(SelectedEncryptionPreflightBlock.PROFILE_MISMATCH)
        if (expectedCreation.operation != TinkSelectedOperation.SEAL)
            return blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH)
        val plainBytes = expectedCreation.intent.selection.version.sizeBytes
        val cipherBytes = TinkSelectedFileEncryptionProvider.expectedCiphertextBytes(plainBytes)
            ?: return blocked(SelectedEncryptionPreflightBlock.LIMIT)
        val original = descriptor as? SelectedCiphertextDescriptorRead.Verified
            ?: return blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_UNVERIFIED)
        if (original.standardId != TinkSelectedFileEncryptionProvider.REVIEWED_STANDARD_ID)
            return blocked(SelectedEncryptionPreflightBlock.STANDARD_MISMATCH)
        if (original.creation != expectedCreation || original.ciphertextBytes != cipherBytes ||
            !FolderPairDemoConfig.validProfileKey(original.ciphertextSha256))
            return blocked(SelectedEncryptionPreflightBlock.DESCRIPTOR_MISMATCH)
        val observed = ciphertext as? SelectedCiphertextRead.Verified
            ?: return blocked(SelectedEncryptionPreflightBlock.CIPHERTEXT_UNVERIFIED)
        if (observed.bytes != cipherBytes || observed.sha256 != original.ciphertextSha256)
            return blocked(SelectedEncryptionPreflightBlock.CIPHERTEXT_MISMATCH)
        prerequisites(expectedCreation.key, key, recoverability, quarantine, nowMs)?.let { return blocked(it) }
        return SelectedEncryptionPreflightResult.ReadyForReview(TinkSelectedOperation.OPEN, cipherBytes, plainBytes)
    }

    private fun prerequisites(
        binding: TinkEnrolledKeyBinding,
        key: SelectedEncryptionKeyRead,
        recovery: SelectedEncryptionRecoverabilityRead,
        quarantine: EncryptionQuarantineRecovery,
        nowMs: Long
    ): SelectedEncryptionPreflightBlock? {
        val current = key as? SelectedEncryptionKeyRead.Verified ?: return SelectedEncryptionPreflightBlock.KEY_UNVERIFIED
        if (current.binding != binding) return SelectedEncryptionPreflightBlock.KEY_MISMATCH
        if (current.standardId != TinkSelectedFileEncryptionProvider.REVIEWED_STANDARD_ID)
            return SelectedEncryptionPreflightBlock.STANDARD_MISMATCH
        val proof = recovery as? SelectedEncryptionRecoverabilityRead.Verified
            ?: return SelectedEncryptionPreflightBlock.RECOVERABILITY_UNVERIFIED
        if (proof.binding != binding) return SelectedEncryptionPreflightBlock.RECOVERABILITY_MISMATCH
        if (proof.standardId != TinkSelectedFileEncryptionProvider.REVIEWED_STANDARD_ID)
            return SelectedEncryptionPreflightBlock.STANDARD_MISMATCH
        if (!validScheduleTime(nowMs) || !validScheduleTime(proof.verifiedAtMs) || proof.verifiedAtMs > nowMs)
            return SelectedEncryptionPreflightBlock.RECOVERABILITY_UNVERIFIED
        return when (quarantine) {
            EncryptionQuarantineRecovery.EMPTY -> null
            EncryptionQuarantineRecovery.RESIDUAL -> SelectedEncryptionPreflightBlock.QUARANTINE_RESIDUAL
            EncryptionQuarantineRecovery.UNSUPPORTED -> SelectedEncryptionPreflightBlock.QUARANTINE_UNSUPPORTED
            EncryptionQuarantineRecovery.UNAVAILABLE -> SelectedEncryptionPreflightBlock.QUARANTINE_UNAVAILABLE
        }
    }

    private fun blocked(reason: SelectedEncryptionPreflightBlock) = SelectedEncryptionPreflightResult.Blocked(reason)
}
