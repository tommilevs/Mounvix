package com.mounvix.app.data.folderpair

import java.text.Normalizer
import java.util.Locale

/** Lightweight filename-extension groups, not MIME sniffing or media decoding.
 * Unlisted formats remain included by the default unrestricted policy.
 */
internal enum class PairFileType(val extensions: Set<String>) {
    PHOTO(setOf("jpg", "jpeg", "png", "webp", "heic", "heif", "dng")),
    VIDEO(setOf("mp4", "mkv", "mov", "avi", "webm", "m4v")),
    AUDIO(setOf("mp3", "m4a", "aac", "flac", "wav", "ogg")),
    DOCUMENT(setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt")),
    ARCHIVE(setOf("zip", "7z", "rar", "tar", "gz"))
}

/** Existing EXIF-only modes retain their names and strict semantics.
 * Explicit new modes permit only verified-absent EXIF to use bounded UTC mtime.
 */
internal enum class PairDateGrouping {
    NONE, EXIF_YEAR_MONTH, EXIF_YEAR_MONTH_DAY,
    EXIF_OR_MTIME_YEAR_MONTH, EXIF_OR_MTIME_YEAR_MONTH_DAY;

    val allowsMtimeFallback: Boolean get() =
        this == EXIF_OR_MTIME_YEAR_MONTH || this == EXIF_OR_MTIME_YEAR_MONTH_DAY
    val includesDay: Boolean get() =
        this == EXIF_YEAR_MONTH_DAY || this == EXIF_OR_MTIME_YEAR_MONTH_DAY
}
internal enum class RuleEligibility { ELIGIBLE, EXCLUDED, UNKNOWN_METADATA, UNVERIFIED }

/** Pure pair-bound settings. Include groups/extensions are OR; filename masks
 * and size/age criteria additionally apply; any exclusion wins. All values
 * compile to the existing planner's PairFilter, never a second sync engine.
 * Unknown metadata is ineligible, not missing or a reason to delete.
 */
internal class FolderPairRuleSettings private constructor(
    val identity: PairIdentity,
    val filter: PairFilter,
    val grouping: PairDateGrouping
) {
    fun policyFor(base: FolderPairPolicy): FolderPairPolicy {
        require(base.identity == identity)
        return base.copy(filter = filter.snapshot(), allowPreviewTrash = false)
    }

    /** Explain filter eligibility separately from plan actions. The existing
     * planner remains authoritative for conflict, unknown and receipt rules.
     */
    fun eligibility(input: PairPathInput, nowMs: Long): RuleEligibility {
        require(nowMs >= 0)
        if (!FolderPairPlanner.isRelativePath(input.relativePath) ||
            input.left.rootId != identity.leftRootId || input.right.rootId != identity.rightRootId ||
            listOf(input.left, input.right).any { it.quality != EvidenceQuality.VERIFIED || it.observation == PathObservation.Unknown })
            return RuleEligibility.UNVERIFIED
        val versions = listOf(input.left.observation, input.right.observation).mapNotNull { state ->
            (state as? PathObservation.Present)?.version
        }
        // Non-age rejection wins even when timestamp metadata is unknown.
        if (!filter.copy(minAgeMs = null, maxAgeMs = null).permits(input.relativePath, versions, nowMs))
            return RuleEligibility.EXCLUDED
        if (filter.minAgeMs == null && filter.maxAgeMs == null) return RuleEligibility.ELIGIBLE
        if (versions.isEmpty()) return RuleEligibility.UNKNOWN_METADATA
        var uncertain = false
        for (v in versions) {
            val modified = v.modifiedMs
            if (modified == null || modified > nowMs || v.timestampPrecisionMs - 1 > nowMs - modified) {
                uncertain = true
                continue
            }
            val oldest = nowMs - modified
            val youngest = oldest - (v.timestampPrecisionMs - 1)
            val min = filter.minAgeMs
            val max = filter.maxAgeMs
            if (min != null && oldest < min || max != null && youngest > max) return RuleEligibility.EXCLUDED
            if (min != null && youngest < min || max != null && oldest > max) uncertain = true
        }
        return if (uncertain) RuleEligibility.UNKNOWN_METADATA else RuleEligibility.ELIGIBLE
    }

    companion object {
        const val MAX_AGE_DAYS = 36_500L
        fun create(
            identity: PairIdentity,
            includeTypes: Set<PairFileType> = emptySet(),
            excludeTypes: Set<PairFileType> = emptySet(),
            includeExtensions: String = "",
            excludeExtensions: String = "",
            includeMasks: String = "",
            excludeMasks: String = "",
            minKiB: Long? = null,
            maxKiB: Long? = null,
            minAgeDays: Long? = null,
            maxAgeDays: Long? = null,
            grouping: PairDateGrouping = PairDateGrouping.NONE
        ): FolderPairRuleSettings {
            fun ext(input: String, types: Set<PairFileType>): Set<String> =
                (parse(input, 32, 24) { token ->
                    val value = token.removePrefix(".").lowercase(Locale.ROOT)
                    require(value.length in 1..24 && value.all { it in 'a'..'z' || it in '0'..'9' })
                    value
                } + types.flatMap { it.extensions }).also { require(it.size <= 32) }.toSet()
            fun mask(input: String) = parse(input, 16, 64) { token ->
                val normalized = Normalizer.normalize(token, Normalizer.Form.NFC)
                require(normalized.length in 1..64 && normalized.none { it == '/' || it == '\\' || it.isISOControl() })
                normalized
            }
            fun size(value: Long?) = value?.let { require(it in 0..Long.MAX_VALUE / 1024); it * 1024 }
            fun age(value: Long?) = value?.let { require(it in 0..MAX_AGE_DAYS); it * 86_400_000L }
            val filter = PairFilter(ext(includeExtensions, includeTypes), ext(excludeExtensions, excludeTypes),
                mask(includeMasks), mask(excludeMasks), size(minKiB), size(maxKiB), age(minAgeDays), age(maxAgeDays))
            return FolderPairRuleSettings(identity, filter.snapshot(), grouping)
        }

        /** Comma/semicolon lists; reject empty tokens, controls and oversized
         * input instead of silently losing a rule. Masks are literal + * and ?
         * under existing PairFilter wildcard logic (no regex).
         */
        private fun parse(raw: String, maxTokens: Int, maxLength: Int, normalize: (String) -> String): Set<String> {
            require(raw.length <= 2048 && raw.none { it.isISOControl() })
            if (raw.isBlank()) return emptySet()
            val parts = raw.split(',', ';')
            require(parts.size <= maxTokens)
            return parts.map { part ->
                val token = part.trim()
                require(token.length in 1..maxLength + 1)
                normalize(token)
            }.toSet()
        }
    }
}
