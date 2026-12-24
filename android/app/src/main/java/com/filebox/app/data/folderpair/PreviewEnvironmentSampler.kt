package com.mounvix.app.data.folderpair

/** Snapshot of one active network's public transport classification. No
 * SSID, network identifiers, endpoint checks or claims of route authority.
 */
internal data class PreviewTransportObservation(
    val wifi: Boolean,
    val other: Boolean,
    val notVpn: Boolean
) {
    fun wifiTruth(): ObservedTruth = when {
        !notVpn || wifi && other -> ObservedTruth.UNKNOWN
        wifi -> ObservedTruth.YES
        other -> ObservedTruth.NO
        else -> ObservedTruth.UNKNOWN
    }
}

/** Bounded, synchronous, read-only observation. The oldest observation time
 * is retained, and elapsed time cannot be hidden by wall-clock rollback.
 * Two matching network snapshots are evidence only for this sample, not a
 * persistent connection or guarantee of atomic network state.
 */
internal object PreviewEnvironmentSampler {
    private data class NetworkSample<N : Any>(val active: N?, val transport: PreviewTransportObservation?)

    fun <N : Any> sample(
        wallClock: () -> Long,
        elapsedClock: () -> Long,
        activeNetwork: () -> N?,
        transports: (N) -> PreviewTransportObservation?,
        charging: () -> ObservedTruth
    ): PreviewEnvironment? {
        val start = wallClock()
        val elapsedStart = elapsedClock()
        if (!validScheduleTime(start) || elapsedStart < 0) return null
        fun network(): NetworkSample<N>? = try {
            val active = activeNetwork()
            NetworkSample(active, active?.let(transports))
        } catch (_: RuntimeException) { null }
        val first = network()
        val charge = try { charging() } catch (_: RuntimeException) { ObservedTruth.UNKNOWN }
        val second = network()
        val elapsedEnd = elapsedClock()
        val end = wallClock()
        if (!validScheduleTime(end) || end < start || elapsedEnd < elapsedStart) return null
        val duration = elapsedEnd - elapsedStart
        // At most one millisecond difference from independently rounded clocks.
        // Conservatively account for even that difference in observation age.
        if (duration > end - start + 1 || duration > end) return null
        val observedAt = minOf(start, end - duration)
        val wifi = when {
            first == null || second == null || first != second -> ObservedTruth.UNKNOWN
            first.active == null -> ObservedTruth.NO
            else -> first.transport?.wifiTruth() ?: ObservedTruth.UNKNOWN
        }
        return PreviewEnvironment(observedAt, wifi, charge, SsidObservation.Unknown)
    }
}
