package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test

class PreviewEnvironmentSamplerTest {
    private val wifi = PreviewTransportObservation(wifi = true, other = false, notVpn = true)
    private val cell = PreviewTransportObservation(wifi = false, other = true, notVpn = true)

    private fun sample(
        first: String? = "A", second: String? = first,
        firstCaps: PreviewTransportObservation? = wifi, secondCaps: PreviewTransportObservation? = firstCaps,
        start: Long = 1_000_000, end: Long = start + 10, duration: Long = end - start,
        charge: () -> ObservedTruth = { ObservedTruth.YES }
    ): PreviewEnvironment? {
        var wallReads = 0
        var elapsedReads = 0
        var networkReads = 0
        var capsReads = 0
        return PreviewEnvironmentSampler.sample(
            { if (wallReads++ == 0) start else end },
            { if (elapsedReads++ == 0) 100 else 100 + duration },
            { if (networkReads++ == 0) first else second },
            { if (capsReads++ == 0) firstCaps else secondCaps },
            charge)
    }

    @Test fun stableAndAmbiguousTransportSamples() {
        val observed = sample()!!
        assertEquals(1_000_000, observed.observedAtMs)
        assertEquals(ObservedTruth.YES, observed.wifi)
        assertEquals(ObservedTruth.YES, observed.charging)
        assertEquals(SsidObservation.Unknown, observed.ssid)
        assertEquals(ObservedTruth.NO, sample(firstCaps = cell)!!.wifi)
        assertEquals(ObservedTruth.NO, sample(first = null)!!.wifi)
        for (caps in listOf(null, wifi.copy(other = true), wifi.copy(notVpn = false),
            cell.copy(notVpn = false), PreviewTransportObservation(false, false, true))) {
            assertEquals(ObservedTruth.UNKNOWN, sample(firstCaps = caps)!!.wifi)
        }
    }

    @Test fun changedNetworkCapabilitiesAndPermissionFailuresAreUnverified() {
        assertEquals(ObservedTruth.UNKNOWN, sample(second = "B")!!.wifi)
        assertEquals(ObservedTruth.UNKNOWN, sample(second = null)!!.wifi)
        assertEquals(ObservedTruth.UNKNOWN, sample(secondCaps = cell)!!.wifi)
        assertEquals(ObservedTruth.UNKNOWN, sample(secondCaps = null)!!.wifi)
        assertEquals(ObservedTruth.UNKNOWN, sample(charge = { throw SecurityException() })!!.charging)
        val denied = PreviewEnvironmentSampler.sample<String>(
            { 1000 }, { 100 }, { throw SecurityException() }, { wifi }, { ObservedTruth.YES })!!
        assertEquals(ObservedTruth.UNKNOWN, denied.wifi)
        val capsDenied = PreviewEnvironmentSampler.sample(
            { 1000 }, { 100 }, { "A" }, { throw SecurityException() }, { ObservedTruth.YES })!!
        assertEquals(ObservedTruth.UNKNOWN, capsDenied.wifi)
    }

    @Test fun oldestTimestampCannotRelabelSlowOrInvalidObservationFresh() {
        val slow = sample(end = 1_030_001)!!
        assertEquals(1_000_000, slow.observedAtMs)
        val id = PairIdentity("fixture", "left", "right")
        val policy = FolderPairPreviewSchedulePolicy(id, PairDirection.BIDIRECTIONAL,
            FolderPairRuleSettings.create(id), enabled = true, fallbackIntervalMs = 900_000)
        val state = PreviewScheduleLifecycle.initialize(policy, 0)
        val decision = policy.evaluate(state, slow, 1_030_001)
        assertTrue(decision is PreviewScheduleDecision.Wait)
        assertEquals(ScheduleReason.ENVIRONMENT_STALE, (decision as PreviewScheduleDecision.Wait).reason)
        assertNull(sample(start = -1))
        assertNull(sample(end = SCHEDULE_MAX_TIME + 1))
        assertNull(sample(end = 999_999))
        assertNull(sample(duration = -1))
        assertNull(sample(end = 1_000_005, duration = 100))
        assertEquals(999_999, sample(end = 1_000_005, duration = 6)!!.observedAtMs)
    }
}
