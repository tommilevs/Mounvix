package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI

class WebDavFolderPairEndpointTest {
    private val id = "verified-webdav-root"
    private val base = URI("https://example.test/dav/share/")
    private val rootPath = "/dav/share/"
    private val rootRow = row(rootPath, directory = true)
    private fun row(href: String, directory: Boolean = false, size: String = "7",
                    modified: String = "Thu, 01 Jan 1970 00:00:10 GMT"): String =
        "<d:response><d:href>$href</d:href><d:propstat><d:prop><d:resourcetype>" +
            (if (directory) "<d:collection/>" else "") +
            "</d:resourcetype><d:getcontentlength>$size</d:getcontentlength>" +
            "<d:getlastmodified>$modified</d:getlastmodified></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
    private fun multistatus(vararg children: String) =
        """<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">""" +
            children.joinToString("") + "</d:multistatus>"

    private data class Spec(
        val status: Int = 207,
        val xml: String? = null,
        val root: String? = "verified-webdav-root",
        val absent: Boolean = false,
        val complete: Boolean = true,
        val redirected: Boolean = false,
        val effective: URI? = null,
        val declared: Long? = null,
        val bodyOverride: InputStream? = null
    )

    private class Fake(private val reply: (WebDavPropfindRequest) -> Spec) : WebDavPropfindTransport {
        val requests = ArrayList<WebDavPropfindRequest>()
        var closed = 0
        override fun propfind(request: WebDavPropfindRequest, cancellation: InventoryCancellation): WebDavPropfindResponse {
            requests.add(request)
            val spec = reply(request)
            return object : WebDavPropfindResponse {
                override val effectiveUri = spec.effective ?: request.uri
                override val redirected = spec.redirected
                override val statusCode = spec.status
                override val verifiedRootId = spec.root
                override val authoritativeNotFound = spec.absent
                override val completeDepthListing = spec.complete
                override val declaredDecodedBytes = spec.declared
                override val body = spec.bodyOverride ?: spec.xml?.toByteArray(Charsets.UTF_8)?.let { ByteArrayInputStream(it) }
                override fun close() { body?.close(); closed++ }
            }
        }
    }

    private fun endpoint(fake: Fake, limits: WebDavInventoryLimits = WebDavInventoryLimits()) =
        WebDavFolderPairEndpoint(id, base, fake, limits)
    private fun Fake.closedAll() = assertEquals(requests.size, closed)
    private fun rootOr(request: WebDavPropfindRequest, other: () -> Spec): Spec =
        if (request.uri.rawPath == rootPath && request.depth == 0) Spec(xml = multistatus(rootRow)) else other()
    private fun unknown(result: InventoryPathObservation) {
        assertEquals(EvidenceQuality.UNAVAILABLE, result.evidence.quality)
        assertEquals(PathObservation.Unknown, result.evidence.observation)
    }
    private fun incomplete(fake: Fake, limits: WebDavInventoryLimits = WebDavInventoryLimits()) {
        endpoint(fake, limits).openInventory(InventoryCancellation.NONE).use { cursor ->
            val page = cursor.nextPage(500, InventoryCancellation.NONE)
            assertEquals(InventoryListingStatus.INCOMPLETE, page.status)
            assertTrue(page.entries.isEmpty())
        }
        fake.closedAll()
    }

    @Test fun depthOneClientPaginationPreservesPlusSpaceAndPercentAndProbeUsesExactPath() {
        val fake = Fake { q ->
            when {
                q.uri.rawPath == rootPath && q.depth == 0 -> Spec(xml = multistatus(rootRow))
                q.uri.rawPath == rootPath && q.depth == 1 -> Spec(xml = multistatus(rootRow,
                    row("/dav/share/a+b%20c.txt"), row("/dav/share/sub/", directory = true)))
                q.uri.rawPath == "/dav/share/sub/" && q.depth == 1 -> Spec(xml = multistatus(
                    row("/dav/share/sub/", directory = true), row("/dav/share/sub/%25literal.bin", size = "0")))
                q.uri.rawPath == "/dav/share/a%2Bb%20c.txt" && q.depth == 0 ->
                    Spec(xml = multistatus(row("https://example.test/dav/share/a+b%20c.txt")))
                else -> throw IOException("unexpected fixture request")
            }
        }
        val endpoint = endpoint(fake)
        val rows = ArrayList<InventoryListedEntry>()
        endpoint.openInventory(InventoryCancellation.NONE).use { cursor ->
            repeat(8) {
                val page = cursor.nextPage(1, InventoryCancellation.NONE)
                assertTrue(page.entries.size <= 1)
                assertNotEquals(InventoryListingStatus.INCOMPLETE, page.status)
                rows.addAll(page.entries)
                if (page.status == InventoryListingStatus.COMPLETE) return@use
            }
            fail("inventory did not finish")
        }
        assertEquals(listOf("a+b c.txt", "sub", "sub/%literal.bin"), rows.map { it.relativePath })
        assertEquals(listOf(PairEntryKind.FILE, PairEntryKind.DIRECTORY, PairEntryKind.FILE), rows.map { it.kind })
        val evidence = endpoint.observe("a+b c.txt", InventoryCancellation.NONE).evidence
        assertEquals(EvidenceQuality.VERIFIED, evidence.quality)
        val file = (evidence.observation as PathObservation.Present).version!!
        assertEquals(7L, file.sizeBytes)
        assertEquals(10_000L, file.modifiedMs)
        assertEquals(1000L, file.timestampPrecisionMs)
        assertNull(file.sha256)
        assertNull(file.contentRevision)
        assertTrue(fake.requests.all { it.uri.host == "example.test" && it.depth in 0..1 &&
            it.timeoutMs == 15_000 && it.maxResponseBytes <= 1024 * 1024 && it.xmlBody.contains("propfind") })
        fake.closedAll()
    }

    @Test fun verified404RequiresAuthoritativePathProofAndRootBeforeAndAfter() {
        val fake = Fake { q -> rootOr(q) { Spec(status = 404, absent = true) } }
        val result = endpoint(fake).observe("absent.bin", InventoryCancellation.NONE)
        assertEquals(PathObservation.Missing, result.evidence.observation)
        assertEquals(EvidenceQuality.VERIFIED, result.evidence.quality)
        assertEquals(listOf(rootPath, "/dav/share/absent.bin", rootPath), fake.requests.map { it.uri.rawPath })
        fake.closedAll()

        val unverifiable = Fake { q -> rootOr(q) { Spec(status = 404) } }
        unknown(endpoint(unverifiable).observe("absent.bin", InventoryCancellation.NONE))
        unverifiable.closedAll()
        var roots = 0
        val removedRoot = Fake { q ->
            if (q.uri.rawPath == rootPath) {
                if (++roots == 1) Spec(xml = multistatus(rootRow)) else Spec(status = 503)
            } else Spec(status = 404, absent = true)
        }
        unknown(endpoint(removedRoot).observe("absent.bin", InventoryCancellation.NONE))
        removedRoot.closedAll()
    }

    @Test fun authTimeoutServerErrorAndRedirectAreNeverAbsence() {
        for (code in listOf(401, 403, 429, 500, 503, 301, 302)) {
            val fake = Fake { q -> rootOr(q) { Spec(status = code, absent = true) } }
            unknown(endpoint(fake).observe("a", InventoryCancellation.NONE))
            fake.closedAll()
        }
        val timeout = Fake { q -> rootOr(q) { throw java.net.SocketTimeoutException("fixture timeout") } }
        unknown(endpoint(timeout).observe("a", InventoryCancellation.NONE))
        val wrongProof = Fake { q -> rootOr(q) { Spec(status = 404, absent = true, root = "foreign") } }
        unknown(endpoint(wrongProof).observe("a", InventoryCancellation.NONE))
        wrongProof.closedAll()
        val foreign = Fake { q -> rootOr(q) { Spec(status = 404, absent = true, effective = URI("https://evil.invalid/a")) } }
        unknown(endpoint(foreign).observe("a", InventoryCancellation.NONE))
        foreign.closedAll()
        val redirected = Fake { q -> rootOr(q) { Spec(status = 404, absent = true, redirected = true) } }
        unknown(endpoint(redirected).observe("a", InventoryCancellation.NONE))
        redirected.closedAll()
    }

    @Test fun maliciousForeignEscapedAndAmbiguousHrefsRejectEntireListing() {
        for (bad in listOf("https://evil.invalid/dav/share/a", "//evil.invalid/dav/share/a",
                "http://example.test/dav/share/a", "https://example.test:444/dav/share/a",
                "/dav/share-other/a", "/dav/share/a%2Fb", "/dav/share/a%5Cb", "/dav/share/%2e%2e",
                "/dav/share/%252F", "/dav/share/%C0%AF", "/dav/share/a?x=1", "/dav/share/a#frag",
                "/dav/share/sub/deeper", "/dav/share//a", "relative", "/dav/share/%ZZ")) {
            val fake = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow, row(bad))) } }
            incomplete(fake)
            assertTrue(fake.requests.all { it.uri.host == "example.test" })
        }
        val duplicate = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow,
            row("/dav/share/a"), row("/dav/share/%61"))) } }
        incomplete(duplicate)
        val selfMissing = Fake { q -> rootOr(q) { Spec(xml = multistatus(row("/dav/share/a"))) } }
        incomplete(selfMissing)
    }

    @Test fun malformedPropstatsWrongResourceAndMissingSizeNeverInventZeroOrAbsence() {
        val missingSize = "<d:response><d:href>/dav/share/a</d:href><d:propstat><d:prop><d:resourcetype/>" +
            "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        val responseMissing = "<d:response><d:href>/dav/share/a</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>"
        val malformed = listOf(missingSize, responseMissing, row("/dav/share/wrong"),
            row("/dav/share/a", size = "-1"), row("/dav/share/a", size = "99999999999999999999"),
            row("/dav/share/a").replace("HTTP/1.1 200 OK", "HTTP/1.1 403 Forbidden"),
            row("/dav/share/a").replace("</d:prop>", "<d:getcontentlength>8</d:getcontentlength></d:prop>"),
            row("/dav/share/a").replace("<d:resourcetype></d:resourcetype>", ""))
        for (bad in malformed) {
            val fake = Fake { q -> rootOr(q) { Spec(xml = multistatus(bad)) } }
            unknown(endpoint(fake).observe("a", InventoryCancellation.NONE))
            fake.closedAll()
        }
        val zero = Fake { q -> rootOr(q) { Spec(xml = multistatus(row("/dav/share/a", size = "0", modified = "bad date"))) } }
        val result = endpoint(zero).observe("a", InventoryCancellation.NONE)
        val file = (result.evidence.observation as PathObservation.Present).version!!
        assertEquals(0L, file.sizeBytes)
        assertNull(file.modifiedMs)
        zero.closedAll()
    }

    @Test fun xmlDtdEntitiesDepthAndNestedStatusSpoofFailClosed() {
        val external = """<!DOCTYPE d:multistatus [<!ENTITY x SYSTEM "file:///nonexistent-webdav-fixture">]>""" +
            """<d:multistatus xmlns:d="DAV:"><d:response><d:href>&x;</d:href></d:response></d:multistatus>"""
        val internal = """<!DOCTYPE d:multistatus [<!ENTITY x "a">]>""" +
            """<d:multistatus xmlns:d="DAV:"><d:response><d:href>&x;</d:href></d:response></d:multistatus>"""
        val deep = """<d:multistatus xmlns:d="DAV:">""" + "<x>".repeat(40) + "</x>".repeat(40) +
            rootRow + "</d:multistatus>"
        val spoof = multistatus(rootRow, row("/dav/share/a").replace("<d:status>HTTP/1.1 200 OK</d:status>",
            "<x><d:status>HTTP/1.1 200 OK</d:status></x>"))
        for (xml in listOf(external, internal, deep, spoof)) {
            val fake = Fake { q -> rootOr(q) { Spec(xml = xml) } }
            incomplete(fake)
            assertTrue(fake.requests.all { it.uri.host == "example.test" })
        }
    }

    @Test fun bodyEntryBufferRequestAndCompletenessCapsFailWithoutTruncating() {
        val huge = multistatus(rootRow, row("/dav/share/a")) + " ".repeat(1000)
        val cap = WebDavInventoryLimits(maxResponseBytes = 512)
        val streamed = Fake { q -> rootOr(q) { Spec(xml = huge) } }
        incomplete(streamed, cap)
        val declared = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow), declared = 9999) } }
        incomplete(declared, cap)
        val truncated = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow), declared = 400) } }
        incomplete(truncated)
        val tooMany = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow, row("/dav/share/a"), row("/dav/share/b"))) } }
        incomplete(tooMany, WebDavInventoryLimits(maxDirectoryEntries = 1))
        val buffered = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow, row("/dav/share/a"), row("/dav/share/b"))) } }
        incomplete(buffered, WebDavInventoryLimits(maxBufferedEntries = 1))
        val partial = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow), complete = false) } }
        incomplete(partial)
        val requests = Fake { q ->
            when (q.uri.rawPath to q.depth) {
                rootPath to 0 -> Spec(xml = multistatus(rootRow))
                rootPath to 1 -> Spec(xml = multistatus(rootRow, row("/dav/share/sub/", directory = true)))
                "/dav/share/sub/" to 1 -> Spec(xml = multistatus(row("/dav/share/sub/", directory = true)))
                else -> throw IOException("unexpected")
            }
        }
        incomplete(requests, WebDavInventoryLimits(maxRequestsPerTraversal = 3))
    }

    @Test fun cancellationDuringBodyReadClosesResponseAndUnknownResourceNeverTraversed() {
        var cancelled = false
        val wrapped = object : ByteArrayInputStream(multistatus(rootRow, row("/dav/share/a")).toByteArray(Charsets.UTF_8)) {
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                val n = super.read(b, off, len)
                cancelled = true
                return n
            }
        }
        val fake = Fake { q -> rootOr(q) { Spec(bodyOverride = wrapped) } }
        endpoint(fake).openInventory(InventoryCancellation { cancelled }).use { cursor ->
            val page = cursor.nextPage(10, InventoryCancellation { cancelled })
            assertEquals(InventoryListingStatus.INCOMPLETE, page.status)
            assertTrue(page.entries.isEmpty())
        }
        fake.closedAll()
        val otherType = row("/dav/share/link").replace("<d:resourcetype></d:resourcetype>",
            "<d:resourcetype><d:redirectref/></d:resourcetype>")
        val unsupported = Fake { q -> rootOr(q) { Spec(xml = multistatus(rootRow, otherType)) } }
        endpoint(unsupported).openInventory(InventoryCancellation.NONE).use { cursor ->
            val page = cursor.nextPage(10, InventoryCancellation.NONE)
            assertEquals(InventoryListingStatus.COMPLETE, page.status)
            assertEquals(listOf(InventoryListedEntry("link", PairEntryKind.UNSUPPORTED)), page.entries)
        }
        assertTrue(unsupported.requests.none { it.uri.rawPath.endsWith("/link/") })
        unsupported.closedAll()
    }

    @Test fun configurationAndProbeRejectUnsafePathsWithoutTransportCalls() {
        val fake = Fake { throw IOException("no calls expected") }
        for (uri in listOf("http://example.test/dav/share/", "https://user@example.test/dav/share/",
                "https://example.test/dav/share/?x=1", "https://example.test/dav/%2e%2e/",
                "https://example.test/dav/a%2fb/")) {
            try { WebDavFolderPairEndpoint(id, URI(uri), fake); fail("unsafe configuration") }
            catch (_: IllegalArgumentException) {}
        }
        val endpoint = endpoint(fake)
        for (path in listOf("../a", "a\\b", "a//b", "%2F", ".mounvix-volume-id")) {
            unknown(endpoint.observe(path, InventoryCancellation.NONE))
        }
        assertTrue(fake.requests.isEmpty())
    }
}
