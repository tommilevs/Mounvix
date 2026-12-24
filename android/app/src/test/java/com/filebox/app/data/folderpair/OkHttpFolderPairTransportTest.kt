package com.mounvix.app.data.folderpair

import okhttp3.Credentials
import okhttp3.Interceptor
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.net.URI

class OkHttpFolderPairTransportTest {
    private val base = URI("https://fixture.invalid/dav/root/")
    private val path = URI("https://fixture.invalid/dav/root/a%2Bb")
    private fun request(uri: URI = path, depth: Int = 0, cap: Int = 1024, timeout: Int = 1000) =
        WebDavPropfindRequest(uri, depth, PROPFIND_BODY, timeout, cap)
    private fun response(request: Request, code: Int, body: String, encoding: String? = null): Response {
        val b = Response.Builder().request(request).protocol(Protocol.HTTP_1_1)
            .code(code).message("fixture").body(body.toResponseBody())
            .header("X-Asserted-Root", "untrusted").header("DAV", "1")
        if (encoding != null) b.header("Content-Encoding", encoding)
        return b.build()
    }
    private fun transport(code: Int = 207, body: String = "fixture",
                          verifier: DavResponseProofVerifier? = null,
                          onRequest: (Request) -> Unit = {}) =
        OkHttpFolderPairTransport.fixture(base, "fixture", "only-test", verifier, Interceptor { chain ->
            onRequest(chain.request())
            response(chain.request(), code, body)
        })

    @Test fun genericStatusAndHeadersCannotProveRootListingOrAbsence() {
        for (code in listOf(207, 404, 401, 403, 429, 500, 503)) {
            transport(code).propfind(request(depth = 1), InventoryCancellation.NONE).use { r ->
                assertEquals(code, r.statusCode)
                assertNull(r.verifiedRootId)
                assertFalse(r.authoritativeNotFound)
                assertFalse(r.completeDepthListing)
            }
        }
        transport(404).propfind(request(), InventoryCancellation.NONE).use { assertFalse(it.authoritativeNotFound) }
    }

    @Test fun exactReadOnlyRequestAuthAndRootScope() {
        var requests = 0
        val t = transport(onRequest = {
            requests++
            assertEquals("PROPFIND", it.method)
            assertEquals("/dav/root/a%2Bb", it.url.encodedPath)
            assertEquals("0", it.header("Depth"))
            assertEquals("identity", it.header("Accept-Encoding"))
            assertEquals(Credentials.basic("fixture", "only-test"), it.header("Authorization"))
        })
        t.propfind(request(), InventoryCancellation.NONE).close()
        for (uri in listOf("https://foreign.invalid/dav/root/a", "http://fixture.invalid/dav/root/a",
            "https://fixture.invalid/dav/rootX/a", "https://fixture.invalid/dav/root/a%2fb",
            "https://fixture.invalid/dav/root/a?x=1", "https://fixture.invalid/dav/root/../a")) {
            assertThrows(IOException::class.java) { t.propfind(request(URI(uri)), InventoryCancellation.NONE) }
        }
        assertThrows(IOException::class.java) { t.propfind(request(depth = 2), InventoryCancellation.NONE) }
        assertEquals(1, requests)
    }

    @Test fun verifiedEvidenceIsResponseBoundAndStatusScoped() {
        var verified = 0
        val verifier = DavResponseProofVerifier { input ->
            verified++
            assertEquals(path, input.uri)
            assertEquals(64, input.decodedBodySha256.length)
            assertEquals("untrusted", input.headers.entries.first { it.key.equals("X-Asserted-Root", true) }.value.single())
            DavResponseProof("test-verified-root", true, true)
        }
        transport(404, verifier = verifier).propfind(request(), InventoryCancellation.NONE).use {
            assertEquals("test-verified-root", it.verifiedRootId)
            assertTrue(it.authoritativeNotFound)
            assertFalse(it.completeDepthListing)
        }
        transport(207, verifier = verifier).propfind(request(depth = 1), InventoryCancellation.NONE).use {
            assertTrue(it.completeDepthListing)
            assertFalse(it.authoritativeNotFound)
        }
        transport(401, verifier = verifier).propfind(request(), InventoryCancellation.NONE).use {
            assertNull(it.verifiedRootId)
        }
        assertEquals(2, verified)
    }

    @Test fun redirectNeverProvesAnythingAndDoesNotFollow() {
        var count = 0
        val t = OkHttpFolderPairTransport.fixture(base, "fixture", "", DavResponseProofVerifier {
            error("redirect proof must not run")
        }, Interceptor { chain ->
            count++
            response(chain.request(), 302, "").newBuilder().header("Location", "https://foreign.invalid/").build()
        })
        t.propfind(request(), InventoryCancellation.NONE).use {
            assertTrue(it.redirected)
            assertEquals(302, it.statusCode)
            assertNull(it.verifiedRootId)
        }
        assertEquals(1, count)
    }

    @Test fun byteBudgetEncodingCancellationAndErrorsFailClosed() {
        val large = transport(body = "a".repeat(256))
        assertThrows(IOException::class.java) { large.propfind(request(cap = 128), InventoryCancellation.NONE) }
        val zip = OkHttpFolderPairTransport.fixture(base, "", "", interceptor = Interceptor { chain ->
            response(chain.request(), 207, "fixture", "gzip")
        })
        assertThrows(IOException::class.java) { zip.propfind(request(), InventoryCancellation.NONE) }
        var started = false
        val failure = OkHttpFolderPairTransport.fixture(base, "", "", interceptor = Interceptor {
            started = true
            throw IOException("synthetic transport error")
        })
        assertThrows(IOException::class.java) { failure.propfind(request(), InventoryCancellation { true }) }
        assertFalse(started)
        assertThrows(IOException::class.java) { failure.propfind(request(), InventoryCancellation.NONE) }
        assertTrue(started)
        assertThrows(IllegalArgumentException::class.java) { OkHttpFolderPairTransport(URI("http://fixture.invalid/"), "", "") }
    }
}
