package com.mounvix.app.data.source

import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import kotlinx.coroutines.runBlocking
import org.junit.Test

class MounvixPreviewClientTest {
    @Test
    fun derivesApiOnlyFromExplicitMounvixWebDavRootSuffix() {
        val server = MockWebServer()
        server.start()
        try {
            val source = WebDavStorageSource(
                WebDavServer(baseUrl = server.url("/mounvix/dav/share/").toString(), user = "alice", password = "secret")
            )
            val client = source.mounvixPreviewClient()
            assertNotNull(client)
            assertNull(WebDavStorageSource(WebDavServer(server.url("/dav/").toString())).mounvixPreviewClient())
            assertNull(WebDavStorageSource(WebDavServer(server.url("/generic/share/").toString())).mounvixPreviewClient())
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun capabilityProbeUsesMountPathAuthAndRejectsRedirect() = runBlocking {
        val server = MockWebServer()
        server.enqueue(MockResponse().setResponseCode(302).addHeader("Location", "https://attacker.example/steal"))
        server.start()
        try {
            val source = WebDavStorageSource(
                WebDavServer(baseUrl = server.url("/mounvix/dav/share/").toString(), user = "alice", password = "secret")
            )
            val client = requireNotNull(source.mounvixPreviewClient())
            val result = client.capabilities("Mounvix/clip one.mp4")
            assertNull(result)
            val request = server.takeRequest()
            assertEquals("/mounvix/api/v1/media/capabilities?root=share&path=Mounvix%2Fclip%20one.mp4", request.path)
            assertEquals("Basic YWxpY2U6c2VjcmV0", request.getHeader("Authorization"))
            assertEquals(server.url("/").toString().trimEnd('/'), request.getHeader("Origin"))
            assertFalse(server.requestCount > 1)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun redirectNeverContactsOtherOriginOrForwardsAuthorization() = runBlocking {
        val origin = MockWebServer()
        val foreign = MockWebServer()
        foreign.start()
        origin.enqueue(MockResponse().setResponseCode(307).addHeader("Location", foreign.url("/stolen")))
        origin.start()
        try {
            val source = WebDavStorageSource(
                WebDavServer(baseUrl = origin.url("/dav/share").toString(), user = "alice", password = "secret")
            )
            assertNull(requireNotNull(source.mounvixPreviewClient()).capabilities("clip.mp4"))
            assertEquals("Basic YWxpY2U6c2VjcmV0", origin.takeRequest().getHeader("Authorization"))
            assertEquals(1, origin.requestCount)
            assertEquals(0, foreign.requestCount)
        } finally {
            origin.shutdown()
            foreign.shutdown()
        }
    }

    @Test
    fun selectorSendsExactlyTwoBoundedJpegsAndRequiresStrictIndex() = runBlocking {
        val server = MockWebServer()
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"index":1}"""))
        server.start()
        try {
            val source = WebDavStorageSource(WebDavServer(server.url("/dav/share").toString()))
            val client = requireNotNull(source.mounvixPreviewClient())
            val first = byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 1, 0xff.toByte(), 0xd9.toByte())
            val second = byteArrayOf(0xff.toByte(), 0xd8.toByte(), 0xff.toByte(), 2, 0xff.toByte(), 0xd9.toByte())

            assertEquals(1, client.selectFrame("clip.mp4", SourceRevision(10, 20), listOf(first, second)))
            val request = server.takeRequest()
            assertEquals("/api/v1/thumbs/select", request.path)
            val json = org.json.JSONObject(request.body.readUtf8())
            val candidates = json.getJSONArray("candidates")
            assertEquals(2, candidates.length())
            assertEquals(first.toList(), java.util.Base64.getDecoder().decode(candidates.getString(0)).toList())
            assertEquals(second.toList(), java.util.Base64.getDecoder().decode(candidates.getString(1)).toList())
            assertEquals("20", json.getString("source_mtime_ns"))
        } finally {
            server.shutdown()
        }

        val rejectedServer = MockWebServer()
        rejectedServer.start()
        try {
            val client = requireNotNull(
                WebDavStorageSource(WebDavServer(rejectedServer.url("/dav/share").toString())).mounvixPreviewClient()
            )
            assertNull(client.selectFrame("clip.mp4", SourceRevision(10, 20), listOf(byteArrayOf())))
            assertEquals(0, rejectedServer.requestCount)
        } finally {
            rejectedServer.shutdown()
        }
    }

    @Test
    fun capabilityParsesExactSourceRevision() = runBlocking {
        val server = MockWebServer()
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"video_preview_upload":true,"ai_video_selection":false,"source_size":123,"source_mtime_ns":"9876543210"}"""))
        server.start()
        try {
            val source = WebDavStorageSource(
                WebDavServer(baseUrl = server.url("/dav/share").toString(), user = "a", password = "b")
            )
            val capability = requireNotNull(source.mounvixPreviewClient()).capabilities("clip.mp4")
            assertTrue(capability?.videoPreviewUpload == true)
            assertEquals(123L, capability?.sourceSize)
            assertEquals(9_876_543_210L, capability?.sourceMtimeNs)
        } finally {
            server.shutdown()
        }
    }
}
