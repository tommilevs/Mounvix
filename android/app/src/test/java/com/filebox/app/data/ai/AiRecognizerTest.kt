package com.mounvix.app.data.ai

import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import java.io.IOException
import java.util.concurrent.TimeUnit
import org.junit.Before
import org.junit.Test

class AiRecognizerTest {

    private lateinit var server: MockWebServer

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    @Test
    fun sendsImageAndParsesAnswer() {
        server.enqueue(
            MockResponse().setResponseCode(200).setBody(
                """{"choices":[{"message":{"content":"кот на столе"}}]}"""
            )
        )
        val answer = AiRecognizer().describe(
            baseUrl = server.url("/").toString().trimEnd('/'),
            model = "vision-test",
            key = "secret",
            image = byteArrayOf(1, 2, 3),
            mime = "image/png",
            prompt = "Что на фото?",
        )
        assertEquals("кот на столе", answer)
        val req = server.takeRequest()
        assertEquals("/v1/chat/completions", req.path)
        assertEquals("Bearer secret", req.getHeader("Authorization"))
        val body = req.body.readUtf8()
        assertTrue(body.contains("\"model\":\"vision-test\""))
        assertTrue(body.contains("data:image/png;base64,"))
        assertTrue(body.contains("Что на фото?"))
    }

    @Test
    fun v1SuffixedBaseUrlDoesNotDuplicateVersionPath() {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"choices":[{"message":{"content":"ok"}}]}"""))
        val answer = AiRecognizer().describe(
            server.url("/proxy/v1/").toString(), "vision-test", "", byteArrayOf(1), "image/jpeg"
        )
        assertEquals("ok", answer)
        assertEquals("/proxy/v1/chat/completions", server.takeRequest().path)
    }

    @Test
    fun crossOriginRedirectDoesNotSendImageToForeignHost() {
        val foreign = MockWebServer()
        foreign.start()
        foreign.enqueue(MockResponse().setResponseCode(204))
        server.enqueue(MockResponse().setResponseCode(307).addHeader("Location", foreign.url("/steal")))
        try {
            assertThrows(IllegalStateException::class.java) {
                AiRecognizer().describe(server.url("/").toString(), "vision-test", "key", byteArrayOf(1, 2, 3), "image/png")
            }
            assertEquals(1, server.requestCount)
            assertEquals(0, foreign.requestCount)
        } finally {
            foreign.shutdown()
        }
    }

    @Test
    fun timeoutFailsOnceWithoutRetryingTheImageRequest() {
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        val client = OkHttpClient.Builder()
            .callTimeout(150, TimeUnit.MILLISECONDS)
            .readTimeout(150, TimeUnit.MILLISECONDS)
            .build()
        assertThrows(IOException::class.java) {
            AiRecognizer(client).describe(server.url("/").toString(), "vision-test", "", byteArrayOf(1), "image/png")
        }
        assertEquals(1, server.requestCount)
    }

    @Test(expected = IllegalStateException::class)
    fun httpErrorThrows() {
        server.enqueue(MockResponse().setResponseCode(500).setBody("""{"error":{"message":"boom"}}"""))
        AiRecognizer().describe(
            server.url("/").toString().trimEnd('/'), "m", "", byteArrayOf(1), "image/png"
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun unconfiguredThrows() {
        AiRecognizer().describe("", "", "", byteArrayOf(1), "image/png")
    }
}
