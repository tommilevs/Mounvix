package com.mounvix.app.data.source

import okhttp3.Headers
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.Path
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class GuardedZipDownloadClientTest {
    private val payload = "verified synthetic content".toByteArray()
    private val entry = "folder/a.txt"

    private fun zip(bytes: ByteArray = payload, name: String = entry): ByteArray =
        ByteArrayOutputStream().also { out ->
            ZipOutputStream(out).use { zip ->
                val item = ZipEntry(name)
                item.method = ZipEntry.STORED
                item.size = bytes.size.toLong()
                item.compressedSize = item.size
                item.crc = CRC32().also { it.update(bytes) }.value
                zip.putNextEntry(item)
                zip.write(bytes)
                zip.closeEntry()
            }
        }.toByteArray()

    private fun response(bytes: ByteArray, vararg status: String): MockResponse =
        MockResponse().setHeader("Content-Type", "application/zip")
            .setHeader("Trailer", "X-Mounvix-Archive-Status")
            .setChunkedBody(Buffer().write(bytes), 17)
            .setTrailers(Headers.Builder().apply {
                status.forEach { add("X-Mounvix-Archive-Status", it) }
            }.build())

    private fun fixture(block: (MockWebServer, Path, Request) -> Unit) {
        val dir = Files.createTempDirectory("mounvix-zip-client-test").toRealPath()
        try {
            MockWebServer().use { server ->
                server.start(InetAddress.getByName("127.0.0.1"), 0)
                val request = Request.Builder().url(server.url("/api/v1/archive/zip"))
                    .post("{}".toRequestBody("application/json".toMediaType())).build()
                block(server, dir, request)
            }
        } finally { dir.toFile().deleteRecursively() }
    }

    private fun empty(dir: Path) = assertEquals(0, dir.toFile().list()!!.size)

    private fun rejects(block: () -> Unit) {
        try { block(); fail("expected rejection") } catch (_: IOException) {}
    }

    @Test fun exactTrailerAndCrcPublishOnlyVerifiedZip() = fixture { server, dir, request ->
        val bytes = zip()
        server.enqueue(response(bytes, "complete"))
        val client = GuardedZipDownloadClient(OkHttpClient())
        val output = client.download(request, listOf(entry), dir, "selection.zip", GuardedZipDownloadClient.Cancellation())
        assertArrayEquals(bytes, Files.readAllBytes(output))
        assertEquals(listOf("selection.zip"), dir.toFile().list()!!.toList())
        // No overwrite, no second network request.
        rejects { client.download(request, listOf(entry), dir, "selection.zip", GuardedZipDownloadClient.Cancellation()) }
        assertEquals(1, server.requestCount)
        assertArrayEquals(bytes, Files.readAllBytes(output))
    }

    @Test fun missingDuplicatePrematureOrInvalidTrailerNeverPublish() = fixture { server, dir, request ->
        val bytes = zip()
        val client = GuardedZipDownloadClient(OkHttpClient())
        val responses = listOf(response(bytes), response(bytes, "complete", "complete"),
            response(bytes, "failed"), response(bytes, "complete").addHeader("X-Mounvix-Archive-Status", "complete"))
        for (res in responses) {
            server.enqueue(res)
            rejects { client.download(request, listOf(entry), dir, "selection.zip", GuardedZipDownloadClient.Cancellation()) }
            empty(dir)
        }
    }

    @Test fun corruptWrongSelectionOrWireCapNeverPublish() = fixture { server, dir, request ->
        val damaged = zip()
        val dataOffset = damaged.toList().windowed(payload.size).indexOf(payload.toList())
        assertTrue(dataOffset >= 0)
        damaged[dataOffset] = (damaged[dataOffset].toInt() xor 1).toByte()
        val client = GuardedZipDownloadClient(OkHttpClient())
        for (bytes in listOf(damaged, zip(name = "other.txt"), zip().dropLast(1).toByteArray())) {
            server.enqueue(response(bytes, "complete"))
            rejects { client.download(request, listOf(entry), dir, "selection.zip", GuardedZipDownloadClient.Cancellation()) }
            empty(dir)
        }
        server.enqueue(response(zip(), "complete"))
        rejects {
            GuardedZipDownloadClient(OkHttpClient(), 64)
                .download(request, listOf(entry), dir, "selection.zip", GuardedZipDownloadClient.Cancellation())
        }
        empty(dir)
    }

    @Test fun actualCancellationAbortsPartialAndNextCallCanSucceed() = fixture { server, dir, request ->
        val large = zip(ByteArray(64 * 1024))
        server.enqueue(response(large, "complete").throttleBody(1024, 100, TimeUnit.MILLISECONDS))
        val client = GuardedZipDownloadClient(OkHttpClient())
        val cancellation = GuardedZipDownloadClient.Cancellation()
        val executor = Executors.newSingleThreadExecutor()
        try {
            val result = executor.submit<Boolean> {
                try { client.download(request, listOf(entry), dir, "selection.zip", cancellation); false }
                catch (_: IOException) { true }
            }
            assertNotNull(server.takeRequest(3, TimeUnit.SECONDS))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (dir.toFile().listFiles()!!.none { it.length() > 0 } && System.nanoTime() < deadline) Thread.sleep(10)
            assertTrue(dir.toFile().listFiles()!!.any { it.name.endsWith(".partial") && it.length() > 0 })
            cancellation.cancel()
            assertTrue(result.get(3, TimeUnit.SECONDS))
            empty(dir)
            server.enqueue(response(zip(), "complete"))
            assertTrue(Files.exists(client.download(request, listOf(entry), dir, "selection.zip", GuardedZipDownloadClient.Cancellation())))
        } finally { cancellation.cancel(); executor.shutdownNow() }
    }
}
