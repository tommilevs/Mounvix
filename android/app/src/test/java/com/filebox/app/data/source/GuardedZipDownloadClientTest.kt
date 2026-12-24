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
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class GuardedZipDownloadClientTest {
    private val entries = listOf("folder/a.txt", "utf8/ёж.txt")
    // Genuine Go archive/zip emitter fixture: STORE, Modified unix1700000000 UTC,
    // SetMode(0644), payload "verified synthetic content" for both entries.
    private val zip = Base64.getDecoder().decode("UEsDBBQACAAAAKqxblcAAAAAAAAAAAAAAAAMAAkAZm9sZGVyL2EudHh0VVQFAAEA8VNldmVyaWZpZWQgc3ludGhldGljIGNvbnRlbnRQSwcIT4hs5RoAAAAaAAAAUEsDBBQACAgAAKqxblcAAAAAAAAAAAAAAAANAAkAdXRmOC/RkdC2LnR4dFVUBQABAPFTZXZlcmlmaWVkIHN5bnRoZXRpYyBjb250ZW50UEsHCE+IbOUaAAAAGgAAAFBLAQIUAxQACAAAAKqxbldPiGzlGgAAABoAAAAMAAkAAAAAAAAAAACkgQAAAABmb2xkZXIvYS50eHRVVAUAAQDxU2VQSwECFAMUAAgIAACqsW5XT4hs5RoAAAAaAAAADQAJAAAAAAAAAAAApIFdAAAAdXRmOC/RkdC2LnR4dFVUBQABAPFTZVBLBQYAAAAAAgACAIcAAAC7AAAAAAA=")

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
                // MockWebServer.url() canonicalizes the bound address to a hostname.
                // Keep the literal IPv4 bind when cancellation forces a fresh socket;
                // localhost resolution may otherwise select an unbound IPv6 route.
                val request = Request.Builder().url("http://127.0.0.1:${server.port}/api/v1/archive/zip")
                    .post("{}".toRequestBody("application/json".toMediaType())).build()
                block(server, dir, request)
            }
        } finally { dir.toFile().deleteRecursively() }
    }

    private fun loopbackClient(): OkHttpClient = OkHttpClient.Builder()
        .proxy(Proxy.NO_PROXY).build()

    private fun rejects(block: () -> Unit) {
        try { block(); fail("expected rejection") } catch (_: IOException) {}
    }

    // Transport-only seam: actual HTTP + parser, no publication and no fake
    // private-root capability on Windows. The separate platform gate proves denial.
    private fun receive(client: GuardedZipDownloadClient, request: Request, path: Path,
                        cancellation: GuardedZipDownloadClient.Cancellation = GuardedZipDownloadClient.Cancellation(),
                        selected: List<String> = entries) {
        FileChannel.open(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.READ, StandardOpenOption.WRITE).use {
            client.receiveVerified(request, selected, it, cancellation) {}
        }
    }

    @Test fun genuineGoFixtureAndActualTrailerTransport() = fixture { server, dir, request ->
        server.enqueue(response(zip, "complete"))
        val stage = dir.resolve("synthetic.partial")
        receive(GuardedZipDownloadClient(loopbackClient()), request, stage)
        assertArrayEquals(zip, Files.readAllBytes(stage))
        assertEquals(listOf("synthetic.partial"), dir.toFile().list()!!.toList())
    }

    @Test fun missingDuplicatePrematureOrInvalidTrailerRejected() = fixture { server, dir, request ->
        val client = GuardedZipDownloadClient(loopbackClient())
        val responses = listOf(response(zip), response(zip, "complete", "complete"),
            response(zip, "failed"), response(zip, "complete").addHeader("X-Mounvix-Archive-Status", "complete"))
        for ((i, res) in responses.withIndex()) {
            server.enqueue(res)
            val stage = dir.resolve("test-$i.partial")
            rejects { receive(client, request, stage) }
            Files.deleteIfExists(stage) // test-owned synthetic file, not production cleanup
        }
        assertEquals(0, dir.toFile().list()!!.size)
    }

    @Test fun malformedLocalCentralFlagsDescriptorAndOverlapRejectedOverActualHttp() = fixture { server, dir, request ->
        val bad = listOf(
            zip.clone().also { it[30] = 'x'.code.toByte() }, // same-length local name mismatch
            zip.clone().also { it[233] = 'x'.code.toByte() }, // central name mismatch
            zip.clone().also { it[6] = 9; it[195] = 9 }, // encryption flag on both headers
            zip.clone().also { it[77] = 0 }, // descriptor signature
            zip.clone().also { it[85] = 1 }, // descriptor compressed size
            zip.clone().also { it[51] = (it[51].toInt() xor 1).toByte() }, // payload CRC
            zip.clone().also { it[187+38+3] = 0xa1.toByte() }, // Unix symlink
            zip.clone().also { it[187+67+42] = 0 }, // second local offset overlap
            zip.clone().also { it[187+30] = 10 }, // invalid central extra extent
            zip.dropLast(1).toByteArray(),
            byteArrayOf(0) + zip, // hidden prefix invalid exact extent
            // Insert a complete hidden local record before central directory while
            // updating EOCD offset to preserve exact central extent.
            (zip.copyOfRange(0, 187) + zip.copyOfRange(0, 93) + zip.copyOfRange(187, zip.size)).also {
                it[it.size - 6] = 0x18; it[it.size - 5] = 0x01 // central offset 280
            }
        )
        val client = GuardedZipDownloadClient(loopbackClient())
        for ((i, bytes) in bad.withIndex()) {
            server.enqueue(response(bytes, "complete"))
            val stage = dir.resolve("bad-$i.partial")
            rejects { receive(client, request, stage) }
            Files.deleteIfExists(stage)
        }
        server.enqueue(response(zip, "complete"))
        rejects { receive(GuardedZipDownloadClient(loopbackClient(), 64), request, dir.resolve("cap.partial")) }
        assertFalse(Files.exists(dir.resolve("selection.zip")))
        for (name in listOf("a:b", "a. ", "a.", "a /b", "a/../b", "/a", "a\\b")) {
            assertFalse(name, GuardedZipFormat.safeEntry(name))
        }
    }

    @Test fun cancellationActuallyAbortsAndReleasesTransportSlot() = fixture { server, dir, request ->
        // Throttle genuine bytes to hold a request after some body bytes.
        server.enqueue(response(zip, "complete").throttleBody(16, 200, TimeUnit.MILLISECONDS))
        val client = GuardedZipDownloadClient(loopbackClient())
        val cancellation = GuardedZipDownloadClient.Cancellation()
        val executor = Executors.newSingleThreadExecutor()
        val stage = dir.resolve("cancel.partial")
        try {
            val result = executor.submit<Boolean> {
                try { receive(client, request, stage, cancellation); false }
                catch (_: IOException) { true }
            }
            assertNotNull(server.takeRequest(3, TimeUnit.SECONDS))
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while ((!Files.exists(stage) || Files.size(stage) == 0L) && System.nanoTime() < deadline) Thread.sleep(10)
            assertTrue("Cancellation must interrupt a partially received archive",
                Files.size(stage) in 1 until zip.size.toLong())
            cancellation.cancel()
            assertTrue(result.get(3, TimeUnit.SECONDS))
            Files.delete(stage)
            server.enqueue(response(zip, "complete"))
            val next = dir.resolve("next.partial")
            receive(client, request, next)
            assertArrayEquals(zip, Files.readAllBytes(next))
            assertEquals("/api/v1/archive/zip", server.takeRequest(3, TimeUnit.SECONDS)?.path)
            assertFalse(Files.exists(dir.resolve("selection.zip")))
        } finally { cancellation.cancel(); executor.shutdownNow() }
    }

    @Test fun actualPrivateCapabilityOrExplicitUnsupportedDenial() = fixture { server, dir, request ->
        if (!Files.getFileStore(dir).supportsFileAttributeView("posix")) {
            rejects { PrivateZipRoot.admit(PrivateZipRoot.Anchor(dir, 0, 0, 1)) }
            assertEquals(0, dir.toFile().list()!!.size)
            assertEquals(0, server.requestCount)
            return@fixture
        }
        // Test-created namespace only; production UID supplied independently by OS.
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        val uid = Files.getAttribute(dir, "unix:uid") as Int
        val dev = (Files.getAttribute(dir, "unix:dev") as Number).toLong()
        val ino = (Files.getAttribute(dir, "unix:ino") as Number).toLong()
        val anchor = PrivateZipRoot.Anchor(dir, uid, dev, ino)
        rejects { PrivateZipRoot.admit(anchor.copy(trustedProcessUid = if (uid == 0) 1 else 0)) }
        rejects { PrivateZipRoot.admit(anchor.copy(expectedInode = if (ino == 1L) 2L else 1L)) }
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"))
        rejects { PrivateZipRoot.admit(anchor) }
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        val root = PrivateZipRoot.admit(anchor)
        server.enqueue(response(zip, "complete"))
        val client = GuardedZipDownloadClient(loopbackClient())
        val publication = client.download(request, entries, root, "selection.zip", GuardedZipDownloadClient.Cancellation())
        val target = publication.path
        assertTrue(publication.durability in PrivateZipRoot.Durability.values())
        assertEquals(1L, (Files.getAttribute(target, "unix:nlink") as Number).toLong())
        assertArrayEquals(zip, Files.readAllBytes(target))
        assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(target))
        rejects { client.download(request, entries, root, "selection.zip", GuardedZipDownloadClient.Cancellation()) }
        assertEquals(1, server.requestCount)
        server.enqueue(response(zip))
        rejects { client.download(request, entries, root, "bad.zip", GuardedZipDownloadClient.Cancellation()) }
        assertEquals(listOf("selection.zip"), dir.toFile().list()!!.toList())
        server.enqueue(response(zip.clone().also { it[30] = 'x'.code.toByte() }, "complete"))
        rejects { client.download(request, entries, root, "malformed.zip", GuardedZipDownloadClient.Cancellation()) }
        assertEquals(listOf("selection.zip"), dir.toFile().list()!!.toList())
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwxr-xr-x"))
        rejects { root.createStage("later.zip") }
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"))
        val blocked = root.createStage("blocked.zip")
        try {
            val original = dir.toFile().listFiles()!!.single { it.name.endsWith(".partial") }.toPath()
            val existing = dir.resolve("blocked.zip")
            Files.createFile(existing, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            rejects { blocked.publish("blocked.zip") }
            blocked.cleanup()
            // Once publication was attempted, even identified stage is preserved.
            assertTrue(Files.exists(original))
            assertTrue(Files.exists(existing))
            Files.delete(original) // test-owned known residual, not production cleanup
            Files.delete(existing)
        } finally { blocked.channel.close() }
        val linked = root.createStage("linked.zip")
        try {
            val original = dir.toFile().listFiles()!!.single { it.name.endsWith(".partial") }.toPath()
            val alias = dir.resolve("unexpected-link")
            Files.createLink(alias, original)
            rejects { linked.verify() }
            rejects { linked.cleanup() }
            assertTrue(Files.exists(original))
            assertTrue(Files.exists(alias))
            Files.delete(alias)
            linked.cleanup() // now exact proof again holds
        } finally { linked.channel.close() }
        val stage = root.createStage("later.zip")
        try {
            val original = dir.toFile().listFiles()!!.single { it.name.endsWith(".partial") }.toPath()
            val moved = dir.resolve("original-preserved")
            Files.move(original, moved)
            Files.createFile(original, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            rejects { stage.cleanup() }
            assertTrue(Files.exists(original))
            assertTrue(Files.exists(moved))
        } finally { stage.channel.close() }
    }
}
