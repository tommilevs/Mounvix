package com.mounvix.app.data.source

import okhttp3.Authenticator
import okhttp3.Call
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Explicitly invoked, blocking download foundation. Caller supplies an already-authorized
 * POST and exact selected entry names plus a trusted application-private directory.
 * No profile lookup, UI, extraction, or automatic fallback. Call on an IO worker.
 */
internal class GuardedZipDownloadClient(
    client: OkHttpClient,
    private val wireLimit: Long = MAX_WIRE
) {
    private val http = client.newBuilder()
        .followRedirects(false).followSslRedirects(false)
        .authenticator(Authenticator.NONE).proxyAuthenticator(Authenticator.NONE)
        .retryOnConnectionFailure(false).cache(null)
        .callTimeout(3, TimeUnit.MINUTES).readTimeout(20, TimeUnit.SECONDS)
        .build()
    private val busy = AtomicBoolean()

    init { require(wireLimit in 1..MAX_WIRE) }

    internal class Cancellation {
        private var cancelled = false
        private var active: Call? = null
        @Synchronized fun cancel() { cancelled = true; active?.cancel() }
        @Synchronized internal fun bind(call: Call) {
            checkActive()
            if (active != null) throw IOException("Archive cancellation already in use")
            active = call
        }
        @Synchronized internal fun release(call: Call) { if (active === call) active = null }
        @Synchronized internal fun checkActive() {
            if (cancelled || Thread.currentThread().isInterrupted) throw IOException("Archive cancelled")
        }
        // Cancellation and publication have an explicit linearization point.
        @Synchronized internal fun publish(partial: Path, destination: Path) {
            checkActive()
            // Atomic no-overwrite publication on the same private filesystem.
            // Unsupported links fail closed; never fall back to a replacing move.
            Files.createLink(destination, partial)
        }
    }

    fun download(
        authorizedRequest: Request,
        expectedEntries: List<String>,
        privateDirectory: Path,
        destinationName: String,
        cancellation: Cancellation
    ): Path {
        require(authorizedRequest.method == "POST")
        require(authorizedRequest.url.encodedPath.endsWith("/api/v1/archive/zip"))
        require(authorizedRequest.url.query == null)
        require(expectedEntries.size in 1..32 && expectedEntries.toSet().size == expectedEntries.size)
        require(expectedEntries.all { safeEntry(it) })
        require(destinationName.matches(Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,100}[.]zip")))
        require(Files.isDirectory(privateDirectory, LinkOption.NOFOLLOW_LINKS))
        // Caller is responsible for a trusted private namespace, not SAF/shared storage.
        require(privateDirectory.toAbsolutePath().normalize() == privateDirectory.toRealPath())
        val destination = privateDirectory.resolve(destinationName)
        if (!busy.compareAndSet(false, true)) throw IOException("Archive download busy")
        var partial: Path? = null
        var call: Call? = null
        try {
            cancellation.checkActive()
            if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) throw IOException("Archive destination exists")
            val prepared = authorizedRequest.newBuilder()
                .header("Accept-Encoding", "identity")
                .header("Cache-Control", "no-store")
                .build()
            val exchange = http.newCall(prepared)
            call = exchange
            cancellation.bind(exchange)
            val staged = Files.createTempFile(privateDirectory, ".mounvix-zip-", ".partial")
            partial = staged
            exchange.execute().use { response ->
                if (response.code != 200 || response.request.url != prepared.url ||
                    response.cacheResponse != null || response.priorResponse != null ||
                    response.headers(TRAILER).isNotEmpty() ||
                    response.header("Content-Encoding")?.lowercase()?.let { it != "identity" } == true ||
                    response.body?.contentType()?.let { it.type == "application" && it.subtype == "zip" } != true
                ) throw IOException("Archive response rejected")
                val body = response.body ?: throw IOException("Archive response missing")
                val declared = body.contentLength()
                if (declared > wireLimit) throw IOException("Archive exceeds limit")
                var count = 0L
                val buffer = ByteArray(64 * 1024)
                Files.newOutputStream(staged).use { output ->
                    val input = body.byteStream()
                    while (true) {
                        cancellation.checkActive()
                        val n = input.read(buffer)
                        if (n < 0) break
                        if (n == 0) throw IOException("Archive read stalled")
                        count += n
                        if (count > wireLimit) throw IOException("Archive exceeds limit")
                        output.write(buffer, 0, n)
                    }
                }
                if (declared >= 0 && count != declared) throw IOException("Archive length mismatch")
                // OkHttp 4.12.0: trailers are accessible only after consuming the entire body.
                if (response.trailers().values(TRAILER) != listOf("complete")) {
                    throw IOException("Archive completion trailer missing or invalid")
                }
            }
            cancellation.checkActive()
            verifyCentralDirectoryBounds(staged, expectedEntries.size)
            verifyEntries(staged, expectedEntries.toSet(), cancellation)
            cancellation.publish(staged, destination)
            return destination
        } finally {
            try {
                partial?.let { Files.deleteIfExists(it) }
            } finally {
                call?.let { cancellation.release(it) }
                busy.set(false)
            }
        }
    }

    /** Bound central-directory allocation BEFORE ZipFile opens untrusted input.
     * This endpoint emits plain non-ZIP64, comment-free archives under 1 GiB.
     */
    private fun verifyCentralDirectoryBounds(file: Path, expected: Int) {
        RandomAccessFile(file.toFile(), "r").use { input ->
            val length = input.length()
            if (length < 22 || length > wireLimit) throw IOException("Archive size invalid")
            val end = ByteArray(22)
            input.seek(length - end.size)
            input.readFully(end)
            fun u16(i: Int) = (end[i].toInt() and 255) or ((end[i + 1].toInt() and 255) shl 8)
            fun u32(i: Int) = u16(i).toLong() or (u16(i + 2).toLong() shl 16)
            val centralSize = u32(12)
            val centralOffset = u32(16)
            if (u32(0) != 0x06054b50L || u16(4) != 0 || u16(6) != 0 ||
                u16(8) != expected || u16(10) != expected || u16(20) != 0 ||
                centralSize !in 1..MAX_CENTRAL || centralOffset <= 0 ||
                centralOffset + centralSize != length - 22
            ) throw IOException("Archive directory invalid")
        }
    }

    private fun verifyEntries(file: Path, expected: Set<String>, cancellation: Cancellation) {
        var total = 0L
        val seen = HashSet<String>()
        val buffer = ByteArray(64 * 1024)
        ZipFile(file.toFile()).use { archive ->
            if (archive.size() != expected.size) throw IOException("Archive entry count invalid")
            val entries = archive.entries()
            while (entries.hasMoreElements()) {
                cancellation.checkActive()
                val entry = entries.nextElement()
                if (entry.name !in expected || !seen.add(entry.name) || entry.isDirectory ||
                    entry.method != ZipEntry.STORED || entry.size < 0 || entry.compressedSize != entry.size ||
                    entry.size > MAX_PAYLOAD - total || entry.crc < 0
                ) throw IOException("Archive entry invalid")
                total += entry.size
                var read = 0L
                val crc = CRC32()
                archive.getInputStream(entry).use { source ->
                    while (true) {
                        cancellation.checkActive()
                        val n = source.read(buffer)
                        if (n < 0) break
                        if (n == 0) throw IOException("Archive validation stalled")
                        read += n
                        if (read > entry.size) throw IOException("Archive entry size mismatch")
                        crc.update(buffer, 0, n)
                    }
                }
                if (read != entry.size || crc.value != entry.crc) throw IOException("Archive entry integrity failed")
            }
        }
        if (seen != expected) throw IOException("Archive selection mismatch")
    }

    private fun safeEntry(name: String): Boolean =
        name.toByteArray(Charsets.UTF_8).size in 1..512 && !name.contains('\\') &&
            !name.any { it.code < 32 || it.code == 127 } &&
            name.split('/').let { it.size <= 12 && it.all { part -> part.isNotEmpty() && part != "." && part != ".." } }

    private companion object {
        const val TRAILER = "X-Mounvix-Archive-Status"
        const val MAX_PAYLOAD = 1L shl 30
        const val MAX_CENTRAL = 256L shl 10
        const val MAX_WIRE = MAX_PAYLOAD + (512L shl 10)
    }
}
