package com.mounvix.app.data.source

import okhttp3.Authenticator
import okhttp3.Call
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/** Explicitly invoked blocking foundation; no UI/profile/default route. */
internal class GuardedZipDownloadClient(
    client: OkHttpClient,
    private val wireLimit: Long = GuardedZipFormat.MAX_WIRE
) {
    private val http = client.newBuilder()
        .followRedirects(false).followSslRedirects(false)
        .authenticator(Authenticator.NONE).proxyAuthenticator(Authenticator.NONE)
        .retryOnConnectionFailure(false).cache(null)
        .callTimeout(3, TimeUnit.MINUTES).readTimeout(20, TimeUnit.SECONDS)
        .build()
    private val busy = AtomicBoolean()

    init { require(wireLimit in 1..GuardedZipFormat.MAX_WIRE) }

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
        @Synchronized internal fun publish(stage: PrivateZipRoot.Stage, destination: String): PrivateZipRoot.Publication {
            checkActive()
            return stage.publish(destination)
        }
    }

    fun download(
        authorizedRequest: Request,
        expectedEntries: List<String>,
        privateRoot: PrivateZipRoot,
        destinationName: String,
        cancellation: Cancellation
    ): PrivateZipRoot.Publication {
        validateSelection(authorizedRequest, expectedEntries)
        cancellation.checkActive()
        val stage = privateRoot.createStage(destinationName)
        try {
            receiveVerified(authorizedRequest, expectedEntries, stage.channel, cancellation, stage::verify)
            return cancellation.publish(stage, destinationName)
        } finally {
            try { stage.cleanup() } finally { stage.channel.close() }
        }
    }

    private fun validateSelection(request: Request, entries: List<String>) {
        require(request.method == "POST")
        require(request.url.encodedPath.endsWith("/api/v1/archive/zip"))
        require(request.url.query == null)
        require(entries.size in 1..32 && entries.toSet().size == entries.size)
        require(entries.all { GuardedZipFormat.safeEntry(it) })
    }

    /**
     * Transport/parser seam operates exclusively on the already-open channel. It
     * never publishes. Platform-neutral JVM fixtures can verify transport here
     * without pretending Windows has a supported private namespace.
     */
    internal fun receiveVerified(
        authorizedRequest: Request,
        expectedEntries: List<String>,
        channel: FileChannel,
        cancellation: Cancellation,
        verifyIdentity: () -> Unit
    ) {
        validateSelection(authorizedRequest, expectedEntries)
        if (!busy.compareAndSet(false, true)) throw IOException("Archive download busy")
        var call: Call? = null
        try {
            cancellation.checkActive()
            verifyIdentity()
            if (channel.size() != 0L) throw IOException("Archive stage not empty")
            val prepared = authorizedRequest.newBuilder()
                .header("Accept-Encoding", "identity")
                .header("Cache-Control", "no-store")
                .build()
            val exchange = http.newCall(prepared)
            call = exchange
            cancellation.bind(exchange)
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
                val input = body.byteStream()
                while (true) {
                    cancellation.checkActive()
                    val n = input.read(buffer)
                    if (n < 0) break
                    if (n == 0) throw IOException("Archive read stalled")
                    count += n
                    if (count > wireLimit) throw IOException("Archive exceeds limit")
                    val data = ByteBuffer.wrap(buffer, 0, n)
                    while (data.hasRemaining()) {
                        cancellation.checkActive()
                        if (channel.write(data) <= 0) throw IOException("Archive write stalled")
                    }
                }
                if (declared >= 0 && count != declared || channel.size() != count) throw IOException("Archive length mismatch")
                if (response.trailers().values(TRAILER) != listOf("complete")) {
                    throw IOException("Archive completion trailer missing or invalid")
                }
            }
            cancellation.checkActive()
            verifyIdentity()
            GuardedZipFormat.verify(channel, expectedEntries.toSet(), wireLimit, cancellation::checkActive)
            verifyIdentity()
            channel.force(true)
            verifyIdentity()
        } finally {
            call?.let { cancellation.release(it) }
            busy.set(false)
        }
    }

    private companion object { const val TRAILER = "X-Mounvix-Archive-Status" }
}
