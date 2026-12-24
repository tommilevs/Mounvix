package com.mounvix.app.data.folderpair

import okhttp3.Authenticator
import okhttp3.Credentials
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * A protocol-specific verifier may validate a cryptographic, response-bound
 * proof of the authenticated storage identity and listing/absence semantics.
 * A profile URL, successful TLS, HTTP status, DAV header, or asserted identity
 * header is NOT that proof. Generic WebDAV has no such verifier by default.
 * Verifier implementations must be bounded, local, and perform no I/O.
 */
internal fun interface DavResponseProofVerifier {
    fun verify(context: DavProofContext): DavResponseProof?
}

internal data class DavProofContext(
    val uri: URI,
    val depth: Int,
    val status: Int,
    val decodedBodySha256: String,
    val headers: Map<String, List<String>>,
    val requestNonce: String? = null
)

internal data class DavResponseProof(
    val verifiedRootId: String,
    val authoritativeNotFound: Boolean = false,
    val completeDepthListing: Boolean = false
)

/**
 * Opt-in strict HTTP bridge, independent of the legacy StorageSource client
 * (which supports a deliberately insecure trustAll setting and collapses errors).
 * Only HTTPS PROPFIND is exposed, and credentials are scoped to one exact root.
 * The generic bridge supplies no root/absence/listing proof until a trusted
 * provider-specific verifier exists. Nothing wires this into an active profile.
 */
internal class OkHttpFolderPairTransport private constructor(
    baseUri: URI,
    private val user: String,
    private val password: String,
    private val verifier: DavResponseProofVerifier?,
    testInterceptor: Interceptor?
) : WebDavPropfindTransport {
    constructor(baseUri: URI, user: String, password: String, verifier: DavResponseProofVerifier? = null) :
        this(baseUri, user, password, verifier, null)

    private val binding = DavRootBinding(baseUri, false)
    private val nonceRandom = SecureRandom()
    // Never clone a client that could carry permissive TLS, cookies, interceptors,
    // a proxy authenticator or cached responses from a different profile.
    private val client = OkHttpClient.Builder()
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .authenticator(Authenticator.NONE)
        .proxyAuthenticator(Authenticator.NONE)
        .apply { if (testInterceptor != null) addInterceptor(testInterceptor) }
        .build()

    init {
        require(user.length <= 1024 && password.length <= 4096)
        require(':' !in user && user.none { it.isISOControl() } && password.none { it.isISOControl() })
    }

    override fun propfind(request: WebDavPropfindRequest, cancellation: InventoryCancellation): WebDavPropfindResponse {
        davCheckCancellation(cancellation)
        if (request.depth !in 0..1 || request.timeoutMs !in 100..60_000 ||
            request.maxResponseBytes !in 1..4 * 1024 * 1024 || request.xmlBody.length > 4096 ||
            request.xmlBody != PROPFIND_BODY) throw DavUnavailable()
        val relative = binding.relativeHref(request.uri.toASCIIString())
        val canonical = binding.request(relative, request.uri.rawPath.endsWith('/'))
        if (canonical != request.uri) throw DavUnavailable()
        val builder = Request.Builder().url(request.uri.toASCIIString())
            .method("PROPFIND", request.xmlBody.toRequestBody("application/xml; charset=utf-8".toMediaType()))
            .header("Depth", request.depth.toString())
            .header("Accept", "application/xml, text/xml")
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-store")
        if (user.isNotEmpty() || password.isNotEmpty())
            builder.header("Authorization", Credentials.basic(user, password))
        val nonce = if (verifier != null) Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(32).also(nonceRandom::nextBytes)) else null
        if (nonce != null) builder.header(SignedDavProofVerifier.NONCE_HEADER, nonce)
        val httpRequest = builder.build()
        if (!httpRequest.url.isHttps || httpRequest.url.encodedPath != request.uri.rawPath) throw DavUnavailable()
        val call = client.newCall(httpRequest)
        call.timeout().timeout(request.timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        val start = System.nanoTime()
        fun check() {
            if (cancellation.isCancelled() || Thread.currentThread().isInterrupted ||
                System.nanoTime() - start >= TimeUnit.MILLISECONDS.toNanos(request.timeoutMs.toLong())) {
                call.cancel()
                throw DavUnavailable()
            }
        }
        try {
            call.execute().use { response ->
                check()
                val redirected = response.code in 300..399 || response.priorResponse != null ||
                    response.request.url != httpRequest.url || response.request.method != "PROPFIND"
                // The caller must receive status distinctions, not inferred missing.
                // No parsing or proof of error responses other than actual path 404.
                val mayProve = !redirected && (response.code == 207 || response.code == 404)
                val encoding = response.header("Content-Encoding")
                if (mayProve && encoding != null && !encoding.equals("identity", true)) throw DavUnavailable()
                val bytes = if (mayProve) {
                    val body = response.body ?: throw DavUnavailable()
                    val length = body.contentLength()
                    if (length < -1 || length > request.maxResponseBytes) throw DavUnavailable()
                    val result = ByteArrayOutputStream(minOf(request.maxResponseBytes, 8192))
                    val buf = ByteArray(8192)
                    body.byteStream().use { stream ->
                        while (true) {
                            check()
                            val remaining = request.maxResponseBytes - result.size()
                            val n = stream.read(buf, 0, minOf(buf.size, remaining + 1))
                            if (n < 0) break
                            if (n == 0 || n > remaining) throw DavUnavailable()
                            result.write(buf, 0, n)
                        }
                    }
                    if (length >= 0 && length != result.size().toLong()) throw DavUnavailable()
                    result.toByteArray()
                } else ByteArray(0)
                check()
                val proof = if (mayProve) verifier?.verify(DavProofContext(request.uri, request.depth,
                    response.code, MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") {
                        "%02x".format(it.toInt() and 255)
                    }, response.headers.toMultimap(), nonce)) else null
                check()
                val root = proof?.verifiedRootId?.takeIf { it.isNotBlank() && it.length <= 512 }
                return Result(request.uri, redirected, response.code, root,
                    root != null && response.code == 404 && request.depth == 0 && proof?.authoritativeNotFound == true,
                    root != null && response.code == 207 && request.depth == 1 && proof?.completeDepthListing == true,
                    bytes)
            }
        } catch (_: IOException) {
            // Do not leak credentials, URLs or response contents in diagnostics.
            throw DavUnavailable()
        } finally {
            call.cancel()
        }
    }

    private class Result(
        override val effectiveUri: URI,
        override val redirected: Boolean,
        override val statusCode: Int,
        override val verifiedRootId: String?,
        override val authoritativeNotFound: Boolean,
        override val completeDepthListing: Boolean,
        bytes: ByteArray
    ) : WebDavPropfindResponse {
        override val declaredDecodedBytes = bytes.size.toLong()
        override val body: InputStream = ByteArrayInputStream(bytes)
        override fun close() { body.close() }
    }

    companion object {
        // Synthetic fixture seam only; production constructor cannot inject a
        // trust-all client or an interceptor that bypasses TLS.
        internal fun fixture(baseUri: URI, user: String, password: String,
                             verifier: DavResponseProofVerifier? = null, interceptor: Interceptor) =
            OkHttpFolderPairTransport(baseUri, user, password, verifier, interceptor)
    }
}
