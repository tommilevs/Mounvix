package com.mounvix.app.data.source

import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import okhttp3.Call
import okhttp3.Callback
import okhttp3.Credentials
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

internal data class MounvixPreviewCapabilities(
    val videoPreviewUpload: Boolean,
    val aiVideoSelection: Boolean,
    val sourceSize: Long?,
    val sourceMtimeNs: Long?
)

/** Authenticated, same-origin API access derived only from an explicitly enabled Mounvix profile. */
internal class MounvixPreviewClient private constructor(
    private val baseApiUrl: HttpUrl,
    private val rootName: String,
    private val username: String,
    private val password: String,
    private val httpClient: OkHttpClient
) {
    private val origin: String
        get() = buildString {
            append(baseApiUrl.scheme).append("://").append(baseApiUrl.host)
            if (baseApiUrl.port != if (baseApiUrl.isHttps) 443 else 80) append(":").append(baseApiUrl.port)
        }

    suspend fun capabilities(relativeVideoPath: String): MounvixPreviewCapabilities? {
        val url = baseApiUrl.newBuilder()
            .addPathSegments("api/v1/media/capabilities")
            .addQueryParameter("root", rootName)
            .addQueryParameter("path", relativeVideoPath)
            .build()
        return executeBody(requestBuilder(url).get().build()) { body ->
            val json = JSONObject(body)
            MounvixPreviewCapabilities(
                videoPreviewUpload = json.optBoolean("video_preview_upload", false),
                aiVideoSelection = json.optBoolean("ai_video_selection", false),
                sourceSize = if (json.has("source_size")) json.optLong("source_size") else null,
                sourceMtimeNs = json.optString("source_mtime_ns").toLongOrNull()
            )
        }
    }

    suspend fun uploadPoster(relativeVideoPath: String, revision: SourceRevision, jpeg: ByteArray): Boolean {
        val url = baseApiUrl.newBuilder()
            .addPathSegments("api/v1/thumbs")
            .addQueryParameter("root", rootName)
            .addQueryParameter("path", relativeVideoPath)
            .addQueryParameter("w", "300")
            .addQueryParameter("source_size", revision.size.toString())
            .addQueryParameter("source_mtime_ns", revision.mtimeNs.toString())
            .build()
        val request = requestBuilder(url).put(jpeg.toRequestBody("image/jpeg".toMediaType())).build()
        return executeStatus(request, 204)
    }

    suspend fun selectFrame(relativeVideoPath: String, revision: SourceRevision, candidates: List<ByteArray>): Int? {
        if (candidates.size != 2 || candidates.any { !it.isBoundedJpeg() } || candidates[0].contentEquals(candidates[1])) return null
        val json = JSONObject()
            .put("root", rootName)
            .put("path", relativeVideoPath)
            .put("source_size", revision.size)
            .put("source_mtime_ns", revision.mtimeNs.toString())
            .put("candidates", JSONArray().put(
                java.util.Base64.getEncoder().encodeToString(candidates[0])
            ).put(java.util.Base64.getEncoder().encodeToString(candidates[1])))
        val payload = json.toString()
        if (payload.toByteArray(Charsets.UTF_8).size > MAX_SELECTION_BODY_BYTES) return null
        val url = baseApiUrl.newBuilder().addPathSegments("api/v1/thumbs/select").build()
        val request = requestBuilder(url)
            .post(payload.toRequestBody("application/json; charset=utf-8".toMediaType()))
            .build()
        return executeBody(request) { body ->
            val response = JSONObject(body)
            val index = response.opt("index")
            if (response.length() != 1 || index !is Int) null else index.takeIf { it in 0..1 }
        }
    }

    private fun ByteArray.isBoundedJpeg(): Boolean = size in 4..MAX_FRAME_BYTES &&
        this[0] == 0xff.toByte() && this[1] == 0xd8.toByte() && this[2] == 0xff.toByte() &&
        this[size - 2] == 0xff.toByte() && this[size - 1] == 0xd9.toByte()

    private fun requestBuilder(url: HttpUrl): Request.Builder = Request.Builder()
        .url(url)
        .header("Authorization", Credentials.basic(username, password))
        .header("Origin", origin)

    private suspend fun <T : Any> executeBody(request: Request, parse: (String) -> T?): T? =
        suspendCancellableCoroutine { continuation ->
            val call = httpClient.newCall(request)
            continuation.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    continuation.resume(null)
                }

                override fun onResponse(call: Call, response: Response) {
                    if (!continuation.isActive) {
                        response.close()
                        return
                    }
                    val result = try {
                        response.use {
                            if (!it.isSuccessful) return@use null
                            val source = it.body?.source() ?: return@use null
                            source.request(MAX_RESPONSE_BYTES + 1L)
                            if (source.buffer.size > MAX_RESPONSE_BYTES) return@use null
                            parse(source.buffer.readUtf8())
                        }
                    } catch (_: IOException) {
                        null
                    } catch (_: org.json.JSONException) {
                        null
                    } catch (_: IllegalArgumentException) {
                        null
                    }
                    continuation.resume(result)
                }
            })
        }

    private suspend fun executeStatus(request: Request, expectedCode: Int): Boolean =
        suspendCancellableCoroutine { continuation ->
            val call = httpClient.newCall(request)
            continuation.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    continuation.resume(false)
                }

                override fun onResponse(call: Call, response: Response) {
                    val success = response.use { it.code == expectedCode }
                    continuation.resume(success)
                }
            })
        }

    companion object {
        private const val MAX_RESPONSE_BYTES = 64L * 1024
        private const val MAX_FRAME_BYTES = 256 * 1024
        private const val MAX_SELECTION_BODY_BYTES = 768 * 1024

        fun matchesWebDavRoot(baseUrl: String): Boolean {
            val url = baseUrl.trimEnd('/').toHttpUrlOrNull() ?: return false
            if (url.username.isNotEmpty() || url.password.isNotEmpty() || url.query != null || url.fragment != null) return false
            val segments = url.pathSegments
            val davIndex = segments.indexOfLast { it == "dav" }
            return davIndex >= 0 && davIndex == segments.lastIndex - 1 && segments[davIndex + 1].isNotBlank()
        }

        fun create(server: WebDavServer, client: OkHttpClient): MounvixPreviewClient? {
            val webDavUrl = server.baseUrl.trimEnd('/').toHttpUrlOrNull() ?: return null
            if (!matchesWebDavRoot(server.baseUrl)) return null
            val segments = webDavUrl.pathSegments
            val davIndex = segments.indexOfLast { it == "dav" }
            if (davIndex < 0 || davIndex != segments.lastIndex - 1) return null
            val root = segments[davIndex + 1]
            if (root.isBlank()) return null
            val mount = webDavUrl.encodedPathSegments.take(davIndex).joinToString("/")
            val apiBase = webDavUrl.newBuilder()
                .encodedPath(if (mount.isEmpty()) "/" else "/$mount")
                .build()
            val safeClient = client.newBuilder()
                .followRedirects(false)
                .followSslRedirects(false)
                .readTimeout(95, TimeUnit.SECONDS)
                .callTimeout(100, TimeUnit.SECONDS)
                .build()
            return MounvixPreviewClient(apiBase, root, server.user, server.password, safeClient)
        }
    }
}

internal data class SourceRevision(val size: Long, val mtimeNs: Long) {
    init {
        require(size >= 0L)
    }
}
