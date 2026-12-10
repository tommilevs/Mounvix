package com.mounvix.app.data.autoupload

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.CancellationSignal
import android.provider.DocumentsContract
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.Data
import androidx.work.ListenableWorker
import androidx.work.WorkManager
import androidx.work.testing.TestListenableWorkerBuilder
import androidx.work.testing.WorkManagerTestInitHelper
import com.mounvix.app.data.source.StorageSource
import com.mounvix.app.data.source.WebDavServer
import com.mounvix.app.data.source.WebDavStorageSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], application = android.app.Application::class)
class VideoPreviewWorkerTest {
    private lateinit var context: Context
    private lateinit var prefs: android.content.SharedPreferences
    private lateinit var treeUri: Uri
    private lateinit var entry: SafEntry
    private lateinit var server: MockWebServer
    private lateinit var baseUrl: String
    private lateinit var jobId: String

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        prefs = context.getSharedPreferences("mounvix_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, Configuration.Builder().build())
        server = MockWebServer()
        server.start()
        baseUrl = server.url("/dav/share/").toString()
        treeUri = DocumentsContract.buildTreeDocumentUri("provider", "root-id")
        entry = SafEntry(
            documentUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, "video-id"),
            displayName = "clip.mp4",
            mimeType = "video/mp4",
            sizeBytes = 20L,
            modifiedMs = 30L,
            relativePath = "clip.mp4"
        )
        prefs.edit()
            .putBoolean("autoupload_enabled", true)
            .putString("autoupload_tree", treeUri.toString())
            .putString("autoupload_dest", "Mounvix")
            .putString("webdav_url", baseUrl)
            .putString("webdav_user", "alice")
            .commit()
        val identity = requireNotNull(RemoteSourceFactory.legacyReceiverIdentity(prefs))
        val candidate = AutouploadCandidate(
            treeKey = AutouploadIdentity.treeKey(treeUri),
            documentKey = AutouploadIdentity.documentKey(entry.documentUri),
            destinationKey = identity.destinationKey,
            name = "clip.mp4",
            relativePath = "clip.mp4",
            sizeBytes = 20L,
            modifiedMs = 30L,
            sourceUri = entry.documentUri.toString()
        )
        assertTrue(VideoPreviewScheduler.setEnabledForCurrentProfile(prefs, true))
        VideoPreviewScheduler.schedule(context, candidate, treeUri)
        jobId = prefs.all.keys.single { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) }
            .removePrefix(VideoPreviewScheduler.DESCRIPTOR_PREFIX)
    }

    @After
    fun tearDown() {
        WorkManager.getInstance(context).cancelAllWork()
        server.shutdown()
        prefs.edit().clear().commit()
    }

    @Test
    fun aiOffUploadsPhonePosterButNeverCallsSelector() = runBlocking {
        server.enqueue(capabilityResponse())
        server.enqueue(MockResponse().setResponseCode(204))
        server.enqueue(MockResponse().setResponseCode(400).setBody("unexpected selector request"))

        val result = buildWorker(aiEnabled = false).doWork()

        assertTrue(result is ListenableWorker.Result.Success)
        assertEquals(2, server.requestCount)
        assertEquals("GET", server.takeRequest().method)
        val upload = server.takeRequest()
        assertEquals("PUT", upload.method)
        assertEquals("image/jpeg", upload.getHeader("Content-Type"))
        assertTrue(upload.body.size > 0L)
        assertFalse(prefs.all.keys.any { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) })
    }

    @Test
    fun aiOnSendsExactlyTwoRealSmallFramesAndUploadsOnlyReturnedChoice() = runBlocking {
        VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, true)
        server.enqueue(capabilityResponse())
        server.enqueue(MockResponse().setResponseCode(204))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"index":1}"""))
        server.enqueue(MockResponse().setResponseCode(204))

        val result = buildWorker(aiEnabled = true).doWork()

        assertTrue(result is ListenableWorker.Result.Success)
        assertEquals(4, server.requestCount)
        server.takeRequest()
        val phonePoster = server.takeRequest()
        val choiceRequest = server.takeRequest()
        val chosenPoster = server.takeRequest()
        assertEquals("PUT", phonePoster.method)
        assertEquals("POST", choiceRequest.method)
        assertEquals("PUT", chosenPoster.method)
        val payload = JSONObject(choiceRequest.body.readUtf8())
        val candidates = payload.getJSONArray("candidates")
        assertEquals(2, candidates.length())
        val first = java.util.Base64.getDecoder().decode(candidates.getString(0))
        val second = java.util.Base64.getDecoder().decode(candidates.getString(1))
        assertTrue(first.size <= VideoFrameExtractor.MAX_FRAME_BYTES)
        assertTrue(second.size <= VideoFrameExtractor.MAX_FRAME_BYTES)
        assertFalse(first.contentEquals(second))
        assertEquals(first.toList(), phonePoster.body.readByteArray().toList())
        assertEquals(second.toList(), chosenPoster.body.readByteArray().toList())
        assertTrue(prefs.all.keys.none { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) })
    }

    @Test
    fun invalidAiChoiceKeepsTheUploadedPhonePosterAndStops() = runBlocking {
        VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, true)
        server.enqueue(capabilityResponse())
        server.enqueue(MockResponse().setResponseCode(204))
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"index":2}"""))

        val result = buildWorker(aiEnabled = true).doWork()

        assertTrue(result is ListenableWorker.Result.Success)
        assertEquals(3, server.requestCount)
        server.takeRequest()
        assertEquals("PUT", server.takeRequest().method)
        assertEquals("POST", server.takeRequest().method)
    }

    @Test
    fun profileSwitchWhileCapabilityIsInFlightPreventsPosterUpload() = runBlocking {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                prefs.edit().putString("webdav_user", "another-account").commit()
                return capabilityResponse()
            }
        }

        val result = buildWorker(aiEnabled = false).doWork()

        assertTrue(result is ListenableWorker.Result.Success)
        assertEquals(1, server.requestCount)
        assertEquals("GET", server.takeRequest().method)
        assertFalse(prefs.all.keys.any { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) })
    }

    @Test
    fun wifiLossDuringCapabilityRetriesPreviewButNeverReuploadsOriginal() = runBlocking {
        val wifi = AlwaysWifi()
        var firstCapability = true
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                if (request.method == "GET" && firstCapability) {
                    wifi.connected = false
                    firstCapability = false
                }
                return if (request.method == "PUT") MockResponse().setResponseCode(204) else capabilityResponse()
            }
        }

        val firstResult = buildWorker(aiEnabled = false, wifi = wifi).doWork()

        assertTrue(firstResult is ListenableWorker.Result.Retry)
        assertEquals(1, server.requestCount)
        assertEquals("GET", server.takeRequest().method)
        assertTrue(prefs.all.keys.any { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) })

        wifi.connected = true
        val resumed = buildWorker(aiEnabled = false, wifi = wifi).doWork()
        assertTrue(resumed is ListenableWorker.Result.Success)
        assertEquals("GET", server.takeRequest().method)
        assertEquals("PUT", server.takeRequest().method)
        assertEquals(3, server.requestCount)
        assertFalse(prefs.all.keys.any { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) })
    }

    @Test
    fun aiConsentRevokedDuringSelectionKeepsFallbackAndNoReplacementUpload() = runBlocking {
        VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, true)
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.method) {
                "GET" -> capabilityResponse()
                "PUT" -> MockResponse().setResponseCode(204)
                "POST" -> {
                    VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, false)
                    MockResponse().setResponseCode(200).setBody("""{"index":1}""")
                }
                else -> MockResponse().setResponseCode(405)
            }
        }

        val result = buildWorker(aiEnabled = true).doWork()

        assertTrue(result is ListenableWorker.Result.Success)
        assertEquals(listOf("GET", "PUT", "POST"), (0 until server.requestCount).map { server.takeRequest().method })
        assertFalse(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))
    }

    @Test
    fun cancellingHungAiSelectionKeepsFallbackAndNeverIssuesReplacement() = runBlocking {
        VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, true)
        server.enqueue(capabilityResponse())
        server.enqueue(MockResponse().setResponseCode(204))
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        val worker = buildWorker(aiEnabled = true)
        val job = async(Dispatchers.IO) { worker.doWork() }

        val requests = withTimeout(10_000) {
            withContext(Dispatchers.IO) { (0 until 3).map { server.takeRequest(5, TimeUnit.SECONDS) } }
        }
        assertEquals(listOf("GET", "PUT", "POST"), requests.map { it?.method })
        assertTrue(requireNotNull(requests[1]).body.size > 0L)
        job.cancelAndJoin()
        assertTrue(job.isCancelled)
        assertEquals(3, server.requestCount)
        assertTrue(prefs.all.keys.any { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) })
    }

    private fun buildWorker(aiEnabled: Boolean, wifi: AutouploadNetworkGuard = AlwaysWifi()): VideoPreviewWorker =
        TestListenableWorkerBuilder<VideoPreviewWorker>(context)
            .setInputData(Data.Builder().putString(VideoPreviewScheduler.ID_INPUT, jobId).build())
            .build()
            .also { worker ->
                worker.dependencies = VideoPreviewWorker.Dependencies(
                    readerFactory = { AutouploadMetadataReader { sequenceOf(entry) } },
                    sourceFactory = { _, _ -> webDavSource() },
                    wifiGuardFactory = { wifi },
                    frameExtractor = VideoFrameExtractor { FakeFrameRetriever() }
                )
                assertEquals(aiEnabled, VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))
            }

    private fun webDavSource(): StorageSource = WebDavStorageSource(
        WebDavServer(baseUrl = baseUrl, user = "alice", password = "secret", trustAll = false)
    )

    private fun capabilityResponse() = MockResponse().setResponseCode(200).setBody(
        """{"video_preview_upload":true,"ai_video_selection":true,"source_size":20,"source_mtime_ns":"1234567890"}"""
    )

    private class AlwaysWifi(@Volatile var connected: Boolean = true) : AutouploadNetworkGuard {
        override fun isWifiConnected() = connected
        override fun monitorDisconnect(signal: CancellationSignal) = AutoCloseable {}
    }

    private class FakeFrameRetriever : VideoFrameRetriever {
        override fun setDataSource(context: Context, uri: Uri) = Unit
        override fun durationMs() = 1_000L
        override fun dimensions() = 32 to 32
        override fun frameAt(timestampUs: Long, maxWidth: Int, maxHeight: Int): Bitmap {
            val color = when (timestampUs) {
                100_000L -> android.graphics.Color.RED
                500_000L -> android.graphics.Color.GREEN
                else -> android.graphics.Color.BLUE
            }
            return Bitmap.createBitmap(32, 32, Bitmap.Config.ARGB_8888).apply { eraseColor(color) }
        }
        override fun release() = Unit
    }
}
