package com.mounvix.app.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.activity.result.ActivityResultRegistry
import androidx.activity.result.ActivityResultRegistryOwner
import androidx.activity.result.contract.ActivityResultContract
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.core.app.ActivityOptionsCompat
import androidx.lifecycle.ViewModelStore
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.mounvix.app.data.feed.NativeProfileSecretStore
import com.mounvix.app.data.model.FileEntry
import com.mounvix.app.data.model.FileType
import com.mounvix.app.data.source.RemoteCredentialKeys
import com.mounvix.app.ui.theme.MounvixTheme
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class ExplorerManualUploadTest {
    @get:Rule
    val composeRule = createAndroidComposeRule<androidx.activity.ComponentActivity>()

    private var payload = ByteArray(150_000) { (it % 239).toByte() }
    private var sourceFileName = "selected-manual-upload.bin"
    private var existingRemotePath: String? = null
    private var raceRemoteCollisionAtMove = false
    private var stallPutResponse = false
    private val requests = ConcurrentLinkedQueue<RecordedRequest>()
    private val remoteFiles = ConcurrentHashMap<String, ByteArray>()
    private lateinit var context: Context
    private lateinit var prefs: android.content.SharedPreferences
    private lateinit var server: MockWebServer
    private lateinit var baseUrl: String
    private lateinit var sourceFile: File
    private lateinit var viewModel: MounvixViewModel
    private lateinit var viewModelStore: ViewModelStore

    @Test
    fun selectedDocumentUploadsBytesToCurrentNestedRemoteFolderWithoutOverwrite() {
        prepareRemoteExplorer()
        showExplorerWithPicker()

        composeRule.onNodeWithText("Загрузить").assertExists().performClick()
        composeRule.waitUntil(15_000) {
            viewModel.transfers.value.any { it.name == sourceFile.name && it.state == "готово" }
        }

        val transfer = viewModel.transfers.value.single { it.name == sourceFile.name }
        assertEquals(payload.size.toLong(), transfer.total)
        assertEquals(payload.size.toLong(), transfer.done)
        assertEquals("nested", viewModel.state.value.currentPath)
        assertArrayEquals(payload, sourceFile.readBytes())

        val received = requests.toList()
        val put = received.single { it.method == "PUT" }
        assertTrue(put.path.orEmpty().startsWith("/dav/share/nested/.mounvix-upload-"))
        assertArrayEquals(payload, put.body.readByteArray())
        val move = received.single { it.method == "MOVE" }
        assertEquals(server.url("/dav/share/nested/${sourceFile.name}").toString(), move.getHeader("Destination"))
        assertEquals("F", move.getHeader("Overwrite"))
        assertArrayEquals(payload, remoteFiles["/dav/share/nested/${sourceFile.name}"])
    }

    @Test
    fun unknownLengthContentUriIsStagedAndUploadedWithExactBytes() {
        prepareRemoteExplorer()
        val contentUri = Uri.parse("content://com.mounvix.app.qa.test.test-documents/document")
            .buildUpon()
            .appendQueryParameter("name", sourceFile.name)
            .appendQueryParameter("payload", android.util.Base64.encodeToString(sourceFile.readBytes(), android.util.Base64.NO_WRAP))
            .build()
        showExplorerWithPicker(contentUri)

        composeRule.onNodeWithText("Загрузить").performClick()
        composeRule.waitUntil(15_000) {
            viewModel.transfers.value.any { it.name == sourceFileName && it.state == "готово" }
        }

        assertArrayEquals(payload, remoteFiles["/dav/share/nested/$sourceFileName"])
        assertEquals(payload.size.toLong(), viewModel.transfers.value.single().done)
    }

    @Test
    fun destinationCreatedAfterPreflightRemainsUnchangedWhenFinalMoveConflicts() {
        raceRemoteCollisionAtMove = true
        prepareRemoteExplorer()
        showExplorerWithPicker()

        composeRule.onNodeWithText("Загрузить").performClick()
        composeRule.waitUntil(15_000) {
            viewModel.transfers.value.any { it.name == sourceFileName && it.state == "конфликт" }
        }

        assertArrayEquals("the concurrent writer's bytes must remain intact", "another writer".toByteArray(), remoteFiles["/dav/share/nested/$sourceFileName"])
        assertTrue(remoteFiles.keys.none { it.endsWith(".part") })
        assertEquals(1, requests.count { it.method == "MOVE" })
        assertEquals(1, requests.count { it.method == "DELETE" })
    }

    @Test
    fun existingRemoteNameIsRejectedWithoutUploadingOrMoving() {
        existingRemotePath = "/dav/share/nested/$sourceFileName"
        prepareRemoteExplorer()
        showExplorerWithPicker()

        composeRule.onNodeWithText("Загрузить").performClick()
        composeRule.waitUntil(10_000) {
            viewModel.state.value.toast == "«$sourceFileName» уже существует в этой папке"
        }

        assertTrue(requests.none { it.method == "PUT" || it.method == "MOVE" })
    }

    @Test
    fun activeUploadCanBeCancelledBeforeFinalMove() {
        payload = ByteArray(4 * 1024 * 1024) { (it % 239).toByte() }
        stallPutResponse = true
        prepareRemoteExplorer()
        showExplorerWithPicker()

        composeRule.onNodeWithText("Загрузить").performClick()
        composeRule.waitUntil(20_000) {
            requests.any { it.method == "PUT" } &&
                viewModel.transfers.value.any { it.name == sourceFileName && it.state == "идёт" }
        }
        composeRule.onNodeWithText("Отменить передачу").assertExists().performClick()
        composeRule.waitUntil(15_000) {
            viewModel.transfers.value.any { it.name == sourceFileName && it.state == "отменено" }
        }

        assertTrue(requests.any { it.method == "DELETE" })
        assertTrue(requests.none { it.method == "MOVE" })
        assertTrue(remoteFiles.keys.none { it.endsWith(".part") })
    }

    @Test
    fun selectedZeroByteDocumentRemainsEmptyAfterUpload() {
        payload = byteArrayOf()
        sourceFileName = "empty-manual-upload.txt"
        prepareRemoteExplorer()
        showExplorerWithPicker()

        composeRule.onNodeWithText("Загрузить").performClick()
        composeRule.waitUntil(10_000) {
            viewModel.transfers.value.any { it.name == sourceFileName && it.state == "готово" }
        }

        val transfer = viewModel.transfers.value.single { it.name == sourceFileName }
        assertEquals(0L, transfer.total)
        assertEquals(0L, transfer.done)
        val put = requests.single { it.method == "PUT" }
        assertEquals(0L, put.bodySize)
        assertArrayEquals(byteArrayOf(), put.body.readByteArray())
    }

    @After
    fun tearDown() {
        if (::viewModelStore.isInitialized) viewModelStore.clear()
        if (::sourceFile.isInitialized) sourceFile.delete()
        if (::prefs.isInitialized) {
            prefs.edit().clear().commit()
            if (::baseUrl.isInitialized) {
                NativeProfileSecretStore(context)
                    .delete(RemoteCredentialKeys.webDav(baseUrl, "qa"))
                    .getOrThrow()
            }
        }
        if (::server.isInitialized) server.shutdown()
    }

    private fun prepareRemoteExplorer() {
        context = composeRule.activity.applicationContext
        prefs = context.getSharedPreferences("mounvix_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                requests.add(request)
                return when (request.method) {
                    "PROPFIND" -> {
                        val existingPath = existingRemotePath?.takeIf { it == request.path }
                            ?: request.path?.takeIf { remoteFiles.containsKey(it) }
                        val size = existingPath?.let { remoteFiles[it]?.size?.toString() ?: "1" }
                        val body = if (existingPath != null) {
                            "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\"><D:response>" +
                                "<D:href>$existingPath</D:href><D:propstat><D:prop><D:resourcetype/>" +
                                "<D:getcontentlength>$size</D:getcontentlength></D:prop></D:propstat></D:response></D:multistatus>"
                        } else {
                            "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\"></D:multistatus>"
                        }
                        MockResponse().setResponseCode(207).setBody(body)
                    }
                    "PUT" -> {
                        remoteFiles[request.path.orEmpty()] = request.body.clone().readByteArray()
                        if (stallPutResponse) MockResponse().setHeadersDelay(5, TimeUnit.SECONDS).setResponseCode(201)
                        else MockResponse().setResponseCode(201)
                    }
                    "MOVE" -> {
                        val sourcePath = request.path.orEmpty()
                        val destinationPath = requireNotNull(Uri.parse(request.getHeader("Destination")).encodedPath)
                        if (raceRemoteCollisionAtMove) {
                            remoteFiles[destinationPath] = "another writer".toByteArray()
                        }
                        if (remoteFiles.containsKey(destinationPath)) {
                            MockResponse().setResponseCode(412)
                        } else {
                            remoteFiles.remove(sourcePath)?.let { remoteFiles[destinationPath] = it }
                            MockResponse().setResponseCode(201)
                        }
                    }
                    "DELETE" -> {
                        remoteFiles.remove(request.path.orEmpty())
                        MockResponse().setResponseCode(204)
                    }
                    else -> MockResponse().setResponseCode(405)
                }
            }
        }
        server.start()
        baseUrl = server.url("/dav/share/").toString()
        viewModel = MounvixViewModel(context)
        viewModelStore = ViewModelStore().also { it.put("manual-upload", viewModel) }
        assertTrue(viewModel.connectWebDav(baseUrl, "qa", "m2-instrumentation-only", trustAll = false))
        viewModel.navigateInto(FileEntry(name = "nested", path = "nested", type = FileType.FOLDER))
        sourceFile = File(context.cacheDir, sourceFileName).apply { writeBytes(payload) }
        composeRule.waitUntil(5_000) { viewModel.state.value.currentPath == "nested" }
    }

    private fun showExplorerWithPicker(selectedUri: Uri = Uri.fromFile(sourceFile)) {
        val registry = FixedDocumentResultRegistry(selectedUri)
        val registryOwner = object : ActivityResultRegistryOwner {
            override val activityResultRegistry: ActivityResultRegistry = registry
        }
        composeRule.setContent {
            CompositionLocalProvider(LocalActivityResultRegistryOwner provides registryOwner) {
                MounvixTheme { ExplorerScreen(viewModel) }
            }
        }
        composeRule.waitForIdle()
    }
}

private class FixedDocumentResultRegistry(private val selectedUri: Uri) : ActivityResultRegistry() {
    override fun <I, O> onLaunch(
        requestCode: Int,
        contract: ActivityResultContract<I, O>,
        input: I,
        options: ActivityOptionsCompat?,
    ) {
        val result = Intent().apply {
            data = selectedUri
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
        }
        dispatchResult(requestCode, Activity.RESULT_OK, result)
    }
}
