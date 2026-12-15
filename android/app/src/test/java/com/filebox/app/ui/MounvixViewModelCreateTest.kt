package com.mounvix.app.ui

import android.content.Context
import androidx.lifecycle.ViewModelStore
import androidx.test.core.app.ApplicationProvider
import com.mounvix.app.data.model.FileEntry
import com.mounvix.app.data.model.FileType
import com.mounvix.app.data.source.WebDavServer
import com.mounvix.app.data.source.WebDavStorageSource
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.util.concurrent.TimeUnit

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class MounvixViewModelCreateTest {
    private val ioDispatcher = StandardTestDispatcher()
    private lateinit var server: MockWebServer
    private lateinit var viewModel: MounvixViewModel
    private lateinit var store: ViewModelStore

    @Before
    fun setUp() {
        server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when {
                request.method == "PROPFIND" &&
                    (request.path?.contains("/m2-folder") == true || request.path?.contains("/m2-file.txt") == true) ->
                    MockResponse().setResponseCode(404)
                request.method == "MKCOL" || request.method == "PUT" || request.method == "MOVE" || request.method == "DELETE" ->
                    MockResponse().setResponseCode(201)
                request.method == "PROPFIND" ->
                    MockResponse().setResponseCode(207).setBody("<D:multistatus xmlns:D=\"DAV:\"/>")
                else -> MockResponse().setResponseCode(405)
            }
        }
        server.start()

        val context = ApplicationProvider.getApplicationContext<Context>()
        context.getSharedPreferences("mounvix_prefs", Context.MODE_PRIVATE).edit().clear().commit()
        val source = WebDavStorageSource(
            WebDavServer(
                baseUrl = server.url("/dav/share/").toString(),
                user = "admin",
                password = "1234567890",
                trustAll = false,
            )
        )
        viewModel = MounvixViewModel(context, ioDispatcher, source)
        store = ViewModelStore().also { it.put("mounvix", viewModel) }
    }

    @After
    fun tearDown() {
        if (::store.isInitialized) store.clear()
        if (::server.isInitialized) server.shutdown()
    }

    @Test
    fun newFolderRunsWebDavRequestsOnInjectedIoDispatcher() = runTest(ioDispatcher) {
        viewModel.newFolder("m2-folder")

        assertEquals("folder WebDAV requests must not run inline on the caller", 0, server.requestCount)
        runCurrent()

        val requests = takeRequests(3)
        assertEquals(listOf("PROPFIND", "MKCOL", "PROPFIND"), requests.map { it.method })
        assertEquals("/dav/share/m2-folder/", requests[1].path)
        assertEquals("Basic YWRtaW46MTIzNDU2Nzg5MA==", requests[1].getHeader("Authorization"))
        assertNull(viewModel.state.value.toast)
    }

    @Test
    fun newFileRunsWebDavRequestsOnInjectedIoDispatcher() = runTest(ioDispatcher) {
        viewModel.newFile("m2-file.txt")

        assertEquals("file WebDAV requests must not run inline on the caller", 0, server.requestCount)
        runCurrent()

        val requests = takeRequests(3)
        assertEquals(listOf("PROPFIND", "PUT", "PROPFIND"), requests.map { it.method })
        assertEquals("/dav/share/m2-file.txt", requests[1].path)
        assertEquals("Basic YWRtaW46MTIzNDU2Nzg5MA==", requests[1].getHeader("Authorization"))
        assertNull(viewModel.state.value.toast)
    }

    @Test
    fun renameRunsWebDavRequestsOnInjectedIoDispatcher() = runTest(ioDispatcher) {
        viewModel.renameEntry("original.txt", "renamed.txt")
        assertEquals("rename must not perform network I/O inline", 0, server.requestCount)
        runCurrent()
        val requests = takeRequests(2)
        assertEquals(listOf("MOVE", "PROPFIND"), requests.map { it.method })
        assertEquals("/dav/share/original.txt", requests[0].path)
        assertEquals(server.url("/dav/share/renamed.txt").toString(), requests[0].getHeader("Destination"))
        assertEquals("Basic YWRtaW46MTIzNDU2Nzg5MA==", requests[0].getHeader("Authorization"))
        assertNull(viewModel.state.value.toast)
    }

    @Test
    fun deleteRunsWebDavRequestsOnInjectedIoDispatcher() = runTest(ioDispatcher) {
        viewModel.toggleSelect("delete-qa.txt")
        val queued = viewModel.deleteSelected()
        assertEquals(1, queued)
        assertEquals("delete must not perform network I/O inline", 0, server.requestCount)
        runCurrent()
        val requests = takeRequests(2)
        assertEquals(listOf("DELETE", "PROPFIND"), requests.map { it.method })
        assertEquals("/dav/share/delete-qa.txt", requests[0].path)
        assertEquals("Basic YWRtaW46MTIzNDU2Nzg5MA==", requests[0].getHeader("Authorization"))
        assertNull(viewModel.state.value.toast)
    }

    @Test
    fun successfulCreateRenameDeleteRefreshesVisibleEntriesAndClearsSelection() = runTest(ioDispatcher) {
        val files = linkedSetOf<String>()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val name = request.path.orEmpty().substringAfterLast('/')
                return when (request.method) {
                    "PROPFIND" -> if (request.path == "/dav/share/") {
                        val children = files.joinToString("") { file ->
                            "<D:response><D:href>/dav/share/$file</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>1</D:getcontentlength></D:prop></D:propstat></D:response>"
                        }
                        MockResponse().setResponseCode(207).setBody(
                            "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/dav/share/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response>$children</D:multistatus>"
                        )
                    } else MockResponse().setResponseCode(if (name in files) 207 else 404)
                    "PUT" -> { files.add(name); MockResponse().setResponseCode(201) }
                    "MOVE" -> {
                        files.remove(name)
                        files.add(request.getHeader("Destination")!!.substringAfterLast('/'))
                        MockResponse().setResponseCode(201)
                    }
                    "DELETE" -> { files.remove(name); MockResponse().setResponseCode(204) }
                    else -> MockResponse().setResponseCode(405)
                }
            }
        }

        viewModel.newFile("alpha.txt")
        runCurrent()
        assertEquals(listOf("alpha.txt"), viewModel.state.value.entries.map { it.name })

        viewModel.renameEntry("alpha.txt", "beta.txt")
        runCurrent()
        assertEquals(listOf("beta.txt"), viewModel.state.value.entries.map { it.name })

        viewModel.toggleSelect("beta.txt")
        assertEquals(1, viewModel.deleteSelected())
        runCurrent()
        assertEquals(emptyList<String>(), viewModel.state.value.entries.map { it.name })
        assertEquals(emptySet<String>(), viewModel.state.value.selection)
        assertEquals(emptySet<String>(), files)
    }

    @Test
    fun existingFolderTargetDoesNotIssueOverwriteMutation() = runTest(ioDispatcher) {
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.method) {
                "PROPFIND" -> MockResponse().setResponseCode(207).setBody(
                    "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/dav/share/occupied</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response></D:multistatus>"
                )
                else -> MockResponse().setResponseCode(500)
            }
        }

        viewModel.newFolder("occupied")
        runCurrent()

        assertEquals(1, server.requestCount)
        assertEquals("PROPFIND", server.takeRequest().method)
        assertEquals("«occupied» уже существует в этой папке", viewModel.state.value.toast)
    }

    @Test
    fun uploadTestFileTargetsCurrentlyBrowsedNestedFolder() = runTest(ioDispatcher) {
        viewModel.navigateInto(FileEntry(name = "nested", path = "nested", type = FileType.FOLDER))
        runCurrent()
        assertEquals("PROPFIND", takeRequests(1).single().method)

        assertTrue(viewModel.uploadTestFile())
        runCurrent()

        val requests = takeRequests(2)
        val transfer = viewModel.transfers.value.single()
        val upload = requests.single { it.method == "PUT" }
        val expectedBody = "Mounvix upload test ${transfer.name.removePrefix("mounvix-test-").removeSuffix(".txt")}"
        assertEquals("/dav/share/nested/${transfer.name}", upload.path)
        assertEquals(expectedBody, upload.body.readUtf8())
        assertEquals("готово", transfer.state)
    }

    private fun takeRequests(count: Int): List<RecordedRequest> = (0 until count).map { index ->
        server.takeRequest(1, TimeUnit.SECONDS)
            ?: error("expected WebDAV request $index of $count")
    }
}
