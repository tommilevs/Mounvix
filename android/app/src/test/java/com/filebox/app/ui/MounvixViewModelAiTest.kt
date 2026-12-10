package com.mounvix.app.ui

import android.content.Context
import androidx.lifecycle.ViewModelStore
import androidx.test.core.app.ApplicationProvider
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
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import java.io.File
import java.util.UUID
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class MounvixViewModelAiTest {
    private val dispatcher = StandardTestDispatcher()
    private lateinit var storageServer: MockWebServer
    private lateinit var aiServer: MockWebServer
    private lateinit var context: Context
    private lateinit var preferences: android.content.SharedPreferences
    private lateinit var viewModel: MounvixViewModel
    private lateinit var store: ViewModelStore
    private val fileName = "synthetic-m5-ai-${UUID.randomUUID()}.png"

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        preferences = context.getSharedPreferences("mounvix_prefs", Context.MODE_PRIVATE)
        preferences.edit().clear().commit()
        storageServer = MockWebServer()
        storageServer.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when {
                request.method == "PROPFIND" -> MockResponse().setResponseCode(207).setBody(
                    """<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/share/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat></D:response><D:response><D:href>/dav/share/$fileName</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>8</D:getcontentlength></D:prop></D:propstat></D:response></D:multistatus>"""
                )
                request.method == "GET" -> MockResponse().setResponseCode(200).setBody("synthetic")
                else -> MockResponse().setResponseCode(405)
            }
        }
        storageServer.start()
        aiServer = MockWebServer()
        aiServer.start()
        viewModel = createViewModel()
        store = ViewModelStore().also { it.put("mounvix-ai", viewModel) }
    }

    @After
    fun tearDown() {
        if (::store.isInitialized) store.clear()
        if (::context.isInitialized) File(context.cacheDir, "media/$fileName").delete()
        preferences.edit().clear().commit()
        if (::aiServer.isInitialized) aiServer.shutdown()
        if (::storageServer.isInitialized) storageServer.shutdown()
    }

    @Test
    fun unconfiguredDescribeIsRejectedWithoutRequestOrAiStateChange() = runTest(dispatcher) {
        viewModel.refresh()
        runCurrent()
        assertEquals(listOf(fileName), viewModel.state.value.entries.map { it.name })
        viewModel.toggleSelect(fileName)

        assertFalse(viewModel.describeSelectedImage())
        assertNull(viewModel.aiState.value)
        assertEquals(0, aiServer.requestCount)
    }

    private fun createViewModel(): MounvixViewModel {
        val source = WebDavStorageSource(
            WebDavServer(
                baseUrl = storageServer.url("/dav/share/").toString(),
                user = "local-fixture",
                password = "synthetic-only",
                trustAll = false,
            )
        )
        return MounvixViewModel(context, dispatcher, source)
    }
}
