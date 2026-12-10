package com.mounvix.app.data.autoupload

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import androidx.test.core.app.ApplicationProvider
import androidx.work.Configuration
import androidx.work.NetworkType
import androidx.work.WorkManager
import androidx.work.testing.WorkManagerTestInitHelper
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
class VideoPreviewSchedulerTest {
    private lateinit var context: Context
    private lateinit var prefs: android.content.SharedPreferences
    private lateinit var treeUri: Uri

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        prefs = context.getSharedPreferences("mounvix_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        treeUri = DocumentsContract.buildTreeDocumentUri("provider", "root-id")
        prefs.edit()
            .putBoolean("autoupload_enabled", true)
            .putString("autoupload_tree", treeUri.toString())
            .putString("autoupload_dest", "Mounvix")
            .putString("webdav_url", "https://nas.example/mounvix/dav/share/")
            .putString("webdav_user", "alice")
            .commit()
        VideoPreviewScheduler.setEnabledForCurrentProfile(prefs, true)
        WorkManagerTestInitHelper.initializeTestWorkManager(context, Configuration.Builder().build())
        WorkManager.getInstance(context).cancelAllWork()
    }

    @After
    fun tearDown() {
        WorkManager.getInstance(context).cancelAllWork()
        prefs.edit().clear().commit()
    }

    @Test
    fun previewJobsAreOptInSerialAndCarryOnlyAnOpaqueLookupId() {
        val item = candidate("clip.mp4")

        VideoPreviewScheduler.schedule(context, item, treeUri)
        VideoPreviewScheduler.schedule(context, item, treeUri)

        val id = prefs.all.keys.single { it.startsWith(VideoPreviewScheduler.DESCRIPTOR_PREFIX) }
            .removePrefix(VideoPreviewScheduler.DESCRIPTOR_PREFIX)
        val infos = WorkManager.getInstance(context).getWorkInfosByTag(id).get()
        assertEquals(1, infos.count { !it.state.isFinished })
        val request = VideoPreviewScheduler.previewRequest(id)
        assertEquals(NetworkType.UNMETERED, request.workSpec.constraints.requiredNetworkType)
        assertEquals(setOf(VideoPreviewScheduler.ID_INPUT), request.workSpec.input.keyValueMap.keys)
        assertEquals(id, request.workSpec.input.getString(VideoPreviewScheduler.ID_INPUT))
        val descriptor = requireNotNull(VideoPreviewScheduler.descriptor(prefs, id))
        assertEquals(item.documentKey, descriptor.documentKey)
        assertFalse(prefs.getString(VideoPreviewScheduler.DESCRIPTOR_PREFIX + id, "").orEmpty().contains(item.sourceUri))
    }

    @Test
    fun previewAndAiConsentsAreBoundToTheCurrentWebDavAccount() {
        assertTrue(VideoPreviewScheduler.isEnabledForCurrentProfile(prefs))
        assertFalse(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))
        assertTrue(VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, true))
        assertTrue(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))

        prefs.edit().putString("webdav_user", "bob").commit()

        assertFalse(VideoPreviewScheduler.isEnabledForCurrentProfile(prefs))
        assertFalse(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))
        VideoPreviewScheduler.schedule(context, candidate("clip.mp4"), treeUri)
        assertTrue(WorkManager.getInstance(context)
            .getWorkInfosForUniqueWork("mounvix-video-preview-queue").get().isEmpty())
    }

    @Test
    fun turningPreviewOffReflectsOffStateAndRevokesPreviousAiConsent() {
        assertTrue(VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, true))
        assertTrue(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))

        assertFalse(VideoPreviewScheduler.setEnabledForCurrentProfile(prefs, false))
        assertFalse(VideoPreviewScheduler.isEnabledForCurrentProfile(prefs))
        assertFalse(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))
        assertFalse(VideoPreviewScheduler.setAiEnabledForCurrentProfile(prefs, false))
        assertTrue(VideoPreviewScheduler.setEnabledForCurrentProfile(prefs, true))
        assertFalse(VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs))
    }

    @Test
    fun disabledGenericWebDavAndPhotoProfilesNeverQueuePreviewWork() {
        val manager = WorkManager.getInstance(context)
        prefs.edit().putBoolean(VideoPreviewScheduler.ENABLED_KEY, false).commit()
        VideoPreviewScheduler.schedule(context, candidate("clip.mp4"), treeUri)
        assertTrue(manager.getWorkInfosForUniqueWork("mounvix-video-preview-queue").get().isEmpty())

        prefs.edit()
            .putBoolean(VideoPreviewScheduler.ENABLED_KEY, true)
            .putString("webdav_url", "https://nas.example/dav/")
            .commit()
        VideoPreviewScheduler.schedule(context, candidate("clip.mp4"), treeUri)
        assertTrue(manager.getWorkInfosForUniqueWork("mounvix-video-preview-queue").get().isEmpty())

        prefs.edit().putString("webdav_url", "https://nas.example/mounvix/dav/share/").commit()
        VideoPreviewScheduler.schedule(context, candidate("photo.jpg"), treeUri)
        assertTrue(manager.getWorkInfosForUniqueWork("mounvix-video-preview-queue").get().isEmpty())
    }

    @Test
    fun genericSmbAndSftpProfilesNeverQueueMounvixPreviewWork() {
        val manager = WorkManager.getInstance(context)
        prefs.edit()
            .remove("webdav_url")
            .putString("smb_host", "nas.example")
            .putString("smb_share", "all")
            .putString("smb_user", "bob")
            .commit()
        VideoPreviewScheduler.schedule(context, candidate("clip.mp4"), treeUri)
        assertTrue(manager.getWorkInfosForUniqueWork("mounvix-video-preview-queue").get().isEmpty())

        prefs.edit()
            .remove("smb_host")
            .putString("sftp_host", "files.example")
            .putInt("sftp_port", 22)
            .putString("sftp_user", "bob")
            .commit()
        VideoPreviewScheduler.schedule(context, candidate("clip.mp4"), treeUri)
        assertTrue(manager.getWorkInfosForUniqueWork("mounvix-video-preview-queue").get().isEmpty())
    }

    private fun candidate(name: String): AutouploadCandidate {
        val identity = requireNotNull(RemoteSourceFactory.legacyReceiverIdentity(prefs))
        return AutouploadCandidate(
            treeKey = AutouploadIdentity.treeKey(treeUri),
            documentKey = "opaque-document-key",
            destinationKey = identity.destinationKey,
            name = name,
            relativePath = name,
            sizeBytes = 20L,
            modifiedMs = 30L,
            sourceUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, "doc-raw-id").toString()
        )
    }
}
