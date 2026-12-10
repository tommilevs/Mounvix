package com.mounvix.app.data.autoupload

import android.content.Context
import android.content.SharedPreferences
import android.net.Uri
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.mounvix.app.BuildConfig
import com.mounvix.app.data.feed.NativeProfileSecretStore
import com.mounvix.app.data.source.RemoteCredentialRepository
import com.mounvix.app.data.source.SourceRevision
import com.mounvix.app.data.source.StorageSource
import com.mounvix.app.data.source.WebDavStorageSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException

/** Separate best-effort poster job; never participates in the original upload's retry/result state. */
internal class VideoPreviewWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    internal data class Dependencies(
        val preferences: (Context) -> SharedPreferences = { it.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE) },
        val readerFactory: (android.content.ContentResolver) -> AutouploadMetadataReader = ::AutouploadSafReader,
        val sourceFactory: (SharedPreferences, Context) -> StorageSource? = { prefs, ctx ->
            val credentials = RemoteCredentialRepository(prefs, NativeProfileSecretStore(ctx))
            RemoteSourceFactory.fromPrefs(prefs, credentials)
        },
        val wifiGuardFactory: (Context) -> AutouploadNetworkGuard = ::AutouploadWifiGuard,
        val frameExtractor: VideoFrameExtractor = VideoFrameExtractor(),
        val nowMs: () -> Long = System::currentTimeMillis
    )

    internal var dependencies = Dependencies()

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val prefs = dependencies.preferences(applicationContext)
        val id = inputData.getString(VideoPreviewScheduler.ID_INPUT) ?: return@withContext Result.success()
        var retainDescriptor = false
        try {
            val descriptor = VideoPreviewScheduler.descriptor(prefs, id) ?: return@withContext Result.success()
            if (VideoPreviewScheduler.isExpired(descriptor, dependencies.nowMs())) {
                diagnostic("expired")
                return@withContext Result.success()
            }
            if (!isCurrentProfile(prefs, descriptor) || !isEnabled(prefs)) {
                diagnostic("profile-or-consent")
                return@withContext Result.success()
            }
            val wifi = dependencies.wifiGuardFactory(applicationContext)
            if (!wifi.isWifiConnected()) {
                retainDescriptor = true
                return@withContext Result.retry()
            }
            val treeUri = prefs.getString(TREE_KEY, null)?.let(Uri::parse) ?: return@withContext Result.success()
            val reader = dependencies.readerFactory(applicationContext.contentResolver)
            val entry = reader.entries(treeUri).firstOrNull { candidate ->
                isStopped.not() && runCatching {
                    AutouploadIdentity.documentKey(candidate.documentUri) == descriptor.documentKey
                }.getOrDefault(false)
            } ?: run {
                diagnostic("source-not-found")
                return@withContext Result.success()
            }
            if (isStopped || entry.relativePath != descriptor.relativePath ||
                entry.sizeBytes != descriptor.sourceSize || entry.modifiedMs != descriptor.sourceModifiedMs
            ) {
                diagnostic("source-changed")
                return@withContext Result.success()
            }

            val source = dependencies.sourceFactory(prefs, applicationContext) as? WebDavStorageSource
                ?: return@withContext Result.success()
            if (!isCurrentProfile(prefs, descriptor) || !isEnabled(prefs) || !wifi.isWifiConnected()) {
                retainDescriptor = !wifi.isWifiConnected()
                return@withContext if (retainDescriptor) Result.retry() else Result.success()
            }
            val api = source.mounvixPreviewClient() ?: return@withContext Result.success()
            val destination = AutouploadIdentity.normalizeDestination(prefs.getString(DESTINATION_KEY, "Mounvix") ?: "Mounvix")
            val remotePath = "$destination/${descriptor.relativePath}".trim('/')
            val localCandidates = dependencies.frameExtractor.extract(
                applicationContext,
                entry.documentUri,
                isCancelled = { isStopped },
                maxElapsedMs = VideoFrameExtractor.MAX_EXTRACTION_MS
            )
            if (isStopped || localCandidates.isEmpty()) {
                diagnostic("no-decoded-frames")
                return@withContext Result.success()
            }
            val ranked = VideoFrameSelector.rank(localCandidates).take(3)
            if (ranked.isEmpty()) {
                diagnostic("no-eligible-frames")
                return@withContext Result.success()
            }
            if (!isEnabled(prefs) || !isCurrentProfile(prefs, descriptor) || !wifi.isWifiConnected()) {
                retainDescriptor = !wifi.isWifiConnected()
                return@withContext if (retainDescriptor) Result.retry() else Result.success()
            }
            val capability = api.capabilities(remotePath) ?: run {
                diagnostic("capability-unavailable")
                return@withContext Result.success()
            }
            val revision = SourceRevision(
                size = capability.sourceSize ?: return@withContext Result.success(),
                mtimeNs = capability.sourceMtimeNs ?: return@withContext Result.success()
            )
            if (!capability.videoPreviewUpload || revision.size != descriptor.sourceSize ||
                isStopped || !isEnabled(prefs) || !isCurrentProfile(prefs, descriptor) || !wifi.isWifiConnected()
            ) {
                retainDescriptor = !wifi.isWifiConnected()
                return@withContext if (retainDescriptor) Result.retry() else Result.success()
            }
            if (!api.uploadPoster(remotePath, revision, ranked.first().jpeg)) {
                diagnostic("fallback-upload-failed")
                return@withContext Result.success()
            }
            diagnostic("fallback-uploaded")

            if (ranked.size < 2 || !capability.aiVideoSelection ||
                !VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs) ||
                !isEnabled(prefs) || !isCurrentProfile(prefs, descriptor) || !wifi.isWifiConnected()
            ) return@withContext Result.success()
            val selectedIndex = api.selectFrame(remotePath, revision, ranked.take(2).map { it.jpeg })
                ?: return@withContext Result.success()
            if (selectedIndex !in 0..1 || selectedIndex == 0 || isStopped ||
                !VideoPreviewScheduler.isAiEnabledForCurrentProfile(prefs) ||
                !isEnabled(prefs) || !isCurrentProfile(prefs, descriptor) || !wifi.isWifiConnected()
            ) return@withContext Result.success()
            api.uploadPoster(remotePath, revision, ranked[selectedIndex].jpeg)
            Result.success()
        } catch (error: CancellationException) {
            retainDescriptor = true
            throw error
        } catch (_: IOException) {
            diagnostic("io-failure")
            Result.success()
        } catch (_: Exception) {
            diagnostic("local-failure")
            Result.success()
        } finally {
            if (!retainDescriptor) VideoPreviewScheduler.remove(prefs, id)
        }
    }

    private fun diagnostic(stage: String) {
        if (BuildConfig.DEBUG) android.util.Log.d("MounvixVideoPreview", stage)
    }

    private fun isCurrentProfile(prefs: SharedPreferences, descriptor: VideoPreviewDescriptor): Boolean {
        val identity = RemoteSourceFactory.legacyReceiverIdentity(prefs) ?: return false
        val treeUri = prefs.getString(TREE_KEY, null)?.let { raw -> runCatching { Uri.parse(raw) }.getOrNull() } ?: return false
        val treeKey = runCatching { AutouploadIdentity.treeKey(treeUri) }.getOrNull() ?: return false
        return identity.adapter == "webdav" && identity.destinationKey == descriptor.destinationKey &&
            treeKey == descriptor.treeKey && descriptor.relativePath.isNotBlank()
    }

    private fun isEnabled(prefs: SharedPreferences): Boolean =
        prefs.getBoolean(AUTOUPLOAD_ENABLED_KEY, false) &&
            VideoPreviewScheduler.isEnabledForCurrentProfile(prefs)

    companion object {
        private const val PREFERENCES = "mounvix_prefs"
        private const val TREE_KEY = "autoupload_tree"
        private const val DESTINATION_KEY = "autoupload_dest"
        private const val AUTOUPLOAD_ENABLED_KEY = "autoupload_enabled"
    }
}
