package com.mounvix.app.data.autoupload

import android.content.Context
import android.net.Uri
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import com.mounvix.app.data.source.MounvixPreviewClient
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import org.json.JSONObject

/** Enqueues a separate, best-effort preview job after the source upload receipt is durable. */
internal object VideoPreviewScheduler {
    const val ENABLED_KEY = "mounvix_video_preview_enabled"
    const val AI_ENABLED_KEY = "mounvix_ai_video_selection_enabled"
    private const val PROFILE_KEY = "mounvix_video_preview_profile_key"
    private const val AI_PROFILE_KEY = "mounvix_ai_video_selection_profile_key"
    const val ID_INPUT = "preview_job_id"
    const val DESCRIPTOR_PREFIX = "mounvix_video_preview_job_"
    private const val PREFERENCES = "mounvix_prefs"
    private const val AUTOUPLOAD_ENABLED_KEY = "autoupload_enabled"
    private const val QUEUE_NAME = "mounvix-video-preview-queue"
    private val MAX_AGE_MS = TimeUnit.DAYS.toMillis(7)

    fun currentProfileKey(prefs: android.content.SharedPreferences): String? {
        val identity = RemoteSourceFactory.legacyReceiverIdentity(prefs) ?: return null
        val webDavUrl = prefs.getString("webdav_url", null) ?: return null
        return identity.destinationKey.takeIf {
            identity.adapter == "webdav" && MounvixPreviewClient.matchesWebDavRoot(webDavUrl)
        }
    }

    fun isEnabledForCurrentProfile(prefs: android.content.SharedPreferences): Boolean {
        val key = currentProfileKey(prefs) ?: return false
        return prefs.getBoolean(ENABLED_KEY, false) && prefs.getString(PROFILE_KEY, null) == key
    }

    fun isAiEnabledForCurrentProfile(prefs: android.content.SharedPreferences): Boolean {
        val key = currentProfileKey(prefs) ?: return false
        return prefs.getBoolean(AI_ENABLED_KEY, false) && prefs.getString(AI_PROFILE_KEY, null) == key
    }

    fun setEnabledForCurrentProfile(prefs: android.content.SharedPreferences, enabled: Boolean): Boolean {
        val key = currentProfileKey(prefs)
        if (enabled && key == null) return false
        val editor = prefs.edit().putBoolean(ENABLED_KEY, enabled)
        if (enabled) editor.putString(PROFILE_KEY, key)
        else editor.putBoolean(AI_ENABLED_KEY, false).remove(AI_PROFILE_KEY)
        editor.apply()
        return enabled
    }

    fun setAiEnabledForCurrentProfile(prefs: android.content.SharedPreferences, enabled: Boolean): Boolean {
        val key = currentProfileKey(prefs)
        if (enabled && (key == null || !isEnabledForCurrentProfile(prefs))) return false
        val editor = prefs.edit().putBoolean(AI_ENABLED_KEY, enabled)
        if (enabled) editor.putString(AI_PROFILE_KEY, key)
        editor.apply()
        return enabled
    }

    fun schedule(context: Context, candidate: AutouploadCandidate, treeUri: Uri) {
        if (!candidate.name.isMounvixVideo() ||
            runCatching { AutouploadIdentity.treeKey(treeUri) }.getOrNull() != candidate.treeKey ||
            !candidate.isCurrentPreviewProfile(context)
        ) return
        val prefs = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        if (!prefs.getBoolean(AUTOUPLOAD_ENABLED_KEY, false) || !isEnabledForCurrentProfile(prefs)) return
        val id = sha256("${candidate.treeKey}|${candidate.documentKey}|${candidate.destinationKey}|${candidate.sizeBytes}|${candidate.modifiedMs}")
        val descriptor = JSONObject()
            .put("tree_key", candidate.treeKey)
            .put("document_key", candidate.documentKey)
            .put("destination_key", candidate.destinationKey)
            .put("relative_path", candidate.relativePath)
            .put("source_size", candidate.sizeBytes)
            .put("source_modified_ms", candidate.modifiedMs)
            .put("created_at_ms", System.currentTimeMillis())
        if (!prefs.edit().putString(DESCRIPTOR_PREFIX + id, descriptor.toString()).commit()) return

        val manager = WorkManager.getInstance(context)
        if (manager.getWorkInfosByTag(id).get().any { !it.state.isFinished }) return
        manager.enqueueUniqueWork(QUEUE_NAME, ExistingWorkPolicy.APPEND_OR_REPLACE, previewRequest(id))
        removeExpiredDescriptors(prefs)
    }

    internal fun previewRequest(id: String) = OneTimeWorkRequestBuilder<VideoPreviewWorker>()
        .addTag(id)
        .setInputData(Data.Builder().putString(ID_INPUT, id).build())
        .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.UNMETERED).build())
        .setBackoffCriteria(androidx.work.BackoffPolicy.EXPONENTIAL, 1, TimeUnit.MINUTES)
        .build()

    internal fun isExpired(descriptor: VideoPreviewDescriptor, nowMs: Long = System.currentTimeMillis()): Boolean =
        descriptor.createdAtMs <= 0L || nowMs - descriptor.createdAtMs > MAX_AGE_MS

    internal fun descriptor(prefs: android.content.SharedPreferences, id: String): VideoPreviewDescriptor? {
        if (!id.matches(Regex("[a-f0-9]{64}"))) return null
        val raw = prefs.getString(DESCRIPTOR_PREFIX + id, null) ?: return null
        return runCatching {
            val json = JSONObject(raw)
            VideoPreviewDescriptor(
                treeKey = json.getString("tree_key"),
                documentKey = json.getString("document_key"),
                destinationKey = json.getString("destination_key"),
                relativePath = json.getString("relative_path"),
                sourceSize = json.getLong("source_size"),
                sourceModifiedMs = json.getLong("source_modified_ms"),
                createdAtMs = json.getLong("created_at_ms")
            )
        }.getOrNull()
    }

    internal fun remove(prefs: android.content.SharedPreferences, id: String) {
        prefs.edit().remove(DESCRIPTOR_PREFIX + id).apply()
    }

    private fun removeExpiredDescriptors(prefs: android.content.SharedPreferences) {
        val now = System.currentTimeMillis()
        prefs.all.keys.filter { it.startsWith(DESCRIPTOR_PREFIX) }.forEach { key ->
            val created = runCatching { JSONObject(prefs.getString(key, null).orEmpty()).optLong("created_at_ms", 0L) }
                .getOrDefault(0L)
            if (created <= 0L || now - created > MAX_AGE_MS) prefs.edit().remove(key).apply()
        }
    }

    private fun AutouploadCandidate.isCurrentPreviewProfile(context: Context): Boolean {
        val prefs = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        val identity = RemoteSourceFactory.legacyReceiverIdentity(prefs) ?: return false
        val webDavUrl = prefs.getString("webdav_url", null) ?: return false
        return identity.adapter == "webdav" && identity.destinationKey == destinationKey &&
            MounvixPreviewClient.matchesWebDavRoot(webDavUrl)
    }

    private fun sha256(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
}

internal fun String.isMounvixVideo(): Boolean =
    substringAfterLast('.', "").lowercase(java.util.Locale.ROOT) in setOf("mp4", "mkv", "webm", "mov", "avi", "m4v")

internal data class VideoPreviewDescriptor(
    val treeKey: String,
    val documentKey: String,
    val destinationKey: String,
    val relativePath: String,
    val sourceSize: Long,
    val sourceModifiedMs: Long,
    val createdAtMs: Long
)
