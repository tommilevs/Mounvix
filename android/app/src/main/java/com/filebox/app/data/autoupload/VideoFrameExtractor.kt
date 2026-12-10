package com.mounvix.app.data.autoupload

import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.OperationCanceledException
import java.io.ByteArrayOutputStream

internal interface VideoFrameRetriever {
    fun setDataSource(context: Context, uri: Uri)
    fun durationMs(): Long?
    fun dimensions(): Pair<Int, Int>?
    fun frameAt(timestampUs: Long, maxWidth: Int, maxHeight: Int): Bitmap?
    fun release()
}

private class AndroidVideoFrameRetriever : VideoFrameRetriever {
    private val retriever = MediaMetadataRetriever()

    override fun setDataSource(context: Context, uri: Uri) = retriever.setDataSource(context, uri)

    override fun durationMs(): Long? = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)
        ?.toLongOrNull()?.takeIf { it > 0L }

    override fun dimensions(): Pair<Int, Int>? {
        val width = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toIntOrNull() ?: return null
        val height = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toIntOrNull() ?: return null
        if (width <= 0 || height <= 0) return null
        val rotation = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION)?.toIntOrNull() ?: 0
        return if (rotation == 90 || rotation == 270) height to width else width to height
    }

    override fun frameAt(timestampUs: Long, maxWidth: Int, maxHeight: Int): Bitmap? =
        retriever.getScaledFrameAtTime(
            timestampUs,
            // Sync-only seeking can return the black intro keyframe for all three positions
            // when a short clip has a long GOP; decode the actual closest sampled frame.
            MediaMetadataRetriever.OPTION_CLOSEST,
            maxWidth,
            maxHeight
        )

    override fun release() = retriever.release()
}

/** Extracts a bounded set of small, rotated real frames; each decoder call is best-effort. */
internal class VideoFrameExtractor(
    private val retrieverFactory: () -> VideoFrameRetriever = ::AndroidVideoFrameRetriever
) {
    fun extract(
        context: Context,
        uri: Uri,
        isCancelled: () -> Boolean = { false },
        maxElapsedMs: Long = MAX_EXTRACTION_MS
    ): List<VideoFrameCandidate> {
        val retriever = retrieverFactory()
        try {
            retriever.setDataSource(context, uri)
            val durationMs = retriever.durationMs() ?: return emptyList()
            val dimensions = retriever.dimensions() ?: return emptyList()
            val scale = minOf(1.0, MAX_FRAME_SIDE.toDouble() / maxOf(dimensions.first, dimensions.second))
            val frameWidth = maxOf(1, (dimensions.first * scale).toInt())
            val frameHeight = maxOf(1, (dimensions.second * scale).toInt())
            val targetsUs = listOf(10L, 50L, 90L).map { durationMs * it * 10L }.distinct()
            val startedAt = System.nanoTime()
            val frames = ArrayList<VideoFrameCandidate>(targetsUs.size)
            for (timestampUs in targetsUs) {
                if (isCancelled()) throw OperationCanceledException("Preview extraction cancelled")
                if ((System.nanoTime() - startedAt) / 1_000_000L >= maxElapsedMs) break
                val bitmap = try {
                    retriever.frameAt(timestampUs, frameWidth, frameHeight)
                } catch (error: OperationCanceledException) {
                    throw error
                } catch (_: RuntimeException) {
                    null
                } ?: continue
                try {
                    if (isCancelled()) throw OperationCanceledException("Preview extraction cancelled")
                    if (bitmap.width !in 1..MAX_FRAME_SIDE || bitmap.height !in 1..MAX_FRAME_SIDE) continue
                    val output = ByteArrayOutputStream()
                    if (!bitmap.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, output)) continue
                    val bytes = output.toByteArray()
                    if (bytes.size <= MAX_FRAME_BYTES) frames += VideoFrameCandidate(timestampUs, bytes)
                } finally {
                    bitmap.recycle()
                }
            }
            return frames
        } finally {
            retriever.release()
        }
    }

    companion object {
        const val MAX_FRAME_SIDE = 256
        const val MAX_FRAME_BYTES = 256 * 1024
        const val MAX_EXTRACTION_MS = 10_000L
        private const val JPEG_QUALITY = 82
    }
}
