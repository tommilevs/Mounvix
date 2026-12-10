package com.mounvix.app.data.autoupload

import android.graphics.BitmapFactory
import kotlin.math.max

internal data class VideoFrameCandidate(val timestampUs: Long, val jpeg: ByteArray)

/** Ranks real frames from one video by sampled sharpness after rejecting nearly-black frames. */
internal object VideoFrameSelector {
    private const val MAX_FRAME_BYTES = 256 * 1024
    private const val MAX_FRAME_SIDE = 256
    private const val BLACK_LUMA_THRESHOLD = 10.0

    fun rank(candidates: List<VideoFrameCandidate>): List<VideoFrameCandidate> = candidates.mapNotNull { candidate ->
        if (candidate.jpeg.isEmpty() || candidate.jpeg.size > MAX_FRAME_BYTES) return@mapNotNull null
        val options = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(candidate.jpeg, 0, candidate.jpeg.size, options)
        if (options.outWidth <= 0 || options.outHeight <= 0 ||
            options.outWidth > MAX_FRAME_SIDE || options.outHeight > MAX_FRAME_SIDE
        ) return@mapNotNull null
        val bitmap = BitmapFactory.decodeByteArray(candidate.jpeg, 0, candidate.jpeg.size) ?: return@mapNotNull null
        try {
            score(bitmap)?.let { candidate to it }
        } finally {
            bitmap.recycle()
        }
    }.sortedWith(
        compareByDescending<Pair<VideoFrameCandidate, Double>> { it.second }
            .thenBy { it.first.timestampUs }
    ).map { it.first }

    private fun score(bitmap: android.graphics.Bitmap): Double? {
        if (bitmap.width < 3 || bitmap.height < 3) return null
        val width = bitmap.width
        val height = bitmap.height
        val pixels = IntArray(width * height)
        bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
        var luminance = 0.0
        var luminanceCount = 0
        for (y in 0 until height step 2) for (x in 0 until width step 2) {
            luminance += luma(pixels[y * width + x])
            luminanceCount++
        }
        if (luminance / max(1, luminanceCount) < BLACK_LUMA_THRESHOLD) return null

        var sum = 0.0
        var squares = 0.0
        var count = 0
        for (y in 1 until height - 1 step 2) for (x in 1 until width - 1 step 2) {
            val center = luma(pixels[y * width + x])
            val laplacian = 4 * center -
                luma(pixels[y * width + x - 1]) - luma(pixels[y * width + x + 1]) -
                luma(pixels[(y - 1) * width + x]) - luma(pixels[(y + 1) * width + x])
            sum += laplacian
            squares += laplacian * laplacian
            count++
        }
        val mean = sum / max(1, count)
        return squares / max(1, count) - mean * mean
    }

    private fun luma(color: Int): Double =
        0.299 * ((color shr 16) and 0xff) + 0.587 * ((color shr 8) and 0xff) + 0.114 * (color and 0xff)
}
