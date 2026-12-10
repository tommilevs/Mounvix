package com.mounvix.app.data.autoupload

import android.graphics.Bitmap
import android.graphics.Color
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class VideoFrameSelectorTest {
    @Test
    fun rejectsAllDarkFrames() {
        val black = jpeg { _, _ -> Color.rgb(2, 2, 2) }
        assertTrue(VideoFrameSelector.rank(listOf(candidate(0L, black))).isEmpty())
    }

    @Test
    fun ranksSharpFrameAheadOfUniformBlurredFrame() {
        val sharp = jpeg { x, y -> if ((x + y) % 2 == 0) Color.WHITE else Color.BLACK }
        val blurred = jpeg { _, _ -> Color.rgb(127, 127, 127) }
        val ranked = VideoFrameSelector.rank(listOf(candidate(1L, blurred), candidate(0L, sharp)))
        assertEquals(2, ranked.size)
        assertEquals(0L, ranked.first().timestampUs)
    }

    @Test
    fun tiesUseEarlierTimestampAndIgnoreEmptyCandidate() {
        val flat = jpeg { _, _ -> Color.rgb(120, 120, 120) }
        val ranked = VideoFrameSelector.rank(listOf(candidate(3L, flat), candidate(1L, flat), candidate(2L, byteArrayOf())))
        assertEquals(2, ranked.size)
        assertEquals(listOf(1L, 3L), ranked.map { it.timestampUs })
    }

    private fun candidate(time: Long, bytes: ByteArray) = VideoFrameCandidate(time, bytes)

    private fun jpeg(colorAt: (Int, Int) -> Int): ByteArray {
        val bitmap = Bitmap.createBitmap(64, 64, Bitmap.Config.ARGB_8888)
        for (y in 0 until 64) for (x in 0 until 64) bitmap.setPixel(x, y, colorAt(x, y))
        return ByteArrayOutputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.JPEG, 90, out)
            bitmap.recycle()
            out.toByteArray()
        }
    }
}
