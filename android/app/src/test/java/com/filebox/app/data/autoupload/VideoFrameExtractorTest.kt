package com.mounvix.app.data.autoupload

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.OperationCanceledException
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], application = android.app.Application::class)
class VideoFrameExtractorTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val uri = Uri.parse("content://provider/document/video-id")

    @Test
    fun extractsAtTenFiftyAndNinetyPercentAndPreservesSmallPortraitDimensions() {
        val retriever = FakeRetriever(duration = 1_000L, sourceSize = 80 to 120) {
            Bitmap.createBitmap(80, 120, Bitmap.Config.ARGB_8888)
        }
        val frames = VideoFrameExtractor { retriever }.extract(context, uri)

        assertEquals(listOf(100_000L, 500_000L, 900_000L), retriever.requestedTimestamps)
        assertEquals(3, frames.size)
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(frames.first().jpeg, 0, frames.first().jpeg.size, bounds)
        assertEquals(80, bounds.outWidth)
        assertEquals(120, bounds.outHeight)
        assertTrue(frames.all { it.jpeg.size <= VideoFrameExtractor.MAX_FRAME_BYTES })
        assertTrue(retriever.released)
    }

    @Test
    fun unknownDurationReleasesRetrieverWithoutRequestingFrames() {
        val retriever = FakeRetriever(duration = null) { error("frame decoder must not run") }

        assertTrue(VideoFrameExtractor { retriever }.extract(context, uri).isEmpty())
        assertTrue(retriever.requestedTimestamps.isEmpty())
        assertTrue(retriever.released)
    }

    @Test
    fun cancellationAndElapsedLimitStopBeforeStartingMoreNativeDecodeCalls() {
        val cancelled = FakeRetriever(duration = 1_000L) { Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888) }
        assertThrows(OperationCanceledException::class.java) {
            VideoFrameExtractor { cancelled }.extract(context, uri, isCancelled = { true })
        }
        assertTrue(cancelled.requestedTimestamps.isEmpty())
        assertTrue(cancelled.released)

        val deadline = FakeRetriever(duration = 1_000L) { Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888) }
        assertTrue(VideoFrameExtractor { deadline }.extract(context, uri, maxElapsedMs = 0L).isEmpty())
        assertTrue(deadline.requestedTimestamps.isEmpty())
        assertTrue(deadline.released)
    }

    @Test
    fun rotatedPortraitFrameRetainsPortraitDimensionsWithoutUpscaling() {
        val retriever = FakeRetriever(duration = 1_000L, sourceSize = 144 to 256) {
            Bitmap.createBitmap(144, 256, Bitmap.Config.ARGB_8888)
        }
        val frames = VideoFrameExtractor { retriever }.extract(context, uri)
        assertEquals(3, frames.size)
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(frames.first().jpeg, 0, frames.first().jpeg.size, bounds)
        assertEquals(144, bounds.outWidth)
        assertEquals(256, bounds.outHeight)
        assertTrue(retriever.released)
    }

    @Test
    fun wideFrameScalesWithoutDistortionOrUpscaling() {
        val retriever = FakeRetriever(duration = 1_000L, sourceSize = 320 to 180) {
            Bitmap.createBitmap(256, 144, Bitmap.Config.ARGB_8888)
        }
        val frames = VideoFrameExtractor { retriever }.extract(context, uri)
        assertEquals(3, frames.size)
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(frames.first().jpeg, 0, frames.first().jpeg.size, bounds)
        assertEquals(256, bounds.outWidth)
        assertEquals(144, bounds.outHeight)
        assertTrue(retriever.released)
    }

    @Test
    fun cancellationAfterFirstNativeDecodeRecyclesBitmapAndReleasesRetriever() {
        var cancelled = false
        lateinit var bitmap: Bitmap
        val retriever = FakeRetriever(duration = 1_000L) {
            bitmap = Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888)
            cancelled = true
            bitmap
        }
        assertThrows(OperationCanceledException::class.java) {
            VideoFrameExtractor { retriever }.extract(context, uri, isCancelled = { cancelled })
        }
        assertEquals(1, retriever.requestedTimestamps.size)
        assertTrue(bitmap.isRecycled)
        assertTrue(retriever.released)
    }

    @Test
    fun unsupportedDecoderFrameIsSkippedAndTheRemainingSamplesContinue() {
        var calls = 0
        val retriever = FakeRetriever(duration = 1_000L) {
            calls++
            if (calls == 1) error("unsupported sample")
            Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888)
        }

        val frames = VideoFrameExtractor { retriever }.extract(context, uri)

        assertEquals(2, frames.size)
        assertEquals(3, retriever.requestedTimestamps.size)
        assertTrue(retriever.released)
    }

    private class FakeRetriever(
        private val duration: Long?,
        private val sourceSize: Pair<Int, Int> = 256 to 256,
        private val makeFrame: () -> Bitmap
    ) : VideoFrameRetriever {
        val requestedTimestamps = mutableListOf<Long>()
        var released = false

        override fun setDataSource(context: Context, uri: Uri) {
            assertEquals("content", uri.scheme)
        }

        override fun durationMs(): Long? = duration
        override fun dimensions(): Pair<Int, Int> = sourceSize

        override fun frameAt(timestampUs: Long, maxWidth: Int, maxHeight: Int): Bitmap {
            val scale = minOf(1.0, 256.0 / maxOf(sourceSize.first, sourceSize.second))
            assertEquals((sourceSize.first * scale).toInt(), maxWidth)
            assertEquals((sourceSize.second * scale).toInt(), maxHeight)
            requestedTimestamps += timestampUs
            return makeFrame()
        }

        override fun release() {
            released = true
        }
    }
}
