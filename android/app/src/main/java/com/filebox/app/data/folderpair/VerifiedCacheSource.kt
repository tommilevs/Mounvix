package com.mounvix.app.data.folderpair

import java.io.InputStream

/** Trusted fixture/provider seam. Evidence must bind the exact owner/version
 * and expected SHA before and after the stream. No network implementation.
 * Arbitrary blocking InputStreams cannot be forcibly cancelled here.
 */
internal interface VerifiedCacheSource {
    val key:CacheContentKey
    fun stillVerified():Boolean
    fun open():InputStream
}
