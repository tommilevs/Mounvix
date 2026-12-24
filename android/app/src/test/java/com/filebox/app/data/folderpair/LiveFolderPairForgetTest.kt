package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.security.KeyPairGenerator
import java.util.Base64

class LiveFolderPairForgetTest {
    @get:Rule val temp = TemporaryFolder()
    private val profile = LiveProfileIdentity("a".repeat(64), "https://fixture.invalid/app/")
    private val other = profile.copy(key = "b".repeat(64))
    private fun config(active: LiveProfileIdentity = profile) = LiveFolderPairConfig.enroll(
        active, "content://com.android.externalstorage.documents/tree/primary%3AGranted",
        "https://fixture.invalid/app/dav/share/", "fixture-root", pin, PairDirection.BIDIRECTIONAL
    )

    @Test fun explicitForgetOnlyRemovesExactlyCurrentProfileMetadata() {
        val dir = temp.newFolder()
        val store = LiveFolderPairConfigStore(dir)
        val c = config()
        val otherConfig = config(other)
        assertTrue(store.save(c, profile, LiveConfigRead.Missing))
        assertTrue(store.save(otherConfig, other, LiveConfigRead.Missing))
        val otherFile = dir.resolve("live-" + other.key + ".cfg")
        val otherBytes = otherFile.readBytes()
        // This is an unrelated local file, not even an enrolled profile.
        val untouched = dir.resolve("unrelated.metadata").apply { writeText("keep") }
        val expected = LiveConfigRead.Saved(c)
        assertFalse(store.forget(profile, expected, explicitConfirmation = false))
        assertFalse(store.forget(other, expected, explicitConfirmation = true))
        assertEquals(expected, store.load(profile.key))
        assertTrue(store.forget(profile, expected, explicitConfirmation = true))
        val reopened = LiveFolderPairConfigStore(dir)
        assertEquals(LiveConfigRead.Missing, reopened.load(profile.key))
        assertEquals(LiveConfigRead.Saved(otherConfig), reopened.load(other.key))
        assertArrayEquals(otherBytes, otherFile.readBytes())
        assertEquals("keep", untouched.readText())
        assertFalse(reopened.forget(profile, expected, explicitConfirmation = true))
        assertFalse(reopened.forget(profile, LiveConfigRead.Missing, explicitConfirmation = true))
        val fresh = config()
        assertNotEquals(c.pairId, fresh.pairId)
        assertTrue(reopened.save(fresh, profile, LiveConfigRead.Missing))
    }

    @Test fun staleChangeAndCorruptRecordAreRetained() {
        val dir = temp.newFolder()
        val store = LiveFolderPairConfigStore(dir)
        val c = config()
        val expected = LiveConfigRead.Saved(c)
        assertTrue(store.save(c, profile, LiveConfigRead.Missing))
        val changed = c.copy(direction = PairDirection.LEFT_TO_RIGHT)
        assertTrue(store.save(changed, profile, expected))
        assertFalse(store.forget(profile, expected, explicitConfirmation = true))
        assertEquals(LiveConfigRead.Saved(changed), store.load(profile.key))
        val file = dir.resolve("live-" + profile.key + ".cfg")
        val corrupted = file.readBytes().also { it[10] = (it[10].toInt() xor 1).toByte() }
        file.writeBytes(corrupted)
        assertEquals(LiveConfigRead.Unavailable, store.load(profile.key))
        assertFalse(store.forget(profile, LiveConfigRead.Saved(changed), explicitConfirmation = true))
        assertFalse(store.forget(profile, LiveConfigRead.Unavailable, explicitConfirmation = true))
        assertArrayEquals(corrupted, file.readBytes())
    }

    companion object {
        private val pin by lazy {
            Base64.getEncoder().encodeToString(KeyPairGenerator.getInstance("RSA").apply {
                initialize(2048)
            }.generateKeyPair().public.encoded)
        }
    }
}
