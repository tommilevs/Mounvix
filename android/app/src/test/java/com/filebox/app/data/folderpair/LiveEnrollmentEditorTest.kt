package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.util.Base64

class LiveEnrollmentEditorTest {
    private val profile = LiveProfileIdentity("a".repeat(64), "https://fixture.invalid/app/")
    private val tree = "content://com.android.externalstorage.documents/tree/primary%3AGranted"
    private val root = "https://fixture.invalid/app/dav/share/"
    private val pin get() = Base64.getEncoder().encodeToString(key.public.encoded)
    private fun draft(grant: EnrollmentGrant = EnrollmentGrant.PICKED_READ_PERSISTABLE) =
        LiveEnrollmentDraft(treeUri = tree, grant = grant, remoteRootUri = root, remoteRootId = "fixture-root",
            publicPin = pin, pinConfirmedOutOfBand = true)
    private fun assess(draft: LiveEnrollmentDraft, saved: LiveConfigRead = LiveConfigRead.Missing,
                       current: LiveProfileIdentity? = profile) =
        LiveEnrollmentEditor.assess(current, saved, draft)

    @Test fun noProfileRecordTreeGrantOrPinFailsClosed() {
        val d = draft()
        assertEquals(EnrollmentValidation.PROFILE_REQUIRED, assess(d, current = null).status)
        assertEquals(EnrollmentValidation.RECORD_UNAVAILABLE, assess(d, LiveConfigRead.Unavailable).status)
        assertEquals(EnrollmentValidation.TREE_REQUIRED, assess(d.copy(treeUri = "")).status)
        assertEquals(EnrollmentValidation.TREE_INVALID, assess(d.copy(treeUri = "content://other/tree/a")).status)
        assertEquals(EnrollmentValidation.READ_GRANT_REQUIRED, assess(d.copy(grant = EnrollmentGrant.NONE)).status)
        assertEquals(EnrollmentValidation.ROOT_URI_INVALID, assess(d.copy(remoteRootUri = "http://fixture.invalid/app/dav/share/")).status)
        assertEquals(EnrollmentValidation.ROOT_ID_INVALID, assess(d.copy(remoteRootId = "")).status)
        assertEquals(EnrollmentValidation.PUBLIC_PIN_INVALID, assess(d.copy(publicPin = "private")).status)
        assertEquals(EnrollmentValidation.ROOT_OUTSIDE_PROFILE,
            assess(d.copy(remoteRootUri = "https://foreign.invalid/app/dav/share/")).status)
        assertNull(assess(d.copy(grant = EnrollmentGrant.NONE)).candidate)
    }

    @Test fun outOfBandFingerprintConfirmationRequiredButNotRouteApproval() {
        val d = draft().copy(pinConfirmedOutOfBand = false)
        val blocked = assess(d)
        assertEquals(EnrollmentValidation.PIN_CONFIRMATION_REQUIRED, blocked.status)
        val expected = MessageDigest.getInstance("SHA-256").digest(key.public.encoded)
            .joinToString(":") { "%02X".format(it.toInt() and 255) }
        assertEquals(expected, blocked.publicFingerprint)
        assertNull(blocked.candidate)
        val ready = assess(d.copy(pinConfirmedOutOfBand = true))
        assertEquals(EnrollmentValidation.READY, ready.status)
        val c = ready.candidate!!
        assertEquals(profile.key, c.profileKey)
        assertEquals(pin, c.publicPinBase64)
        assertFalse(c.policy.allowPreviewTrash)
        assertNull(LivePreviewAdmission.issue(c, true, false, 1000))
        assertNull(LivePreviewAdmission.issue(c, false, true, 1000))
    }

    @Test fun savedRecordDirectionOnlyKeepsPairAndReenrollmentNeedsNewIdentity() {
        val existing = assess(draft()).candidate!!
        val saved = LiveConfigRead.Saved(existing)
        val restored = LiveEnrollmentDraft.from(saved, EnrollmentGrant.PERSISTED_READ)
        val direction = assess(restored.copy(direction = PairDirection.LEFT_TO_RIGHT), saved)
        assertEquals(EnrollmentValidation.READY, direction.status)
        assertEquals(existing.pairId, direction.candidate!!.pairId)
        assertFalse(direction.replacesEnrollment)
        val changed = restored.copy(remoteRootId = "new-root")
        assertEquals(EnrollmentValidation.PIN_CONFIRMATION_REQUIRED, assess(changed, saved).status)
        val confirmPin = changed.copy(pinConfirmedOutOfBand = true)
        val blocked = assess(confirmPin, saved)
        assertEquals(EnrollmentValidation.REPLACEMENT_CONFIRMATION_REQUIRED, blocked.status)
        assertTrue(blocked.replacesEnrollment)
        assertNull(blocked.candidate)
        val ready = assess(confirmPin.copy(replacementConfirmed = true), saved)
        assertEquals(EnrollmentValidation.READY, ready.status)
        assertTrue(ready.replacesEnrollment)
        assertNotEquals(existing.pairId, ready.candidate!!.pairId)
    }

    @Test fun cancelRestoresSavedStateAndProfileSwitchCannotReuseRecord() {
        val existing = assess(draft()).candidate!!
        val saved = LiveConfigRead.Saved(existing)
        val restored = LiveEnrollmentDraft.from(saved, EnrollmentGrant.NONE)
        assertEquals(existing.remoteRootUri, restored.remoteRootUri)
        assertFalse(restored.pinConfirmedOutOfBand)
        assertFalse(restored.replacementConfirmed)
        assertEquals(EnrollmentValidation.READ_GRANT_REQUIRED, assess(restored, saved).status)
        assertEquals(EnrollmentValidation.RECORD_UNAVAILABLE, assess(restored, saved,
            profile.copy(key = "b".repeat(64))).status)
        val cancelled = LiveEnrollmentDraft.from(LiveConfigRead.Missing, EnrollmentGrant.NONE)
        assertEquals("", cancelled.treeUri)
        assertEquals("", cancelled.publicPin)
        assertEquals(EnrollmentValidation.TREE_REQUIRED, assess(cancelled).status)
    }

    companion object {
        private val key by lazy { KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair() }
    }
}
