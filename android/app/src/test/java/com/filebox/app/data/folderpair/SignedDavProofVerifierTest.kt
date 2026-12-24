package com.mounvix.app.data.folderpair

import okhttp3.Interceptor
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.*
import org.junit.Test
import java.net.URI
import java.nio.ByteBuffer
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64

class SignedDavProofVerifierTest {
    private val base = URI("https://fixture.invalid/dav/")
    private val path = URI("https://fixture.invalid/dav/a%2Bb")
    private val root = "fixture-root-1"
    private val now = 1_800_000_000L
    private val hash = sha("fixture")
    private fun nonce(seed: Int) = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(ByteArray(32) { seed.toByte() })

    private fun sha(body: String) = MessageDigest.getInstance("SHA-256")
        .digest(body.toByteArray()).joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun context(n: Int = 1, code: Int = 207, depth: Int = 0) =
        DavProofContext(path, depth, code, hash, emptyMap(), nonce(n))

    // Independent fixture serialization (not verifier.payload): concatenated
    // length-prefixed UTF-8 bytes using ByteBuffer big endian.
    private fun signed(ctx: DavProofContext, mode: String = "present", issued: Long = now,
                       expires: Long = now + 30, id: String = root, key: KeyPair = signingKey): DavProofContext {
        val fields = listOf("Mounvix-DAV-proof-v1", "PROPFIND", id, ctx.uri.toASCIIString(),
            ctx.depth.toString(), ctx.status.toString(), ctx.decodedBodySha256, ctx.requestNonce!!,
            issued.toString(), expires.toString(), mode).map { it.toByteArray(Charsets.UTF_8) }
        val payload = ByteBuffer.allocate(fields.sumOf { it.size + 4 })
        fields.forEach { payload.putInt(it.size); payload.put(it) }
        val signature = Signature.getInstance("SHA256withRSA").apply {
            initSign(key.private)
            update(payload.array())
        }
        val wire = listOf("v1", issued.toString(), expires.toString(), mode,
            Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign())).joinToString(";")
        return ctx.copy(headers = mapOf(SignedDavProofVerifier.PROOF_HEADER to listOf(wire)))
    }

    private fun verifier(clock: () -> Long = { now }, cap: Int = 8192) =
        SignedDavProofVerifier(root, signingKey.public.encoded, clock, cap)

    @Test fun onlySignedResponseSpecificSemanticsAccepted() {
        val v = verifier()
        assertEquals(DavResponseProof(root), v.verify(signed(context())))
        assertEquals(DavResponseProof(root, false, true), v.verify(signed(context(2, 207, 1), "complete")))
        assertEquals(DavResponseProof(root, true, false), v.verify(signed(context(3, 404), "missing")))
        assertNull(v.verify(signed(context(4, 404, 1), "missing")))
        assertNull(v.verify(signed(context(5, 401), "missing")))
        assertNull(v.verify(signed(context(6, 207, 1), "present")))
        assertNull(v.verify(context(7, 404)))
    }

    @Test fun rootKeyUriHashDepthStatusNonceAndSignatureAreBound() {
        val correct = signed(context())
        val header = correct.headers.values.single().single()
        val invalid = listOf(
            correct.copy(uri = URI("https://fixture.invalid/dav/b")),
            correct.copy(depth = 1),
            correct.copy(status = 404),
            correct.copy(decodedBodySha256 = sha("other")),
            correct.copy(requestNonce = nonce(2)),
            correct.copy(requestNonce = null),
            correct.copy(headers = mapOf(SignedDavProofVerifier.PROOF_HEADER to listOf(header + "="))),
            signed(context(), id = "another-root"),
            signed(context(), key = wrongKey)
        )
        invalid.forEach { assertNull(verifier().verify(it)) }
        assertNull(SignedDavProofVerifier(root, wrongKey.public.encoded, { now }).verify(correct))
        assertEquals(DavResponseProof(root), verifier().verify(correct))
    }

    @Test fun expirySkewDuplicateHeadersAndWrongModeFailClosed() {
        val v = verifier()
        val valid = signed(context())
        val header = valid.headers.values.single().single()
        val invalid = listOf(
            signed(context(), expires = now),
            signed(context(), issued = now + 6, expires = now + 30),
            signed(context(), issued = now - 60, expires = now + 1),
            valid.copy(headers = mapOf(SignedDavProofVerifier.PROOF_HEADER to listOf(header, header))),
            valid.copy(headers = valid.headers + (SignedDavProofVerifier.PROOF_HEADER.lowercase() to listOf(header))),
            valid.copy(headers = mapOf(SignedDavProofVerifier.PROOF_HEADER to listOf(header.replace(";present;", ";complete;"))))
        )
        invalid.forEach { assertNull(v.verify(it)) }
        assertNotNull(v.verify(signed(context(), issued = now + 5, expires = now + 30)))
    }

    @Test fun replayCapacityAndClockRollbackFailClosedWithoutEvictingValidProofs() {
        var clock = now
        val v = verifier({ clock }, 1)
        val a = signed(context())
        val b = signed(context(2))
        assertNotNull(v.verify(a))
        assertNull(v.verify(a))
        assertNull(v.verify(b))
        clock = now - 1
        assertNull(v.verify(signed(context(3))))
        clock = now + 31
        assertNull(v.verify(a))
        assertNotNull(v.verify(signed(context(3), issued = clock, expires = clock + 30)))
        assertNull(v.verify(b))
    }

    @Test fun transportChallengesAreUniqueAndOldSignedResponseDoesNotReplay() {
        var firstWire: String? = null
        val challenges = ArrayList<String>()
        val t = OkHttpFolderPairTransport.fixture(base, "", "", verifier(), Interceptor { chain ->
            val req = chain.request()
            val n = req.header(SignedDavProofVerifier.NONCE_HEADER)!!
            challenges.add(n)
            val proof = signed(context(1).copy(requestNonce = n)).headers.values.single().single()
            val sentProof = firstWire ?: proof.also { firstWire = it }
            Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(207).message("fixture")
                .body("fixture".toResponseBody()).header(SignedDavProofVerifier.PROOF_HEADER, sentProof).build()
        })
        val req = WebDavPropfindRequest(path, 0, PROPFIND_BODY, 1000, 1024)
        t.propfind(req, InventoryCancellation.NONE).use { assertEquals(root, it.verifiedRootId) }
        t.propfind(req, InventoryCancellation.NONE).use { assertNull(it.verifiedRootId) }
        assertEquals(2, challenges.toSet().size)
        assertTrue(challenges.all { it.length == 43 })
    }

    @Test fun genericTransportSendsNoProofChallengeAndMalformedPinCannotVerify() {
        val t = OkHttpFolderPairTransport.fixture(base, "", "", interceptor = Interceptor { chain ->
            assertNull(chain.request().header(SignedDavProofVerifier.NONCE_HEADER))
            Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(404)
                .message("fixture").body("missing".toResponseBody())
                .header(SignedDavProofVerifier.PROOF_HEADER, "untrusted").build()
        })
        t.propfind(WebDavPropfindRequest(path, 0, PROPFIND_BODY, 1000, 1024), InventoryCancellation.NONE).use {
            assertFalse(it.authoritativeNotFound)
        }
        val malformed = SignedDavProofVerifier(root, ByteArray(300), { now })
        assertNull(malformed.verify(signed(context())))
    }

    companion object {
        private fun generate() = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val signingKey by lazy { generate() }
        private val wrongKey by lazy { generate() }
    }
}
