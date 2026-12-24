package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.URI
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Proposed opt-in Mounvix DAV proof contract, not activated against any server.
 * A provisioned root-specific RSA public key is pinned out of band. The provider
 * must authenticate and authorize the request, verify actual storage identity,
 * compute the exact decoded response body hash, and sign only true semantics.
 * TLS and a generic WebDAV status/header alone do not satisfy this contract.
 *
 * Request: X-Mounvix-DAV-Nonce = 32 random bytes, canonical base64url (no pad).
 * Response: X-Mounvix-DAV-Proof = v1;issuedEpochSec;expiresEpochSec;mode;signature
 * Signature: SHA256withRSA over the length-framed binary fields in payload().
 * mode: "present" (207 depth 0), "complete" (207 depth 1), "missing" (404 depth 0).
 * A server not able to attest semantics MUST omit the proof.
 */
internal class SignedDavProofVerifier(
    private val expectedRootId: String,
    pinnedPublicKeyDer: ByteArray,
    private val epochSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    private val maxReplayEntries: Int = 8192
) : DavResponseProofVerifier {
    private val publicKey: RSAPublicKey?
    private val seen = LinkedHashMap<String, Long>()
    // If wall time moves backwards after accepting a nonce, fail closed. Never
    // evict a still-valid nonce under capacity pressure or roll back the cache.
    private var latestClock = -1L

    init {
        require(expectedRootId.isNotBlank() && expectedRootId.length <= 512 &&
            expectedRootId.none { it.isISOControl() })
        require(maxReplayEntries in 1..16_384)
        require(pinnedPublicKeyDer.size in 128..1024)
        publicKey = try {
            (KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(pinnedPublicKeyDer)) as? RSAPublicKey)
                ?.takeIf { it.modulus.bitLength() in 2048..4096 && it.publicExponent.bitLength() in 17..32 }
        } catch (_: Exception) { null }
    }

    @Synchronized
    override fun verify(context: DavProofContext): DavResponseProof? {
        return try {
            verifyChecked(context)
        } catch (_: Exception) { null }
    }

    private fun verifyChecked(context: DavProofContext): DavResponseProof? {
        val key = publicKey ?: return null
        val now = epochSeconds()
        // Epoch bounds avoid arithmetic overflow/implausible clocks. 2100 cap is
        // a protocol-version boundary rather than a silent unsigned fallback.
        if (now !in 0L..4_102_444_800L || now < latestClock) return null
        latestClock = now
        val nonce = context.requestNonce ?: return null
        if (!canonicalBase64(nonce, 32) || nonce in seen) return null
        val raw = context.headers.entries.filter { it.key.equals(PROOF_HEADER, true) }
        val value = raw.singleOrNull()?.value?.singleOrNull() ?: return null
        if (value.length > 1024) return null
        val parts = value.split(';')
        if (parts.size != 5 || parts[0] != "v1") return null
        val issued = epoch(parts[1]) ?: return null
        val expires = epoch(parts[2]) ?: return null
        // Lifetime <= 60s, at most 5s clock skew on issuance, no expiry grace.
        if (issued > now + 5 || expires <= now || expires <= issued || expires - issued > 60) return null
        val mode = parts[3]
        val present = context.status == 207 && context.depth == 0 && mode == "present"
        val complete = context.status == 207 && context.depth == 1 && mode == "complete"
        val missing = context.status == 404 && context.depth == 0 && mode == "missing"
        if (!present && !complete && !missing) return null
        if (context.uri.scheme != "https" || context.uri.host.isNullOrBlank() ||
            context.uri.rawUserInfo != null || context.uri.rawQuery != null || context.uri.rawFragment != null ||
            context.uri.toASCIIString().length > 8192 || !HASH.matches(context.decodedBodySha256)) return null
        val signatureBytes = (key.modulus.bitLength() + 7) / 8
        if (!canonicalBase64(parts[4], signatureBytes)) return null
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initVerify(key)
        sig.update(payload(expectedRootId, context.uri, context.depth, context.status,
            context.decodedBodySha256, nonce, issued, expires, mode))
        if (!sig.verify(Base64.getUrlDecoder().decode(parts[4]))) return null
        seen.entries.removeAll { it.value <= now }
        if (seen.size >= maxReplayEntries) return null
        seen[nonce] = expires
        return DavResponseProof(expectedRootId, missing, complete)
    }

    companion object {
        const val NONCE_HEADER = "X-Mounvix-DAV-Nonce"
        const val PROOF_HEADER = "X-Mounvix-DAV-Proof"
        private val HASH = Regex("[0-9a-f]{64}")
        private val B64 = Regex("[A-Za-z0-9_-]+")
        private val EPOCH = Regex("0|[1-9][0-9]{0,9}")

        private fun epoch(s: String): Long? =
            if (EPOCH.matches(s)) s.toLongOrNull()?.takeIf { it <= 4_102_444_800L } else null

        private fun canonicalBase64(value: String, size: Int): Boolean {
            if (value.length != (size * 8 + 5) / 6 || !B64.matches(value)) return false
            val decoded = Base64.getUrlDecoder().decode(value)
            return decoded.size == size && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded) == value
        }

        /** Each UTF-8 field has a 32-bit big-endian byte count, then exact bytes.
         * Numbers use canonical non-negative ASCII decimal without leading zero.
         * Provider must reconstruct the same absolute canonical HTTPS URI,
         * preserving case, explicit/default port form and percent encoding.
         * A proxy unable to reconstruct it cannot issue proof.
         */
        internal fun payload(root: String, uri: URI, depth: Int, status: Int, hash: String,
                             nonce: String, issued: Long, expires: Long, mode: String): ByteArray {
            val out = ByteArrayOutputStream()
            DataOutputStream(out).use { data ->
                for (value in listOf("Mounvix-DAV-proof-v1", "PROPFIND", root, uri.toASCIIString(),
                    depth.toString(), status.toString(), hash, nonce, issued.toString(), expires.toString(), mode)) {
                    val bytes = value.toByteArray(Charsets.UTF_8)
                    data.writeInt(bytes.size)
                    data.write(bytes)
                }
            }
            return out.toByteArray()
        }
    }
}
