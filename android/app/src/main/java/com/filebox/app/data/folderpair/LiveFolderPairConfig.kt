package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import java.util.UUID

/** No credentials, real endpoint access or provisioned-route approval is
 * persisted in this record. The pinned key is public, explicitly enrolled
 * out-of-band; trust-on-first-use, private keys and server-supplied pins are
 * not accepted. The SAF URI is only a reference to an existing read grant.
 */
internal data class LiveFolderPairConfig(
    val profileKey: String,
    val pairId: String,
    val safTreeUri: String,
    val remoteRootUri: String,
    val remoteRootId: String,
    val publicPinBase64: String,
    val direction: PairDirection
) {
    init {
        require(FolderPairDemoConfig.validProfileKey(profileKey))
        require(UUID.fromString(pairId).toString() == pairId)
        parseSafTree(safTreeUri)
        canonicalHttpsRoot(remoteRootUri)
        require(remoteRootId.isNotBlank() && remoteRootId.length <= 512 && remoteRootId.none { it.isISOControl() })
        require(importPublicPin(publicPinBase64) == publicPinBase64)
        require(identity.leftRootId != identity.rightRootId)
    }

    val localBinding: SafTreeBinding get() = parseSafTree(safTreeUri)
    val identity get() = PairIdentity(pairId, localBinding.rootId, remoteRootId)
    val policy get() = FolderPairPolicy(identity, direction, allowPreviewTrash = false)

    fun pinBytes(): ByteArray = Base64.getDecoder().decode(publicPinBase64)

    fun matchesProfile(profile: LiveProfileIdentity): Boolean = try {
        if (profile.key != profileKey) false else {
            val base = canonicalHttpsRoot(profile.normalizedBaseUrl)
            val root = canonicalHttpsRoot(remoteRootUri)
            base.scheme == root.scheme && base.host == root.host &&
                effectivePort(base) == effectivePort(root) &&
                root.rawPath.length > base.rawPath.length && root.rawPath.startsWith(base.rawPath)
        }
    } catch (_: Exception) { false }

    companion object {
        fun enroll(profile: LiveProfileIdentity, safTreeUri: String, remoteRootUri: String,
                   remoteRootId: String, publicPin: String, direction: PairDirection): LiveFolderPairConfig {
            val result = LiveFolderPairConfig(profile.key, UUID.randomUUID().toString(), safTreeUri,
                remoteRootUri, remoteRootId, importPublicPin(publicPin), direction)
            require(result.matchesProfile(profile)) { "remote root does not match active HTTPS profile" }
            return result
        }

        private fun effectivePort(uri: URI) = if (uri.port == -1) 443 else uri.port

        internal fun canonicalHttpsRoot(raw: String): URI {
            require(raw.length in 9..4096)
            val uri = URI(raw)
            require(uri.scheme == "https" && uri.host != null && uri.host == uri.host.lowercase(Locale.ROOT) &&
                raw == uri.toASCIIString() && uri.rawUserInfo == null && uri.rawQuery == null && uri.rawFragment == null)
            // Existing strict WebDAV URI/segment policy, no normalization or
            // alias acceptance. A trailing slash and exact encoded path matter.
            require(DavRootBinding(uri, false).request("", true).toASCIIString() == raw)
            return uri
        }

        /** Import canonical padded X.509 SubjectPublicKeyInfo DER as base64,
         * or exactly one PUBLIC KEY PEM block. No RSA PRIVATE KEY/PKCS8/TOFU.
         * Re-encoding must match DER exactly; reject trailing bytes/weak keys.
         */
        internal fun importPublicPin(input: String): String {
            require(input.length in 1..2048)
            val text = input.trim().replace("\r\n", "\n")
            val b64 = if (text.startsWith("-----")) {
                val lines = text.split('\n')
                require(lines.size in 3..32 && lines.first() == "-----BEGIN PUBLIC KEY-----" &&
                    lines.last() == "-----END PUBLIC KEY-----")
                require(lines.subList(1, lines.lastIndex).all { it.length in 1..76 })
                lines.subList(1, lines.lastIndex).joinToString("")
            } else text
            require(b64.length in 172..1368 && b64.matches(Regex("[A-Za-z0-9+/]+={0,2}")))
            val der = Base64.getDecoder().decode(b64)
            require(der.size in 128..1024 && Base64.getEncoder().encodeToString(der) == b64)
            val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(der)) as? RSAPublicKey
                ?: throw IllegalArgumentException("RSA public key required")
            require(key.modulus.bitLength() in 2048..4096 && key.publicExponent.bitLength() in 17..32 &&
                key.publicExponent.testBit(0) && key.encoded.contentEquals(der))
            return b64
        }

        /** Canonical Android tree URI, no document/child paths or arbitrary
         * provider aliases. Android bridge checks actual persisted grant again.
         */
        internal fun parseSafTree(raw: String): SafTreeBinding {
            require(raw.length in 1..4096)
            val uri = URI(raw)
            require(uri.scheme == "content" && uri.rawAuthority == SafTreeBinding.LOCAL_AUTHORITY &&
                uri.rawQuery == null && uri.rawFragment == null && uri.rawUserInfo == null &&
                raw == uri.toASCIIString())
            val segments = uri.rawPath?.split('/') ?: throw IllegalArgumentException("invalid SAF tree")
            require(segments.size == 3 && segments[0].isEmpty() && segments[1] == "tree")
            val encoded = segments[2]
            val bytes = ByteArrayOutputStream()
            var i = 0
            while (i < encoded.length) {
                val c = encoded[i++]
                if (c == '%') {
                    require(i + 1 < encoded.length)
                    val a = encoded[i++].digitToIntOrNull(16) ?: throw IllegalArgumentException("invalid SAF encoding")
                    val b = encoded[i++].digitToIntOrNull(16) ?: throw IllegalArgumentException("invalid SAF encoding")
                    bytes.write((a shl 4) or b)
                } else {
                    require(c.code < 128)
                    bytes.write(c.code)
                }
            }
            val decoded = Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray())).toString()
            require(androidPathSegment(decoded) == encoded)
            return SafTreeBinding(SafTreeBinding.LOCAL_AUTHORITY, decoded)
        }

        private fun androidPathSegment(value: String): String = buildString {
            val hex = "0123456789ABCDEF"
            for (byte in value.toByteArray(Charsets.UTF_8)) {
                val n = byte.toInt() and 255
                val c = n.toChar()
                if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c in "_-.!~'()*") append(c)
                else { append('%'); append(hex[n ushr 4]); append(hex[n and 15]) }
            }
        }
    }
}

internal data class LiveProfileIdentity(val key: String, val normalizedBaseUrl: String) {
    init { require(FolderPairDemoConfig.validProfileKey(key)) }
}
