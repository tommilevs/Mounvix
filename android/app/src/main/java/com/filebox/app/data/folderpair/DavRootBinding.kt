package com.mounvix.app.data.folderpair

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale

/** Exact URI origin and decoded path-segment boundary; never follows hrefs as URLs. */
internal class DavRootBinding(base: URI, allowCleartext: Boolean) {
    private val scheme = base.scheme?.lowercase(Locale.ROOT) ?: ""
    private val host = base.host ?: ""
    private val port = base.port
    private val rootSegments: List<String>

    init {
        require(scheme == "https" || scheme == "http" && allowCleartext)
        require(host.isNotBlank() && (port == -1 || port in 1..65535))
        require(!base.isOpaque && base.rawUserInfo == null && base.rawQuery == null && base.rawFragment == null)
        rootSegments = try { segments(base) } catch (_: IOException) { throw IllegalArgumentException("unsafe WebDAV root") }
        require(rootSegments.isEmpty() || validRelative(rootSegments.joinToString("/")))
    }

    fun validRelative(path: String): Boolean =
        FolderPairPlanner.isRelativePath(path) && path.split('/').none { ambiguousPercent(it) || !validUnicode(it) }

    fun request(relative: String, directory: Boolean): URI {
        if (relative.isNotEmpty() && !validRelative(relative)) throw DavUnavailable()
        val parts = if (relative.isEmpty()) rootSegments else rootSegments + relative.split('/')
        // Encode each UTF-8 segment exactly once, preserving Unicode normalization
        // and avoiding java.net.URI.toASCIIString normalization of raw characters.
        val path = "/" + parts.joinToString("/") { encodeSegment(it) }
        val normalized = if (directory && !path.endsWith('/')) "$path/" else path
        return try {
            val authority = URI(scheme, null, host, port, "/", null, null).rawAuthority
            URI("$scheme://$authority$normalized")
        } catch (_: Exception) { throw DavUnavailable() }
    }

    fun relativeHref(raw: String): String {
        if (raw.length !in 1..8192) throw DavUnavailable()
        val uri = try { URI(raw.trim()) } catch (_: Exception) { throw DavUnavailable() }
        if (uri.isOpaque || uri.rawQuery != null || uri.rawFragment != null || uri.rawUserInfo != null) throw DavUnavailable()
        if (uri.isAbsolute) {
            if (!scheme.equals(uri.scheme, true) || !host.equals(uri.host, true) ||
                effectivePort(scheme, port) != effectivePort(uri.scheme, uri.port)) throw DavUnavailable()
        } else if (uri.rawAuthority != null) throw DavUnavailable()
        val parts = segments(uri)
        if (parts.size < rootSegments.size || parts.take(rootSegments.size) != rootSegments) throw DavUnavailable()
        val rel = parts.drop(rootSegments.size).joinToString("/")
        if (rel.isNotEmpty() && !validRelative(rel)) throw DavUnavailable()
        return rel
    }

    private fun segments(uri: URI): List<String> {
        // A provider must encode non-ASCII href bytes; never normalize raw Unicode.
        val raw = uri.rawPath ?: throw DavUnavailable()
        if (raw.length > 8192 || !raw.startsWith("/") || raw.contains("//")) throw DavUnavailable()
        if (raw == "/") return emptyList()
        return raw.removePrefix("/").removeSuffix("/").split('/').map { encoded ->
            val decoded = decodeSegment(encoded)
            if (!validRelative(decoded) || '/' in decoded) throw DavUnavailable()
            decoded
        }
    }

    private fun encodeSegment(segment: String): String {
        if (!validUnicode(segment)) throw DavUnavailable()
        val hex = "0123456789ABCDEF"
        return buildString {
            for (byte in segment.toByteArray(Charsets.UTF_8)) {
                val n = byte.toInt() and 0xff
                val c = n.toChar()
                if (c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c in "-._~") append(c)
                else { append('%'); append(hex[n ushr 4]); append(hex[n and 0x0f]) }
            }
        }
    }

    private fun decodeSegment(s: String): String {
        val bytes = ByteArrayOutputStream(minOf(s.length, 256))
        var i = 0
        while (i < s.length) {
            val c = s[i++]
            if (c == '%') {
                if (i + 1 >= s.length) throw DavUnavailable()
                val a = s[i++].digitToIntOrNull(16) ?: throw DavUnavailable()
                val b = s[i++].digitToIntOrNull(16) ?: throw DavUnavailable()
                bytes.write((a shl 4) or b)
            } else {
                if (c.code > 127) throw DavUnavailable()
                bytes.write(c.code) // literal plus is not form-url-decoded
            }
        }
        return try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes.toByteArray())).toString()
        } catch (_: Exception) { throw DavUnavailable() }
    }

    /** Reject ambiguous literal percent-escape sequences to avoid double-decoding servers. */
    private fun ambiguousPercent(part: String): Boolean =
        (0 until (part.length - 2).coerceAtLeast(0)).any {
            part[it] == '%' && part[it + 1].digitToIntOrNull(16) != null && part[it + 2].digitToIntOrNull(16) != null
        }
    private fun validUnicode(s: String): Boolean {
        var i = 0
        while (i < s.length) {
            val c = s[i++]
            if (c.isHighSurrogate()) {
                if (i >= s.length || !s[i++].isLowSurrogate()) return false
            } else if (c.isLowSurrogate()) return false
        }
        return true
    }
    private fun effectivePort(scheme: String?, port: Int) =
        if (port >= 0) port else if (scheme.equals("https", true)) 443 else 80
}
