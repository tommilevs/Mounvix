package com.mounvix.app.data.folderpair

import org.xml.sax.Attributes
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.SAXParseException
import org.xml.sax.ext.EntityResolver2
import org.xml.sax.helpers.DefaultHandler
import java.io.ByteArrayInputStream
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import javax.xml.XMLConstants
import javax.xml.parsers.SAXParserFactory

/** Bounded SAX parse: no DOM expansion, external entities, DTD, XInclude or nested status spoofing. */
internal fun parseDavMultistatus(
    bytes: ByteArray,
    binding: DavRootBinding,
    maxResponses: Int,
    cancellation: InventoryCancellation
): List<DavEntry> {
    try {
        val factory = SAXParserFactory.newInstance()
        factory.isNamespaceAware = true
        factory.isValidating = false
        factory.isXIncludeAware = false
        val features = mapOf(
            XMLConstants.FEATURE_SECURE_PROCESSING to true,
            "http://apache.org/xml/features/disallow-doctype-decl" to true,
            "http://xml.org/sax/features/external-general-entities" to false,
            "http://xml.org/sax/features/external-parameter-entities" to false,
            "http://apache.org/xml/features/nonvalidating/load-external-dtd" to false
        )
        for ((key, value) in features) factory.setFeature(key, value)
        val reader = factory.newSAXParser().xmlReader
        for ((key, value) in features) if (reader.getFeature(key) != value) throw DavUnavailable()
        // Android SDK lacks the Java SE constant fields; preserve exact JAXP property URIs and fail closed.
        reader.setProperty("http://javax.xml.XMLConstants/property/accessExternalDTD", "")
        reader.setProperty("http://javax.xml.XMLConstants/property/accessExternalSchema", "")
        reader.entityResolver = object : EntityResolver2 {
            override fun getExternalSubset(name: String?, baseURI: String?): InputSource? =
                throw SAXException("external XML forbidden")
            override fun resolveEntity(publicId: String?, systemId: String?): InputSource =
                throw SAXException("external XML forbidden")
            override fun resolveEntity(name: String?, publicId: String?, baseURI: String?, systemId: String?): InputSource =
                throw SAXException("external XML forbidden")
        }
        val handler = DavHandler(binding, maxResponses, cancellation)
        reader.contentHandler = handler
        reader.errorHandler = object : DefaultHandler() {
            override fun warning(e: SAXParseException) { throw e }
            override fun error(e: SAXParseException) { throw e }
            override fun fatalError(e: SAXParseException) { throw e }
        }
        reader.parse(InputSource(ByteArrayInputStream(bytes)))
        return handler.result()
    } catch (_: Exception) {
        // Do not leak raw XML, URL or parser diagnostics into logs.
        throw DavUnavailable()
    }
}

private const val DAV = "DAV:"
private val KNOWN_PROPERTIES = setOf("resourcetype", "getcontentlength", "getlastmodified")
private val STATUS = Regex("""^HTTP/(?:1[.][01]|2(?:[.]0)?) ([1-5][0-9]{2})(?: .*)?$""")

private data class XmlName(val uri: String, val local: String) {
    fun dav(name: String) = uri == DAV && local == name
}
private data class DavProperty(var kind: PairEntryKind? = null, var text: String? = null)
private class DavPropstat {
    var status: Int? = null
    var sawProp = false
    val props = LinkedHashMap<String, DavProperty>()
}
private class DavResponse {
    var href: String? = null
    var status: Int? = null
    val seen = HashSet<String>()
    val success = HashMap<String, DavProperty>()
}
private enum class CaptureType { HREF, RESPONSE_STATUS, PROP_STATUS, PROPERTY }
private data class Capture(val type: CaptureType, val depth: Int, val cap: Int, val text: StringBuilder = StringBuilder())

private class DavHandler(
    private val binding: DavRootBinding,
    private val maxResponses: Int,
    private val cancellation: InventoryCancellation
) : DefaultHandler() {
    private val stack = ArrayDeque<XmlName>()
    private val entries = ArrayList<DavEntry>()
    private var elements = 0
    private var row: DavResponse? = null
    private var group: DavPropstat? = null
    private var property: DavProperty? = null
    private var resourceChildren = 0
    private var capture: Capture? = null
    private var rootSeen = false

    override fun startElement(uri: String, localName: String, qName: String, attributes: Attributes) {
        davCheckCancellation(cancellation)
        if (++elements > 100_000 || stack.size >= 32 || attributes.length > 32 || capture != null) invalid()
        val parent = stack.lastOrNull()
        val name = XmlName(uri, localName)
        stack.addLast(name)
        val d = stack.size
        if (d == 1) {
            if (rootSeen || !name.dav("multistatus")) invalid()
            rootSeen = true
        } else if (name.dav("response")) {
            if (d != 2 || row != null || entries.size >= maxResponses) invalid()
            row = DavResponse()
        } else if (d == 3 && parent?.dav("response") == true && row != null) {
            when {
                name.dav("href") -> {
                    if (row!!.href != null) invalid()
                    capture = Capture(CaptureType.HREF, d, 8192)
                }
                name.dav("status") -> {
                    if (row!!.status != null) invalid()
                    capture = Capture(CaptureType.RESPONSE_STATUS, d, 128)
                }
                name.dav("propstat") -> {
                    if (group != null) invalid()
                    group = DavPropstat()
                }
            }
        } else if (d == 4 && parent?.dav("propstat") == true && group != null) {
            when {
                name.dav("prop") -> {
                    if (group!!.sawProp) invalid()
                    group!!.sawProp = true
                }
                name.dav("status") -> {
                    if (group!!.status != null) invalid()
                    capture = Capture(CaptureType.PROP_STATUS, d, 128)
                }
            }
        } else if (d == 5 && parent?.dav("prop") == true && group != null && uri == DAV &&
            localName in KNOWN_PROPERTIES) {
            if (localName in group!!.props) invalid()
            val prop = DavProperty()
            group!!.props[localName] = prop
            property = prop
            if (localName == "resourcetype") {
                prop.kind = PairEntryKind.FILE
                resourceChildren = 0
            } else capture = Capture(CaptureType.PROPERTY, d, 128)
        } else if (property?.kind != null && d >= 6) {
            if (d == 6) resourceChildren++
            if (d == 6 && resourceChildren == 1 && name.dav("collection") && property!!.kind != PairEntryKind.UNSUPPORTED)
                property!!.kind = PairEntryKind.DIRECTORY
            else property!!.kind = PairEntryKind.UNSUPPORTED
        }
    }

    override fun characters(ch: CharArray, start: Int, length: Int) {
        davCheckCancellation(cancellation)
        val current = capture
        if (current != null) {
            if (length > current.cap - current.text.length) invalid()
            current.text.append(ch, start, length)
        } else if (property?.kind != null && (start until start + length).any { !ch[it].isWhitespace() }) {
            property!!.kind = PairEntryKind.UNSUPPORTED
        }
    }

    override fun endElement(uri: String, localName: String, qName: String) {
        davCheckCancellation(cancellation)
        val name = stack.lastOrNull() ?: invalid()
        if (name != XmlName(uri, localName)) invalid()
        val d = stack.size
        capture?.let {
            if (it.depth != d) invalid()
            val text = it.text.toString().trim()
            when (it.type) {
                CaptureType.HREF -> row!!.href = text
                CaptureType.RESPONSE_STATUS -> row!!.status = status(text)
                CaptureType.PROP_STATUS -> group!!.status = status(text)
                CaptureType.PROPERTY -> property!!.text = text
            }
            capture = null
        }
        if (d == 5) property = null
        if (d == 3 && name.dav("propstat")) {
            val g = group ?: invalid()
            val r = row ?: invalid()
            val code = g.status ?: invalid()
            if (!g.sawProp || code != 200 && code != 404) invalid()
            for ((key, value) in g.props) {
                if (!r.seen.add(key)) invalid()
                if (code == 200) r.success[key] = value
            }
            group = null
        }
        if (d == 2 && name.dav("response")) {
            val r = row ?: invalid()
            if (r.status != null && r.status != 200 || group != null || property != null) invalid()
            val relative = binding.relativeHref(r.href ?: invalid())
            val kind = r.success["resourcetype"]?.kind ?: invalid()
            val version = if (kind == PairEntryKind.FILE) {
                val size = r.success["getcontentlength"]?.text ?: invalid()
                if (size.length !in 1..19 || size.any { it !in '0'..'9' }) invalid()
                val bytes = size.toLongOrNull() ?: invalid()
                val modified = r.success["getlastmodified"]?.text?.let {
                    try {
                        ZonedDateTime.parse(it, DateTimeFormatter.RFC_1123_DATE_TIME)
                            .toInstant().toEpochMilli().takeIf { ms -> ms >= 0 }
                    } catch (_: Exception) { null }
                }
                // WebDAV ETag is not universally a content revision; do not claim strong evidence.
                FileVersion(bytes, modified, timestampPrecisionMs = 1000)
            } else null
            entries.add(DavEntry(relative, PathObservation.Present(kind, version)))
            row = null
        }
        stack.removeLast()
    }

    fun result(): List<DavEntry> {
        if (!rootSeen || stack.isNotEmpty() || row != null || group != null || entries.isEmpty()) invalid()
        return entries.toList()
    }

    private fun status(text: String): Int = STATUS.matchEntire(text)?.groupValues?.get(1)?.toInt() ?: invalid()
    private fun invalid(): Nothing = throw SAXException("invalid DAV multistatus")
}
