package com.mounvix.app.data.source

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.charset.CodingErrorAction
import java.util.zip.CRC32

/** Strict parser of the actual Go archive/zip STORE + signed data descriptor dialect.
 * No general ZIP extraction, no ZipFile ambient path reopening.
 */
internal object GuardedZipFormat {
    const val MAX_PAYLOAD = 1L shl 30
    const val MAX_CENTRAL = 256L shl 10
    const val MAX_WIRE = MAX_PAYLOAD + (512L shl 10)

    fun safeEntry(name: String): Boolean =
        name.toByteArray(Charsets.UTF_8).size in 1..512 && !name.contains('\\') &&
            !name.contains(':') && !name.any { it.code < 32 || it.code == 127 } &&
            name.split('/').let { parts ->
                parts.size <= 12 && parts.all {
                    it.isNotEmpty() && it != "." && it != ".." && !it.endsWith('.') && !it.endsWith(' ')
                }
            }

    private fun invalid(): Nothing = throw IOException("Archive structure or integrity invalid")
    private fun ByteArray.u16(i: Int): Int =
        (this[i].toInt() and 255) or ((this[i + 1].toInt() and 255) shl 8)
    private fun ByteArray.u32(i: Int): Long = u16(i).toLong() or (u16(i + 2).toLong() shl 16)

    private fun FileChannel.readExact(offset: Long, length: Int): ByteArray {
        if (offset < 0 || length < 0 || offset > size() - length) invalid()
        val out = ByteArray(length)
        val buffer = ByteBuffer.wrap(out)
        var at = offset
        while (buffer.hasRemaining()) {
            val n = read(buffer, at)
            if (n <= 0) invalid()
            at += n
        }
        return out
    }

    private fun decodeName(bytes: ByteArray, flags: Int): String {
        if (flags and 0x800 == 0 && bytes.any { (it.toInt() and 255) >= 128 }) invalid()
        val name = try {
            Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: Exception) { invalid() }
        if (!safeEntry(name)) invalid()
        return name
    }

    // Go CreateHeader emits a single UT timestamp extra for a nonzero Modified.
    // Accept empty (zero Modified) or the exact 9-byte UT field, nothing else.
    private fun extraOK(extra: ByteArray): Boolean = extra.isEmpty() ||
        (extra.size == 9 && extra.u16(0) == 0x5455 && extra.u16(2) == 5 && extra[4] == 1.toByte())

    fun verify(file: FileChannel, expected: Set<String>, wireLimit: Long, check: () -> Unit) {
        val length = file.size()
        if (expected.size !in 1..32 || expected.any { !safeEntry(it) } ||
            length < 22 || length > wireLimit || wireLimit > MAX_WIRE) invalid()
        val end = file.readExact(length - 22, 22)
        val centralSize = end.u32(12)
        val centralOffset = end.u32(16)
        if (end.u32(0) != 0x06054b50L || end.u16(4) != 0 || end.u16(6) != 0 ||
            end.u16(8) != expected.size || end.u16(10) != expected.size || end.u16(20) != 0 ||
            centralSize !in 1..MAX_CENTRAL || centralOffset <= 0 ||
            centralOffset + centralSize != length - 22) invalid()
        val central = file.readExact(centralOffset, centralSize.toInt())
        var cursor = 0
        var local = 0L
        var total = 0L
        val seen = HashSet<String>()
        val buffer = ByteBuffer.allocate(64 * 1024)
        repeat(expected.size) {
            check()
            if (central.size - cursor < 46) invalid()
            val h = cursor
            val flags = central.u16(h + 8)
            val crc = central.u32(h + 16)
            val size = central.u32(h + 24)
            val nameLen = central.u16(h + 28)
            val extraLen = central.u16(h + 30)
            val attrs = central.u32(h + 38)
            val mode = (attrs ushr 16).toInt()
            // Unix creator, regular file, permissions only; Go DOS readonly bit optional.
            if (central.u32(h) != 0x02014b50L || central.u16(h + 4) != 0x0314 ||
                central.u16(h + 6) != 20 || flags !in listOf(8, 0x808) ||
                central.u16(h + 10) != 0 || central.u32(h + 20) != size ||
                size > MAX_PAYLOAD - total || nameLen !in 1..512 || extraLen !in listOf(0, 9) ||
                central.u16(h + 32) != 0 || central.u16(h + 34) != 0 || central.u16(h + 36) != 0 ||
                (mode and 0xfe00) != 0x8000 || (attrs and 0xffffL) !in listOf(0L, 1L) ||
                central.u32(h + 42) != local) invalid()
            val next = h + 46 + nameLen + extraLen
            if (next > central.size) invalid()
            val nameBytes = central.copyOfRange(h + 46, h + 46 + nameLen)
            val extra = central.copyOfRange(h + 46 + nameLen, next)
            val name = decodeName(nameBytes, flags)
            if (name !in expected || !seen.add(name) || !extraOK(extra)) invalid()
            if (local > centralOffset - 30) invalid()
            val lh = file.readExact(local, 30)
            if (lh.u32(0) != 0x04034b50L || lh.u16(4) != 20 || lh.u16(6) != flags ||
                lh.u16(8) != 0 || lh.u32(10) != central.u32(h + 12) ||
                lh.u32(14) != 0L || lh.u32(18) != 0L || lh.u32(22) != 0L ||
                lh.u16(26) != nameLen || lh.u16(28) != extraLen) invalid()
            val dataOffset = local + 30 + nameLen + extraLen
            val descriptorOffset = dataOffset + size
            val endLocal = descriptorOffset + 16
            if (dataOffset > centralOffset || endLocal > centralOffset ||
                !file.readExact(local + 30, nameLen).contentEquals(nameBytes) ||
                !file.readExact(local + 30 + nameLen, extraLen).contentEquals(extra)) invalid()
            val descriptor = file.readExact(descriptorOffset, 16)
            if (descriptor.u32(0) != 0x08074b50L || descriptor.u32(4) != crc ||
                descriptor.u32(8) != size || descriptor.u32(12) != size) invalid()
            val actualCRC = CRC32()
            var at = dataOffset
            while (at < descriptorOffset) {
                check()
                buffer.clear()
                buffer.limit(minOf(buffer.capacity().toLong(), descriptorOffset - at).toInt())
                val n = file.read(buffer, at)
                if (n <= 0) invalid()
                actualCRC.update(buffer.array(), 0, n)
                at += n
            }
            if (actualCRC.value != crc) invalid()
            total += size
            local = endLocal
            cursor = next
        }
        if (cursor != central.size || local != centralOffset || seen != expected || file.size() != length) invalid()
        check()
    }
}
