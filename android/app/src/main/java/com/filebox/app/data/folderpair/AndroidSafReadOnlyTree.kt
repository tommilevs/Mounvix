package com.mounvix.app.data.folderpair

import android.content.ContentResolver
import android.content.Context
import android.content.pm.ApplicationInfo
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit

/**
 * Read-only metadata bridge for an already persisted user-granted local tree.
 * No grant acquisition, file streams, mutation API or broad storage permission.
 * Reject generic/cloud providers: only the system ExternalStorageProvider
 * with its strict path-derived document IDs can be admitted.
 *
 * SAF doesn't expose a definitive symlink/physical-volume generation or
 * authoritative name-absence proof. This adapter supplies only bounded
 * provider-scoped metadata observations; it cannot authorize writes/deletion.
 * A provider ignoring CancellationSignal can still delay a Binder call;
 * the watchdog signals the deadline and disallows overlapping query admission.
 */
internal class AndroidSafReadOnlyTree private constructor(
    private val resolver: ContentResolver,
    private val treeUri: Uri,
    override val binding: SafTreeBinding,
    private val timeoutMs: Long
) : SafReadOnlyTree {
    private val admission = Semaphore(1)

    override fun hasReadGrant(): Boolean =
        try { resolver.persistedUriPermissions.any { it.uri == treeUri && it.isReadPermission } }
        catch (_: RuntimeException) { false }

    override fun document(id: String, cancellation: InventoryCancellation): SafDocumentRow? {
        if (!binding.contains(id)) throw SafUnavailable()
        val uri = DocumentsContract.buildDocumentUriUsingTree(treeUri, id)
        open(uri, cancellation).use { rows ->
            val row = rows.next() ?: return null
            if (row.documentId != id || rows.next() != null || !rows.complete()) throw SafUnavailable()
            return row
        }
    }

    override fun children(id: String, cancellation: InventoryCancellation): SafChildRows {
        if (!binding.contains(id)) throw SafUnavailable()
        return open(DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, id), cancellation)
    }

    // Intentionally no verifyMissingChild override. SAF name search/empty
    // cursors, including empty successful child listings, are not a path-level
    // authoritative absence primitive. Missing is always Unknown here.

    private fun open(uri: Uri, cancellation: InventoryCancellation): SafChildRows {
        if (!hasReadGrant() || cancellation.isCancelled() || !admission.tryAcquire()) throw SafUnavailable()
        var lease: Lease? = null
        var cursor: Cursor? = null
        try {
            lease = Lease(cancellation, timeoutMs)
            lease.check()
            cursor = resolver.query(uri, PROJECTION, null, null, null, lease.signal) ?: throw SafUnavailable()
            lease.check()
            return AndroidRows(cursor, lease)
        } catch (_: Exception) {
            try { cursor?.close() } finally { lease?.close(); admission.release() }
            throw SafUnavailable()
        }
    }

    private inner class AndroidRows(private val cursor: Cursor, private val lease: Lease) : SafChildRows {
        private val id = cursor.getColumnIndexOrThrow(Document.COLUMN_DOCUMENT_ID)
        private val name = cursor.getColumnIndexOrThrow(Document.COLUMN_DISPLAY_NAME)
        private val mime = cursor.getColumnIndexOrThrow(Document.COLUMN_MIME_TYPE)
        private val flags = cursor.getColumnIndexOrThrow(Document.COLUMN_FLAGS)
        private val size = cursor.getColumnIndexOrThrow(Document.COLUMN_SIZE)
        private val modified = cursor.getColumnIndexOrThrow(Document.COLUMN_LAST_MODIFIED)
        private var eof = false
        private var closed = false

        private fun string(column: Int, maximum: Int): String {
            if (cursor.isNull(column) || cursor.getType(column) != Cursor.FIELD_TYPE_STRING) throw SafUnavailable()
            return cursor.getString(column)?.takeIf { it.isNotBlank() && it.length <= maximum } ?: throw SafUnavailable()
        }

        private fun longOrNull(column: Int): Long? {
            if (cursor.isNull(column)) return null
            if (cursor.getType(column) != Cursor.FIELD_TYPE_INTEGER) throw SafUnavailable()
            return cursor.getLong(column)
        }

        private fun checkExtras() {
            lease.check()
            val extras = cursor.extras
            if (extras.getBoolean(DocumentsContract.EXTRA_LOADING, false) ||
                extras.containsKey(DocumentsContract.EXTRA_ERROR) ||
                extras.containsKey(DocumentsContract.EXTRA_INFO)) throw SafUnavailable()
        }

        override fun next(): SafDocumentRow? {
            if (closed) throw SafUnavailable()
            if (eof) return null
            checkExtras()
            if (!cursor.moveToNext()) { checkExtras(); eof = true; return null }
            lease.check()
            val documentId = string(id, 2048)
            val display = string(name, 255)
            val mimeValue = string(mime, 255)
            val flagValue = longOrNull(flags) ?: throw SafUnavailable()
            if (flagValue !in 0L..Int.MAX_VALUE.toLong()) throw SafUnavailable()
            val unusable = flagValue.toInt() and (Document.FLAG_VIRTUAL_DOCUMENT or Document.FLAG_PARTIAL) != 0
            val kind = when {
                mimeValue == Document.MIME_TYPE_DIR -> PairEntryKind.DIRECTORY
                mimeValue.startsWith("vnd.android.document/") || '/' !in mimeValue -> PairEntryKind.UNSUPPORTED
                else -> PairEntryKind.FILE
            }
            return SafDocumentRow(documentId, display, kind, longOrNull(size), longOrNull(modified),
                usable = !unusable && kind != PairEntryKind.UNSUPPORTED)
        }

        override fun complete(): Boolean {
            if (closed || !eof) return false
            checkExtras()
            return true
        }

        override fun close() {
            if (!closed) {
                closed = true
                try { cursor.close() } finally { lease.close(); admission.release() }
            }
        }
    }

    private class Lease(private val cancellation: InventoryCancellation, timeoutMs: Long) : AutoCloseable {
        val signal = CancellationSignal()
        private val start = System.nanoTime()
        private val limit = TimeUnit.MILLISECONDS.toNanos(timeoutMs)
        private fun expired() = System.nanoTime() - start >= limit
        private val watch = timer.scheduleWithFixedDelay({
            if (runCatching { cancellation.isCancelled() || expired() }.getOrDefault(true)) signal.cancel()
        }, 0, 25, TimeUnit.MILLISECONDS)

        fun check() {
            if (expired() || cancellation.isCancelled() || Thread.currentThread().isInterrupted) signal.cancel()
            signal.throwIfCanceled()
        }
        override fun close() { watch.cancel(false) }
    }

    companion object {
        private val timer = ScheduledThreadPoolExecutor(1) { runnable ->
            Thread(runnable, "mounvix-saf-query-cancel").apply { isDaemon = true }
        }.apply { removeOnCancelPolicy = true }
        private val PROJECTION = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_MIME_TYPE, Document.COLUMN_FLAGS, Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED)

        // Pure provider/URI admission check; no query or permission acquisition.
        // The enrollment picker uses this before persisting a read-only grant.
        fun validateTreeUri(context: Context, treeUri: Uri): SafTreeBinding? {
            return try {
                if (treeUri.scheme != ContentResolver.SCHEME_CONTENT || treeUri.authority != SafTreeBinding.LOCAL_AUTHORITY ||
                    treeUri.query != null || treeUri.fragment != null || !DocumentsContract.isTreeUri(treeUri) ||
                    treeUri.pathSegments.size != 2 || treeUri.pathSegments[0] != "tree") return null
                val id = DocumentsContract.getTreeDocumentId(treeUri)
                if (DocumentsContract.buildTreeDocumentUri(SafTreeBinding.LOCAL_AUTHORITY, id) != treeUri) return null
                val provider = context.packageManager.resolveContentProvider(SafTreeBinding.LOCAL_AUTHORITY, 0) ?: return null
                val flags = provider.applicationInfo.flags
                if (provider.packageName != "com.android.externalstorage" ||
                    flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0) return null
                SafTreeBinding(SafTreeBinding.LOCAL_AUTHORITY, id)
            } catch (_: RuntimeException) { null }
        }

        fun create(context: Context, treeUri: Uri, timeoutMs: Long = 10_000): AndroidSafReadOnlyTree? {
            if (timeoutMs !in 100L..30_000L) return null
            val binding = validateTreeUri(context, treeUri) ?: return null
            return try {
                AndroidSafReadOnlyTree(context.applicationContext.contentResolver, treeUri,
                    binding, timeoutMs).takeIf { it.hasReadGrant() }
            } catch (_: RuntimeException) { null }
        }
    }
}
