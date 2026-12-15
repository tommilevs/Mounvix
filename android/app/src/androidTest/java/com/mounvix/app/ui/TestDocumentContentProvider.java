package com.mounvix.app.ui;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.util.Base64;

import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;

/** Test-only SAF-like provider that intentionally omits the SIZE column value. */
public final class TestDocumentContentProvider extends ContentProvider {
    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        String name = uri.getQueryParameter("name");
        if (name == null) throw new IllegalArgumentException("test display name missing");
        String[] columns = projection != null ? projection : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor cursor = new MatrixCursor(columns);
        Object[] row = new Object[columns.length];
        for (int i = 0; i < columns.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(columns[i])) row[i] = name;
        }
        cursor.addRow(row);
        return cursor;
    }

    @Override
    public String getType(Uri uri) {
        return "application/octet-stream";
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        String encoded = uri.getQueryParameter("payload");
        if (encoded == null) throw new FileNotFoundException("test payload missing");
        byte[] payload = Base64.decode(encoded, Base64.NO_WRAP);
        try {
            ParcelFileDescriptor[] pipe = ParcelFileDescriptor.createPipe();
            Thread writer = new Thread(() -> {
                try (FileOutputStream output = new FileOutputStream(pipe[1].getFileDescriptor())) {
                    output.write(payload);
                    output.flush();
                } catch (IOException ignored) {
                    // Closing the read end cancels this test-only provider stream.
                } finally {
                    try {
                        pipe[1].close();
                    } catch (IOException ignored) {
                    }
                }
            }, "test-document-provider-writer");
            writer.start();
            return pipe[0];
        } catch (IOException error) {
            throw new FileNotFoundException("could not create test content pipe");
        }
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        throw new UnsupportedOperationException("read-only test provider");
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("read-only test provider");
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        throw new UnsupportedOperationException("read-only test provider");
    }
}
