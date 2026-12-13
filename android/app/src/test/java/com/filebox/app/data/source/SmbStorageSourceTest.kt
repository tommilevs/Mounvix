package com.mounvix.app.data.source

import com.hierynomus.msdtyp.AccessMask
import com.hierynomus.msfscc.FileAttributes
import com.hierynomus.mssmb2.SMB2CreateDisposition
import com.hierynomus.mssmb2.SMB2CreateOptions
import com.hierynomus.mssmb2.SMB2ShareAccess
import com.hierynomus.smbj.share.DiskEntry
import com.hierynomus.smbj.share.DiskShare
import java.util.EnumSet
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions

class SmbStorageSourceTest {
    @Test
    fun renameUsesShareRelativeDestinationWithoutReplacingExistingTarget() {
        val share = mock(DiskShare::class.java)
        val entry = mock(DiskEntry::class.java)
        val access = EnumSet.of(AccessMask.DELETE)
        val attributes = EnumSet.noneOf(FileAttributes::class.java)
        val options = EnumSet.noneOf(SMB2CreateOptions::class.java)
        `when`(share.open("docs/old.txt", access, attributes, SMB2ShareAccess.ALL, SMB2CreateDisposition.FILE_OPEN, options))
            .thenReturn(entry)

        assertTrue(renameSmbPath(share, "/docs/old.txt/", "new.txt"))

        verify(share).open("docs/old.txt", access, attributes, SMB2ShareAccess.ALL, SMB2CreateDisposition.FILE_OPEN, options)
        verify(entry).rename("docs/new.txt", false)
    }

    @Test
    fun renameRejectsEmptyOrPathLikeNewNamesWithoutCallingSmbj() {
        val share = mock(DiskShare::class.java)

        assertFalse(renameSmbPath(share, "docs/old.txt", ""))
        assertFalse(renameSmbPath(share, "docs/old.txt", "../new.txt"))
        assertFalse(renameSmbPath(share, "docs/old.txt", "nested/new.txt"))
        assertFalse(renameSmbPath(share, "docs/old.txt", "nested\\new.txt"))
        verifyNoInteractions(share)
    }

    @Test
    fun renameRejectsRootAndTraversalSourcePathsWithoutCallingSmbj() {
        val share = mock(DiskShare::class.java)
        val invalidPaths = listOf(
            "",
            "/",
            "../outside.txt",
            "docs/../outside.txt",
            "docs/./old.txt",
            "docs//old.txt",
            "docs\\old.txt",
        )

        invalidPaths.forEach { path ->
            assertFalse("source path should be rejected: $path", renameSmbPath(share, path, "new.txt"))
        }
        verifyNoInteractions(share)
    }
}
