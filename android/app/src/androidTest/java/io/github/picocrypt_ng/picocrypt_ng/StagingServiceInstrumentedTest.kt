package io.github.picocrypt_ng.picocrypt_ng

import android.content.ContextWrapper
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.provider.DocumentsContract
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.file.Files

@RunWith(AndroidJUnit4::class)
class StagingServiceInstrumentedTest {
    private val ctx = ApplicationProvider.getApplicationContext<android.content.Context>()

    @Test fun incompleteCloudListingCannotBeApprovedAsTheWholeFolder() = runBlocking {
        BoundedSafDocumentsProvider.grantAccessForTest(ctx)
        val tree = BoundedSafDocumentsProvider.tree
        ctx.contentResolver.call(tree, "bounded-test-reset", null, null)
        try {
            ctx.contentResolver.call(tree, "bounded-test-seed-partial", "loading", null)
            val result = StagingService.copyTreeToStaging(ctx, tree) {
                throw AssertionError("an unfinished query cannot provide a reliable count")
            }
            assertTrue(result.isFailure)
            val state = ctx.contentResolver.call(tree, "bounded-test-source-state", null, null)
            assertEquals(0, requireNotNull(state).getInt("opens"))
        } finally {
            assertTrue(StagingService.wipeStaging(ctx))
            assertTrue(requireNotNull(ctx.contentResolver.call(tree, "bounded-test-cleanup", null, null)).getBoolean("cleaned"))
        }
    }

    @Test fun stageTree_preservesStructure() = runBlocking {
        BoundedSafDocumentsProvider.grantAccessForTest(ctx)
        ctx.contentResolver.call(BoundedSafDocumentsProvider.tree, "bounded-test-reset", null, null)
        ctx.contentResolver.call(BoundedSafDocumentsProvider.tree, "bounded-test-seed-source", null, null)
        val tree = BoundedSafDocumentsProvider.tree
        try {
            val sel = StagingService.copyTreeToStaging(ctx, tree).getOrThrow()
            assertEquals(SelectionKind.FOLDER, sel.kind)
            assertEquals("bounded-saf-provider.zip.pcv", sel.suggestedOutputName)
            assertEquals(2, sel.inputFiles.size)
            assertEquals("a", File(sel.stagingRoot, "bounded-saf-provider/a.txt").readText())
            assertEquals("b", File(sel.stagingRoot, "bounded-saf-provider/sub/b.txt").readText())
            assertEquals(listOf(File(sel.stagingRoot, "bounded-saf-provider").path), sel.onlyFolders)
            assertTrue(StagingService.wipeStaging(ctx))
            for ((id, body) in mapOf("root/a.txt" to "a", "root/sub/b.txt" to "b")) {
                val uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)
                assertEquals(body, requireNotNull(ctx.contentResolver.openInputStream(uri)).bufferedReader().use { it.readText() })
            }
        } finally {
            assertTrue(StagingService.wipeStaging(ctx))
            val cleaned = ctx.contentResolver.call(BoundedSafDocumentsProvider.tree, "bounded-test-cleanup", null, null)
            assertTrue(requireNotNull(cleaned).getBoolean("cleaned"))
        }
    }

    @Test
    fun wipeStaging_nativeCleanupRejectsIntermediateSymlink() {
        val files = Files.createTempDirectory(ctx.cacheDir.toPath(), "staging-cleanup-").toFile()
        val sandbox = object : ContextWrapper(ctx) {
            override fun getFilesDir(): File = files
        }
        val internalLink = FileCopyService.inputDirectory(sandbox)
        val outsideDir = Files.createTempDirectory(ctx.cacheDir.toPath(), "staging-outside-").toFile()
        val outsideStaging = File(outsideDir, "staging").apply { mkdirs() }
        val outsideFile = File(outsideStaging, "foreign.txt")
        val outsideBytes = "native cleanup must preserve this".toByteArray()

        outsideFile.writeBytes(outsideBytes)
        Os.symlink(outsideDir.absolutePath, internalLink.absolutePath)

        try {
            assertFalse(StagingService.wipeStaging(sandbox))
            assertArrayEquals(outsideBytes, outsideFile.readBytes())
        } finally {
            try {
                Os.remove(internalLink.absolutePath)
            } catch (e: ErrnoException) {
                if (e.errno != OsConstants.ENOENT) throw e
            }
            outsideDir.deleteRecursively()
            files.deleteRecursively()
        }
    }
}
