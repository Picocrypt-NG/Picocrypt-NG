package io.github.picocrypt_ng.picocrypt_ng

import android.app.Application
import android.content.Context
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.ViewModelStore
import io.github.picocrypt_ng.picocrypt_ng.ui.components.cleanupReplacedSelection
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.io.path.createTempDirectory

class FileCardStagingOwnershipTest {
    @Test
    fun `clearing or replacing a form cleans the exact staged copy before the next pick`() = runBlocking {
        for (clearModel in listOf(false, true)) {
            val root = createTempDirectory(prefix = "selection_owned_copy").toFile()
            val application = mockk<Application>()
            every { application.filesDir } returns root
            val store = ViewModelStore()
            val model = ViewModelProvider(store, object : ViewModelProvider.Factory {
                override fun <T : ViewModel> create(modelClass: Class<T>): T =
                    requireNotNull(modelClass.cast(MainViewModel(application, SavedStateHandle())))
            })[MainViewModel::class.java]
            try {
                val owned = File(root, "picocrypt_files/input_file.txt").apply {
                    check(requireNotNull(parentFile).mkdirs())
                    writeText("owned copy")
                }
                val source = File(root, "original.txt").apply { writeText("original source") }
                val receipt = mockk<Pcv3ProviderSelection>(relaxed = true)
                val copies = StagedFileIdentities().apply { remember(owned) }
                every { receipt.copies } returns copies
                every { receipt.isReady() } returns true
                assertTrue(model.adoptProviderSelection(model.formState.value.copy(
                    selectedFilename = source.name, copiedFilePath = owned.path,
                ), receipt))

                if (clearModel) store.clear() else assertTrue(model.resetFormToDefaults().isEmpty())
                assertTrue(cleanupReplacedSelection(application, emptyList()))
                assertFalse(owned.exists())
                assertEquals("original source", source.readText())
            } finally {
                store.clear()
                StagingService.awaitSelectionCleanup()
                root.deleteRecursively()
            }
        }
    }

    @Test
    fun `replacing folder or multi selection with a single file retires previous staged plaintext`() = runBlocking {
        for (relative in listOf("folder/old.txt", "old.txt")) {
            val root = createTempDirectory(prefix = "selection_old_staging").toFile()
            val context = mockk<Context>()
            every { context.filesDir } returns root
            val old = File(root, "picocrypt_files/staging/$relative")
            val original = File(root, "original.txt")
            try {
                assertTrue(old.parentFile!!.mkdirs())
                old.writeText("previous private plaintext")
                original.writeText("original must survive")
                assertTrue(cleanupReplacedSelection(context, emptyList()))
                assertFalse("resetting the form must not strand its old staging tree", old.exists())
                assertEquals("original must survive", original.readText())
            } finally {
                root.deleteRecursively()
            }
        }
    }

    @Test
    fun `replacement refuses an undeletable staging owner`() = runBlocking {
        val root = createTempDirectory(prefix = "selection_blocked_staging").toFile()
        val context = mockk<Context>()
        every { context.filesDir } returns root
        val parent = File(root, "picocrypt_files")
        val stage = File(parent, "staging")
        val old = File(stage, "old.txt")
        try {
            assertTrue(stage.mkdirs())
            old.writeText("retained private plaintext")
            assertTrue(stage.setWritable(false, false))
            assertTrue(parent.setWritable(false, false))
            assertFalse("failed old-owner cleanup must prevent replacement", cleanupReplacedSelection(context, emptyList()))
            assertEquals("retained private plaintext", old.readText())
        } finally {
            parent.setWritable(true, false)
            stage.setWritable(true, false)
            root.deleteRecursively()
        }
    }
}
