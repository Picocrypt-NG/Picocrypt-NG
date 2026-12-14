package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.content.ContextWrapper
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import androidx.lifecycle.viewModelScope
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.IOException
import java.nio.file.Files

/** Real JNI + ViewModel teardown smoke; controlled late-ack timing belongs to the JVM lane. */
@RunWith(AndroidJUnit4::class)
class Pcv3InputCustodyDeviceTest {
    @Test
    fun incompleteDocumentsCannotBecomeEmptyBackupsOrPublishCopies() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val tree = BoundedSafDocumentsProvider.tree
        BoundedSafDocumentsProvider.grantAccessForTest(context)
        val resolver = context.contentResolver
        for (mode in listOf("partial", "short")) {
            resolver.call(tree, "bounded-test-reset", null, null)
            try {
                assertTrue(StagingService.wipeStaging(context))
                resolver.call(tree, "bounded-test-seed-source", mode, null)
                val staging = File(FileCopyService.inputDirectory(context), "staging")
                val result = StagingService.copyTreeToStaging(context, tree) { true }
                assertTrue("provider signalled an incomplete $mode document", result.isFailure)
                val state = requireNotNull(resolver.call(tree, "bounded-test-source-state", null, null))
                if (mode == "partial") assertEquals(0, state.getInt("opens"))
                else {
                    assertTrue("the short document must reach the copy", state.getInt("opens") > 0)
                    assertEquals("Source ended before declared size",
                        (result.exceptionOrNull() as? AppError.FileError.CopyFailed)?.technicalMessage)
                }
                assertEquals(0, state.getInt("creations"))
                assertFalse(staging.exists())
                val doc = DocumentsContract.buildDocumentUriUsingTree(tree, "root/a.txt")
                assertEquals("a", requireNotNull(resolver.openInputStream(doc)).bufferedReader().use { it.readText() })
            } finally {
                assertTrue(StagingService.wipeStaging(context))
                assertTrue(requireNotNull(resolver.call(tree, "bounded-test-cleanup", null, null)).getBoolean("cleaned"))
            }
        }
    }

    @Test
    fun approvedFolderSurvivesNativeCreationCleanupAndProviderExport() = runBlocking {
        verifyFolderExport(Pcv3FormatIntent.NORMAL)
    }

    @Test
    fun approvedD1FolderSurvivesNativeCreationCleanupAndProviderExport() = runBlocking {
        verifyFolderExport(Pcv3FormatIntent.D1)
    }

    @Test
    fun changedInputIdentityRetiresItsWorkspaceWithoutDeletingOrReusingIt() = runBlocking {
        val application = ApplicationProvider.getApplicationContext<Context>()
        val files = Files.createTempDirectory(application.cacheDir.toPath(), "workspace-recovery-").toFile()
        fun sandbox() = object : ContextWrapper(application) {
            override fun getFilesDir(): File = files
            override fun getApplicationContext(): Context = this
        }
        val context = sandbox()
        val tree = BoundedSafDocumentsProvider.tree
        BoundedSafDocumentsProvider.grantAccessForTest(application)
        val resolver = application.contentResolver
        val model = withContext(Dispatchers.Main) { OperationViewModel() }
        var primaryFailure: Throwable? = null
        try {
            StartupCleanup.resetForTests()
            assertTrue(StartupCleanup.runBeforeUi(context))
            resolver.call(tree, "bounded-test-reset", null, null)
            resolver.call(tree, "bounded-test-seed-partial", null, null)
            val selection = StagingService.copyTreeToStaging(context, tree) { it.skipped == 3 }.getOrThrow()
            val oldRoot = File(selection.stagingRoot)
            val source = selection.inputFiles.map(::File).single { it.isFile }
            val original = File(files, "test-owned-original")
            Files.move(source.toPath(), original.toPath())
            source.writeText("replacement bytes")
            val legacyInput = File(requireNotNull(oldRoot.parentFile), "input_file.txt").apply { writeText("older single copy") }
            val password = "public fixture for retired staging".toCharArray()
            withContext(Dispatchers.Main) {
                model.startPcv3(context, Pcv3OperationTransfer(
                    Pcv3OperationIntent(Pcv3FormatIntent.NORMAL, action = Pcv3ActionIntent.CREATE),
                    Pcv3WriteRequest(
                        "write-normal", "password", "none", selection.inputFiles.first(),
                        FileCopyService.getPcv3RetainedOutputPath(context), emptyList(), "", "standard", false,
                        inputFiles = selection.inputFiles, onlyFolders = selection.onlyFolders, onlyFiles = selection.onlyFiles,
                    ),
                    password,
                    providerSelection = selection.providerSelection,
                ))
            }
            val notice = withTimeout(30_000) {
                requireNotNull(OperationManager.currentPcv3InputCleanupFailure.first { it != null })
            }
            assertEquals(R.string.info_pcv3_input_workspace_preserved, notice.error.messageResId)
            withTimeout(30_000) { OperationManager.currentPcv3InputCleanupPending.first { !it } }
            assertTrue(password.all { it == '\u0000' })
            assertEquals("replacement bytes", source.readText())
            assertEquals("contract", original.readText())
            assertFalse(FileCopyService.isOwnedLegacyInput(context, legacyInput.path))
            assertTrue(FileCopyService.deleteFile(context, source.path))
            assertTrue(StagingService.wipeStaging(context))
            assertEquals("replacement bytes", source.readText())

            val doc = DocumentsContract.buildDocumentUriUsingTree(tree, "root/contract..2026.txt")
            val fresh = StagingService.copySingleToStaging(context, doc) { false }.getOrThrow()
            val newInput = File(fresh.inputFiles.single())
            fresh.providerSelection.close()
            assertNotEquals(legacyInput.parentFile, newInput.parentFile)
            assertTrue(FileCopyService.isOwnedLegacyInput(context, newInput.path))
            assertEquals("contract", newInput.readText())
            val freshFolder = StagingService.copyTreeToStaging(context, tree) { it.skipped == 3 }.getOrThrow()
            val newRoot = File(freshFolder.stagingRoot)
            freshFolder.providerSelection.close()
            assertNotEquals(oldRoot, newRoot)

            StartupCleanup.resetForTests()
            assertTrue(StartupCleanup.runBeforeUi(sandbox()))
            assertFalse(newInput.exists())
            assertFalse(newRoot.exists())
            assertEquals("replacement bytes", source.readText())
            assertEquals("older single copy", legacyInput.readText())
            assertEquals("contract", original.readText())
            val afterRestart = StagingService.copyTreeToStaging(sandbox(), tree) { it.skipped == 3 }.getOrThrow()
            val laterSource = afterRestart.inputFiles.map(::File).single { it.isFile }
            try {
                assertEquals(newRoot, File(afterRestart.stagingRoot))
                assertEquals("replacement bytes", source.readText())
            } finally {
                afterRestart.providerSelection.close()
            }
            assertTrue(StagingService.retireInputDirectory(sandbox(), laterSource))
            val nextWorkspace = FileCopyService.inputDirectory(sandbox())
            assertNotEquals(newRoot.parentFile, nextWorkspace)
            assertTrue("retiring the same old path twice must be safe",
                StagingService.retireInputDirectory(sandbox(), laterSource))
            assertEquals(nextWorkspace, FileCopyService.inputDirectory(sandbox()))
            assertTrue(FileCopyService.cleanupStartupTransientFiles(sandbox()))
            assertEquals("contract", laterSource.readText())
            assertEquals("replacement bytes", source.readText())
            OperationManager.retryPcv3InputCleanup(notice)
            assertNull(OperationManager.currentPcv3InputCleanupFailure.value)
        } catch (failure: Throwable) {
            primaryFailure = failure
            throw failure
        } finally {
            withContext(NonCancellable) {
                var teardownFailure = primaryFailure
                fun retain(failure: Throwable) {
                    val prior = teardownFailure
                    if (prior == null) teardownFailure = failure else prior.addSuppressed(failure)
                }
                val settled = runCatching {
                    withContext(Dispatchers.Main) { model.viewModelScope.coroutineContext[Job]!!.cancelAndJoin() }
                    OperationManager.cancelCurrentPcv3ForHost()
                    OperationManager.currentPcv3Presentation.value?.let {
                        OperationManager.dismissPcv3(it.operationId, it.generation)
                    }
                    assertFalse("a live native owner must keep its workspace",
                        OperationManager.currentPcv3InputCleanupPending.value)
                }.onFailure(::retain).isSuccess
                runCatching {
                    assertTrue(requireNotNull(resolver.call(tree, "bounded-test-cleanup", null, null)).getBoolean("cleaned"))
                }.onFailure(::retain)
                StartupCleanup.resetForTests()
                if (settled) runCatching { assertTrue(files.deleteRecursively()) }.onFailure(::retain)
                if (primaryFailure == null) teardownFailure?.let { throw it }
            }
        }
    }

    @Test
    fun failedSuccessorCreationKeepsTheOldWorkspaceOutOfCleanup() = runBlocking {
        val application = ApplicationProvider.getApplicationContext<Context>()
        val files = Files.createTempDirectory(application.cacheDir.toPath(), "workspace-create-failure-").toFile()
        fun sandbox() = object : ContextWrapper(application) {
            override fun getFilesDir(): File = files
        }
        val context = sandbox()
        val original = File(FileCopyService.inputDirectory(context), "staging/original").apply {
            assertTrue(requireNotNull(parentFile).mkdirs())
            writeText("unverified local fixture")
        }
        var creationFailed = false
        val failingFilesystem = object : Pcv3FilesystemBoundary by AndroidPcv3FilesystemBoundary {
            override fun createDirectory(directory: File) {
                creationFailed = true
                throw IOException("injected successor allocation failure")
            }
        }
        try {
            assertFalse(FileCopyService.retireInputDirectory(context, original, failingFilesystem))
            assertTrue("failure did not reach successor allocation", creationFailed)
            val afterRestart = sandbox()
            val successor = FileCopyService.inputDirectory(afterRestart)
            assertNotEquals(original.parentFile?.parentFile, successor)
            assertFalse("successor must still be absent", successor.exists())
            assertTrue(FileCopyService.isRetiredInput(afterRestart, original))
            assertTrue(FileCopyService.cleanupStartupTransientFiles(afterRestart))
            assertTrue(StagingService.wipeStaging(afterRestart))
            assertTrue(FileCopyService.deleteFile(afterRestart, original.path))
            assertEquals("unverified local fixture", original.readText())
            assertTrue(StagingService.retireInputDirectory(afterRestart, original))
            assertEquals(successor, FileCopyService.inputDirectory(afterRestart))
            assertTrue(successor.isDirectory)
            assertEquals("unverified local fixture", original.readText())
        } finally {
            assertTrue(files.deleteRecursively())
        }
    }

    @Test
    fun startupPreservesEmptyStagingWithAnOutstandingCustodyMarker() = runBlocking {
        val application = ApplicationProvider.getApplicationContext<Context>()
        val files = Files.createTempDirectory(application.cacheDir.toPath(), "workspace-empty-staging-").toFile()
        val context = object : ContextWrapper(application) {
            override fun getFilesDir(): File = files
        }
        try {
            val workspace = FileCopyService.inputDirectory(context)
            val staging = File(workspace, "staging")
            assertTrue(staging.mkdirs())
            assertTrue(File(files, ".picocrypt-input-custody-0").createNewFile())

            assertTrue(FileCopyService.cleanupStartupTransientFiles(context))
            assertTrue(staging.isDirectory)
            assertNotEquals(workspace, FileCopyService.inputDirectory(context))
        } finally {
            assertTrue(files.deleteRecursively())
        }
    }

    @Test
    fun failedRetirementMarkerKeepsThePreexistingCustodyRecord() = runBlocking {
        val application = ApplicationProvider.getApplicationContext<Context>()
        val files = Files.createTempDirectory(application.cacheDir.toPath(), "workspace-marker-failure-").toFile()
        val context = object : ContextWrapper(application) {
            override fun getFilesDir(): File = files
        }
        val workspace = FileCopyService.inputDirectory(context)
        FileCopyService.armInputCustody(context, workspace)
        val original = File(workspace, "staging/original").apply {
            assertTrue(requireNotNull(parentFile).mkdirs())
            writeText("unverified local fixture")
        }
        var markerFailed = false
        try {
            assertFalse(FileCopyService.retireInputDirectory(context, original, recordRetirement = {
                markerFailed = true
                throw IOException("injected marker write failure")
            }))
            assertTrue("failure did not reach retirement marker write", markerFailed)
            assertTrue(File(files, ".picocrypt-input-custody-0").isFile)
            assertFalse(File(files, ".picocrypt-retired-inputs-0").exists())
            assertFalse(FileCopyService.cleanupStartupTransientFiles(context))
            assertFalse(StagingService.wipeStaging(context))
            assertEquals("unverified local fixture", original.readText())
            assertTrue(FileCopyService.retryInputRetirement(context))
            assertNotEquals(workspace, FileCopyService.inputDirectory(context))
            assertEquals("unverified local fixture", original.readText())
        } finally {
            assertTrue(files.deleteRecursively())
        }
    }

    private suspend fun verifyFolderExport(format: Pcv3FormatIntent) {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertTrue(StartupCleanup.runBeforeUi(context))
        val tree = BoundedSafDocumentsProvider.tree
        BoundedSafDocumentsProvider.grantAccessForTest(context)
        val resolver = context.contentResolver
        resolver.call(tree, "bounded-test-reset", null, null)
        val directory = File(context.cacheDir, "folder-${System.nanoTime()}").apply { check(mkdir()) }
        val saved = File(directory, "saved.pcv")
        val model = withContext(Dispatchers.Main) { OperationViewModel() }
        val lifecycle = Pcv3Lifecycle(GoBridge.pcv3Bridge)
        try {
            resolver.call(tree, "bounded-test-seed-partial", null, null)
            val selection = StagingService.copyTreeToStaging(context, tree) { it.skipped == 3 }.getOrThrow()
            val target = FileCopyService.getPcv3RetainedOutputPath(context)
            val intent = Pcv3OperationIntent(format, action = Pcv3ActionIntent.CREATE)
            val request = Pcv3WriteRequest(
                requireNotNull(intent.goModeOrNull()), "password", "none", selection.inputFiles.first(), target, emptyList(), "", "standard", false,
                inputFiles = selection.inputFiles, onlyFolders = selection.onlyFolders, onlyFiles = selection.onlyFiles,
            )
            withContext(Dispatchers.Main) {
                model.startPcv3(context, Pcv3OperationTransfer(
                    intent,
                    request, "public folder fixture".toCharArray(), providerSelection = selection.providerSelection,
                ))
            }
            val result = withTimeout(120_000) {
                OperationManager.currentPcv3Presentation.first {
                    it != null && it.snapshot.completionClass !in listOf("", "unknown")
                }
            } as Pcv3Presentation.Live
            assertEquals("warning", result.snapshot.completionClass)
            assertEquals(listOf("archive-subset"), result.snapshot.warnings)
            assertTrue(result.outputPending)
            withTimeout(30_000) { OperationManager.currentPcv3InputCleanupPending.first { !it } }
            assertNull(OperationManager.currentPcv3InputCleanupFailure.value)
            assertFalse(File(selection.onlyFolders.single()).exists())
            OperationManager.savePcv3Output(result.operationId, result.generation,
                ParcelFileDescriptor.open(saved, ParcelFileDescriptor.MODE_CREATE or ParcelFileDescriptor.MODE_READ_WRITE),
            ).getOrThrow()
            assertTrue(OperationManager.dismissPcv3(result.operationId, result.generation))
            val read = requireNotNull(intent.copy(action = Pcv3ActionIntent.DECRYPT).goModeOrNull())
            val started = lifecycle.start(
                Pcv3Request(read, "password", "none", saved.path, File(directory, "decoded").path, emptyList()),
                "public folder fixture".toCharArray(), File(directory, "receipt"),
            ).getOrThrow()
            assertTrue(started is Pcv3Presentation.Live)
            assertTrue(lifecycle.installResourceObservationReader(Pcv3AndroidResourceObservationReader(context)))
            val archive = withTimeout(120_000) {
                var current = lifecycle.refreshPcv3().getOrThrow()
                while (current.snapshot.completionClass == "unknown") {
                    kotlinx.coroutines.delay(50)
                    current = lifecycle.refreshPcv3().getOrThrow()
                }
                current
            }
            assertTrue(archive.snapshot.archivePending)
            val provider = Pcv3SafArchiveProvider(AndroidPcv3SafPlatform(resolver))
            fun opens(): Int = requireNotNull(resolver.call(tree, "bounded-test-source-state", null, null)).getInt("opens")
            val opensBeforeExport = opens()
            lifecycle.exportPcv3Archive(archive.operationId, archive.generation, tree, provider).getOrThrow()
            assertEquals("export must reopen the one restored file", opensBeforeExport + 1, opens())
            val exported = requireNotNull(lifecycle.presentation.value).snapshot
            assertEquals("published-durability-uncertain", exported.publication.state)
            assertTrue("archive-subset" in exported.warnings)
            assertFalse("readback must succeed on the local provider", exported.warnings.any { it.startsWith("archive-readback") })
            assertTrue(saved.isFile)
            val restored = "root/bounded-saf-provider"
            fun read(id: String) = requireNotNull(resolver.openInputStream(
                DocumentsContract.buildDocumentUriUsingTree(tree, id)
            )).bufferedReader().use { it.readText() }
            assertEquals("contract", read("root/contract..2026.txt"))
            assertEquals("contract", read("$restored/contract..2026.txt"))
            val children = mutableMapOf<String?, Boolean>()
            AndroidStagingSource(context).forEachChild(tree, restored) { children[it.name] = it.directory }
            assertEquals(mapOf("contract..2026.txt" to false, "empty" to true), children)
        } finally {
            withContext(Dispatchers.Main) { model.viewModelScope.coroutineContext[Job]!!.cancelAndJoin() }
            OperationManager.cancelCurrentPcv3ForHost()
            OperationManager.currentPcv3Presentation.value?.let { OperationManager.dismissPcv3(it.operationId, it.generation) }
            lifecycle.cancelCurrentPcv3ForHost()
            assertTrue(requireNotNull(resolver.call(tree, "bounded-test-cleanup", null, null)).getBoolean("cleaned"))
            lifecycle.presentation.value?.let { lifecycle.dismissPcv3(it.operationId, it.generation) }
            assertFalse(lifecycle.busy.value)
            assertTrue(directory.deleteRecursively())
        }
    }

    @Test
    fun destroyedViewModelLeavesProcessOwnerToSettleStagedInput() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertTrue(StartupCleanup.runBeforeUi(context))
        assertTrue(StartupCleanup.allowsPcv3Dispatch())
        val workspace = FileCopyService.inputDirectory(context)
        FileCopyService.armInputCustody(context, workspace)
        val directory = File(workspace, "staging/input-custody-${System.nanoTime()}").apply { mkdirs() }
        val source = File(directory, "source.txt").apply { writeText("public custody fixture") }
        val target = File(directory, "output.pcv")
        val model = withContext(Dispatchers.Main) { OperationViewModel() }
        val password = "public test password".toCharArray()
        try {
            withContext(Dispatchers.Main) {
                model.startPcv3(context, Pcv3OperationTransfer(
                    Pcv3OperationIntent(Pcv3FormatIntent.NORMAL, action = Pcv3ActionIntent.CREATE),
                    Pcv3WriteRequest("write-normal", "password", "none", source.path, target.path,
                        emptyList(), "", "standard", false, inputFiles = listOf(source.path)), password,
                ))
            }
            withTimeout(30_000) {
                OperationManager.currentPcv3Presentation.first { it is Pcv3Presentation.Live }
            }
            withContext(Dispatchers.Main) {
                model.viewModelScope.coroutineContext[Job]!!.cancelAndJoin()
            }
            withTimeout(30_000) {
                OperationManager.currentPcv3InputCleanupPending.first { !it }
            }
            assertTrue(password.all { it == '\u0000' })
            assertFalse(source.exists())
            assertNull(OperationManager.currentPcv3InputCleanupFailure.value)
            // A fast native success may precede teardown. Consume retained ciphertext explicitly;
            // exact delayed cancellation timing is proved by the controlled JVM schedule.
            val result = requireNotNull(OperationManager.currentPcv3Presentation.value)
            if (result is Pcv3Presentation.Live && result.outputPending) {
                OperationManager.discardPcv3Output(result.operationId, result.generation).getOrThrow()
            }
            val terminal = requireNotNull(OperationManager.currentPcv3Presentation.value)
            assertTrue("accepted request must release native ownership", terminal is Pcv3Presentation.Final)
            assertTrue(terminal.snapshot.completionClass !in listOf("", "unknown"))
            assertTrue(OperationManager.dismissPcv3(terminal.operationId, terminal.generation))
            assertFalse(target.exists())
        } finally {
            withContext(Dispatchers.Main) { model.viewModelScope.coroutineContext[Job]!!.cancelAndJoin() }
            OperationManager.cancelCurrentPcv3ForHost()
            OperationManager.refreshPcv3()
            OperationManager.currentPcv3Presentation.value?.let { OperationManager.dismissPcv3(it.operationId, it.generation) }
            if (!OperationManager.currentPcv3InputCleanupPending.value && !OperationManager.currentPcv3Busy.value) {
                assertTrue(NoFollowFileTree.delete(context.filesDir, directory))
            }
        }
    }
}
