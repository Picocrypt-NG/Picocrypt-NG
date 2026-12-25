package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.content.ContextWrapper
import android.os.Bundle
import android.os.SystemClock
import android.provider.DocumentsContract
import android.system.Os
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ProviderCopyBoundaryTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @Test
    fun singleLateCompressionRejectsChangedCopyOfOneShotUnknownLengthPipe() = runBlocking {
        verifySingleLateCompression(changed = true)
    }

    @Test
    fun singleLateCompressionKeepsIntactCopyOfOneShotUnknownLengthPipe() = runBlocking {
        verifySingleLateCompression(changed = false)
    }

    @Test
    fun singleLateCompressionSettlesNativeOnTimeout() = runBlocking {
        var timedOut: Pcv3OperationCapability? = null
        val failure = runCatching {
            verifySingleLateCompression(changed = false) { operation -> timedOut = operation }
        }.exceptionOrNull()
        assertTrue("expected the test timeout, got $failure", failure is TimeoutCancellationException)
        assertTrue("native settlement must succeed after timeout", requireNotNull(failure).suppressed.isEmpty())
        val operation = requireNotNull(timedOut)
        assertNull("timed-out operation retained an admission challenge", operation.resourceChallenge())
        assertEquals("released operations have no live snapshot", "unknown", operation.snapshot().completionClass)
    }

    private suspend fun verifySingleLateCompression(
        changed: Boolean,
        onTimeoutAdmission: ((Pcv3OperationCapability) -> Unit)? = null,
    ) {
        val root = Files.createTempDirectory(context.filesDir.toPath(), "copy-unknown-").toFile()
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        var selection: Pcv3ProviderSelection? = null
        var active: Pcv3OperationCapability? = null
        var primaryFailure: Throwable? = null
        try {
            provider("reset", Bundle().apply {
                putBoolean("finitePipe", true)
                putString("metadata", "one-shot")
            })
            val selected = StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) { false }.getOrThrow()
            selection = selected.providerSelection
            val copy = File(selected.inputFiles.single())
            assertEquals(1, selected.summary.unknownLengths)
            assertArrayEquals(CopyBoundaryProvider.body(), copy.readBytes())
            assertEquals(1, provider("state").getInt("opens"))
            if (changed) {
                val previousTime = copy.lastModified()
                copy.writeBytes(CopyBoundaryProvider.body().apply { this[lastIndex] = 0 })
                assertTrue(copy.setLastModified(previousTime))
            }
            val target = File(root, "compressed.pcv")
            val request = Pcv3WriteRequest(
                "write-normal", "password", "none", copy.path, target.path, emptyList(), "", "standard", false,
                compress = true,
            )
            val password = "public fixture".toCharArray()
            val started = GoBridge.pcv3Bridge.start(request, password, selection = selected.providerSelection).getOrThrow()
            val operation = requireNotNull(started.operation)
            active = operation
            assertTrue(password.all { it == '\u0000' })
            if (onTimeoutAdmission != null) {
                val reachedAdmission = withTimeoutOrNull(20_000L) {
                    while (operation.resourceChallenge() == null) delay(25)
                    true
                }
                assertEquals("operation must be waiting for real resource admission", true, reachedAdmission)
                onTimeoutAdmission(operation)
                withTimeout(10L) { awaitCancellation() }
            }
            val memory = Pcv3AndroidResourceObservationReader(context)
            val result = withTimeout(if (changed) 20_000L else 120_000L) {
                var state = operation.snapshot()
                while (state.completionClass == "unknown") {
                    operation.resourceChallenge()?.let { challenge ->
                        memory.read()?.let(challenge::submit)
                    }
                    delay(25)
                    state = operation.snapshot()
                }
                state
            }
            if (changed) {
                assertEquals("operation-failed", result.outcome)
                assertEquals("input-io", result.stage)
                assertFalse(result.publicationAttempted)
                assertFalse(target.exists())
                assertNull(operation.output())
            } else {
                assertEquals("stage=${result.stage}, diagnostic=${result.diagnostic}", "success", result.outcome)
                assertEquals("published-durable", result.publicationState)
                assertTrue(target.isFile)
                verifyCreatedArchive(root, target)
                assertEquals("discarded", requireNotNull(operation.output()).discard().code)
            }
            assertEquals(1, provider("state").getInt("opens"))
            assertTrue(provider("state").getBoolean("sourcePreserved"))
            assertTrue(GoBridge.pcv3Bridge.start(request, "again".toCharArray(),
                selection = selected.providerSelection).isFailure)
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
                val settled = runCatching { settleLateCompression(active) }.onFailure(::retain).isSuccess
                runCatching { selection?.close() }.onFailure(::retain)
                runCatching { provider("cleanup") }.onFailure(::retain)
                if (settled) runCatching {
                    assertTrue("test-owned workspace cleanup", root.deleteRecursively())
                }.onFailure(::retain)
                if (primaryFailure == null) teardownFailure?.let { throw it }
            }
        }
    }

    private suspend fun verifyCreatedArchive(root: File, target: File) {
        val tree = BoundedSafDocumentsProvider.tree
        BoundedSafDocumentsProvider.grantAccessForTest(context)
        val resolver = context.contentResolver
        resolver.call(tree, "bounded-test-reset", null, null)
        val lifecycle = Pcv3Lifecycle(GoBridge.pcv3Bridge)
        try {
            lifecycle.start(
                Pcv3Request("read-normal", "password", "none", target.path, File(root, "decoded").path, emptyList()),
                "public fixture".toCharArray(), File(root, "receipt"),
            ).getOrThrow()
            assertTrue(lifecycle.installResourceObservationReader(Pcv3AndroidResourceObservationReader(context)))
            val archive = withTimeout(120_000L) {
                var state = lifecycle.refreshPcv3().getOrThrow()
                while (state.snapshot.completionClass == "unknown") {
                    delay(25)
                    state = lifecycle.refreshPcv3().getOrThrow()
                }
                state
            }
            assertTrue("the intact compressed selection must decrypt as an archive", archive.snapshot.archivePending)
            lifecycle.exportPcv3Archive(archive.operationId, archive.generation, tree,
                Pcv3SafArchiveProvider(AndroidPcv3SafPlatform(resolver))).getOrThrow()
            val member = DocumentsContract.buildDocumentUriUsingTree(tree, "root/provider-key")
            assertArrayEquals(CopyBoundaryProvider.body(), requireNotNull(resolver.openInputStream(member)).use { it.readBytes() })
        } finally {
            withContext(NonCancellable) {
                try {
                    lifecycle.cancelCurrentPcv3ForHost()
                    lifecycle.presentation.value?.let { lifecycle.dismissPcv3(it.operationId, it.generation) }
                    assertFalse("readback retained a native owner", lifecycle.busy.value)
                } finally {
                    resolver.call(tree, "bounded-test-cleanup", null, null)
                }
            }
        }
    }

    private suspend fun settleLateCompression(operation: Pcv3OperationCapability?) {
        if (operation == null) return
        if (operation.snapshot().completionClass == "unknown") {
            operation.cancel()
            withTimeout(15_000L) {
                while (operation.snapshot().completionClass == "unknown") delay(25)
            }
        }
        operation.output()?.let { assertEquals("discarded", it.discard().code) }
        assertEquals("", operation.release())
    }

    @Test
    fun cleanupReceiptDoesNotAdoptAReplacementInodeAfterPublication() = runBlocking {
        provider("reset", Bundle().apply {
            putBoolean("finitePipe", true)
            putString("metadata", "one-shot")
        })
        val root = Files.createTempDirectory(context.filesDir.toPath(), "copy-published-identity-").toFile()
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        val source = AndroidStagingSource(isolated)
        val selection = source.beginSelection(1, true)
        var replaced: File? = null
        val replacement = "replacement of the staged copy"
        val publisher = object : FileCopyService.AtomicFilePublisher {
            override fun identity(file: File): FileCopyService.FileIdentity? {
                if (!file.exists()) return null
                val stat = Os.lstat(file.path)
                if (file.name == "input_file.txt" && replaced == null) {
                    Files.move(file.toPath(), File(root, "first-copy").toPath())
                    file.writeText(replacement)
                    replaced = file
                }
                return FileCopyService.FileIdentity(stat.st_dev, stat.st_ino)
            }

            override fun publishNoReplace(source: File, target: File, expected: FileCopyService.FileIdentity): InputCopyPublication =
                GoBridge.publishInputCopy(requireNotNull(source.parentFile).path, source.name, target.name,
                    expected.device, expected.inode)
        }
        try {
            val metadata = source.describe(CopyBoundaryProvider.URI)
            val result = FileCopyService.copyFileToInternalStorage(
                isolated, CopyBoundaryProvider.URI, "input_file.txt", publisher, {}, {},
                source, metadata, selection,
            )
            assertTrue("the replacement must have occurred after publication: ${result.exceptionOrNull()}", replaced != null)
            assertTrue("replacement must refuse the input receipt", result.isFailure)
            assertEquals(replacement, requireNotNull(replaced).readText())
            assertFalse(selection.isReady())
        } finally {
            selection.close()
            root.deleteRecursively()
            provider("cleanup")
        }
    }

    @Test
    fun unnamedOpenableContentCopiesWithoutUsingItsFallbackAsAnArchiveName() = runBlocking {
        val root = Files.createTempDirectory(context.filesDir.toPath(), "copy-unnamed-").toFile()
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            for (metadata in listOf("unnamed", "no-cursor", "empty")) {
                provider("reset", Bundle().apply { putString("metadata", metadata) })
                val copied = StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) {
                    error("opaque input should be copied for byte-based routing")
                }.getOrThrow()
                try {
                    assertEquals("input_file", copied.displayName)
                    assertArrayEquals(CopyBoundaryProvider.body(), File(copied.inputFiles.single()).readBytes())
                    assertFalse(copied.providerSelection.canCompress())
                    assertTrue(provider("state").getBoolean("sourcePreserved"))
                } finally { assertTrue(StagingService.discardSelection(isolated, copied.providerSelection)) }
            }
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun genericArchiveInputPreservesTheProvidersOptionalModificationTime() = runBlocking {
        provider("reset", Bundle().apply { putString("metadata", "timestamp") })
        val root = Files.createTempDirectory(context.filesDir.toPath(), "copy-modified-time-").toFile()
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            val copied = StagingService.copyFilesToStaging(isolated, listOf(CopyBoundaryProvider.URI), 0).getOrThrow()
            try {
                assertEquals(1700000000000L, File(copied.inputFiles.single()).lastModified())
                assertArrayEquals(CopyBoundaryProvider.body(), File(copied.inputFiles.single()).readBytes())
            } finally { assertTrue(StagingService.discardSelection(isolated, copied.providerSelection)) }
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun declaredCursorAndAssetLengthsMustAgreeBeforePublication() = runBlocking {
        provider("reset", Bundle().apply { putBoolean("slice", true) })
        val root = File(context.filesDir, "copy-length").apply { check(mkdir()) }
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            val result = StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) { true }
            assertEquals("Conflicting provider sizes", (result.exceptionOrNull() as? AppError.FileError.CopyFailed)?.technicalMessage)
            assertTrue(File(root, "picocrypt_files").list().isNullOrEmpty())
            assertTrue(provider("state").getBoolean("sourcePreserved"))

            provider("reset", Bundle().apply {
                putBoolean("slice", true)
                putString("metadata", "matching-slice")
            })
            val copied = StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) { true }.getOrThrow()
            try {
                assertArrayEquals(CopyBoundaryProvider.body().copyOfRange(13, 100016), File(copied.inputFiles.single()).readBytes())
                assertTrue(provider("state").getBoolean("sourcePreserved"))
            } finally { copied.providerSelection.close() }
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun boundedReceiptRefusesAnAlreadyReportedProviderError() = runBlocking {
        provider("reset", Bundle().apply {
            putBoolean("boundedPipe", true)
            putString("metadata", "bounded-failure")
            putLong("assetLength", 37)
        })
        val root = File(context.filesDir, "copy-reliable-error").apply { check(mkdir()) }
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            val result = withTimeout(5_000) { StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) { true } }
            assertEquals("Provider reported an unsuccessful transfer", (result.exceptionOrNull() as? AppError.FileError.CopyFailed)?.technicalMessage)
            assertTrue(File(root, "picocrypt_files").list().isNullOrEmpty())
            assertTrue(provider("state").getBoolean("sourcePreserved"))
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun singleDocumentSelectionAcceptsOnlyAnAccurateNewSizeWithoutArchiveMemoryObservation() = runBlocking {
        val root = File(context.filesDir, "copy-discovered-size").apply { check(mkdir()) }
        val isolated = object : ContextWrapper(context) {
            override fun getFilesDir(): File = root
            override fun getApplicationContext(): Context = this
            override fun getSystemService(name: String): Any? =
                if (name == Context.ACTIVITY_SERVICE) null else super.getSystemService(name)
        }
        try {
            assertNull(Pcv3AndroidResourceObservationReader(isolated).read())
            provider("reset", Bundle().apply { putString("metadata", "discovered-size-mismatch") })
            val rejected = StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) { true }
            assertEquals("Source metadata changed", (rejected.exceptionOrNull() as? AppError.FileError.CopyFailed)?.technicalMessage)
            assertTrue(File(root, "picocrypt_files").list().isNullOrEmpty())
            assertTrue(provider("state").getBoolean("sourcePreserved"))

            provider("reset", Bundle().apply { putString("metadata", "discovered-size") })
            val copied = StagingService.copySingleToStaging(isolated, CopyBoundaryProvider.URI) { true }.getOrThrow()
            try {
                assertArrayEquals(CopyBoundaryProvider.body(), File(copied.inputFiles.single()).readBytes())
                assertTrue(provider("state").getBoolean("sourcePreserved"))
            } finally { copied.providerSelection.close() }
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun incompleteDocumentKeyfileIsRejectedBeforeAdoption() = runBlocking {
        val tree = BoundedSafDocumentsProvider.tree
        BoundedSafDocumentsProvider.grantAccessForTest(context)
        val resolver = context.contentResolver
        val root = Files.createTempDirectory(context.cacheDir.toPath(), "keyfile-document-").toFile()
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            for (mode in listOf("partial", "short")) {
                resolver.call(tree, "bounded-test-reset", null, null)
                resolver.call(tree, "bounded-test-seed-source", mode, null)
                val doc = DocumentsContract.buildDocumentUriUsingTree(tree, "root/a.txt")
                val result = FileCopyService.copyKeyfileToInternalStorage(
                    isolated, doc, 0, adopt = { fail("Incomplete document reached keyfile adoption"); false },
                )
                assertTrue("Incomplete $mode keyfile must be refused", result.isFailure)
                val state = requireNotNull(resolver.call(tree, "bounded-test-source-state", null, null))
                assertEquals(if (mode == "partial") 0 else 1, state.getInt("opens"))
                assertEquals(0, state.getInt("creations"))
                assertTrue(File(root, "picocrypt_files").list().isNullOrEmpty())
                assertEquals("a", requireNotNull(resolver.openInputStream(doc)).bufferedReader().use { it.readText() })
            }
        } finally {
            root.deleteRecursively()
            assertTrue(requireNotNull(resolver.call(tree, "bounded-test-cleanup", null, null)).getBoolean("cleaned"))
        }
    }

    @Test
    fun incompleteKeyfileNeverReachesTheForm() = runBlocking {
        val root = File(context.filesDir, "keyfile-short-read").apply { check(mkdir()) }
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            for (mode in listOf("truncated-key", "discovered-size-mismatch", "zero", "duplicate-size")) {
                provider("reset", Bundle().apply {
                    putString("metadata", mode)
                    putBoolean("finitePipe", true)
                })
                var adopted = false
                val result = FileCopyService.copyKeyfileToInternalStorage(
                    isolated, CopyBoundaryProvider.URI, 0, adopt = { adopted = true; true },
                )
                assertFalse("A partial keyfile must never be adopted ($mode)", adopted)
                assertTrue("A partial keyfile must fail ($mode)", result.isFailure)
                assertTrue(File(root, "picocrypt_files").list().isNullOrEmpty())
                assertTrue(provider("state").getBoolean("sourcePreserved"))
            }
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun keyfileUsesOneStreamAndAcceptsAnAccurateLateSize() = runBlocking {
        val root = File(context.filesDir, "keyfile-valid-size").apply { check(mkdir()) }
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            for ((index, mode) in listOf("one-shot", "discovered-size", "unnamed").withIndex()) {
                provider("reset", Bundle().apply {
                    putString("metadata", mode)
                    putBoolean("finitePipe", true)
                })
                val result = FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, index)
                assertArrayEquals(CopyBoundaryProvider.body(), File(result.getOrThrow()).readBytes())
                assertEquals(1, provider("state").getInt("opens"))
            }
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun inputRefusesActualBytesBeyondFreshDiskBudget() = diskBudgetRefusal(false)

    @Test
    fun keyfileRefusesActualBytesBeyondFreshDiskBudget() = diskBudgetRefusal(true)

    private fun diskBudgetRefusal(keyfile: Boolean) = runBlocking {
        run {
            provider("reset")
            val root = File(context.filesDir, "copy-budget-${if (keyfile) "key" else "input"}").apply { mkdirs() }
            val runtime = File(root, "picocrypt_files").apply { mkdirs() }
            val sentinel = File(runtime, "foreign").apply { writeText("unrelated bytes") }
            val budgetRoot = object : File(root.path) {
                override fun getUsableSpace(): Long = StagingService.SPACE_MARGIN_BYTES + 65536 -
                    runtime.listFiles().orEmpty().filter { it.name != "foreign" }.sumOf { it.length() }
            }
            val limited = object : ContextWrapper(context) { override fun getFilesDir(): File = budgetRoot }
            try {
                val result = if (keyfile) FileCopyService.copyKeyfileToInternalStorage(limited, CopyBoundaryProvider.URI, 0)
                    else FileCopyService.copyFileToInternalStorage(limited, CopyBoundaryProvider.URI, "plain.txt")
                assertTrue("Provider actual bytes must refuse before exhausting headroom (keyfile=$keyfile)", result.isFailure)
                assertEquals(listOf("foreign"), runtime.list()!!.toList())
                assertEquals("unrelated bytes", sentinel.readText())
                assertTrue(provider("state").getBoolean("sourcePreserved"))
            } finally { root.deleteRecursively(); provider("cleanup") }
        }
    }

    @Test
    fun inputCancelsRealPipeReadWithoutProviderEof() = cancelPipeRead(false)

    @Test
    fun keyfileCancelsRealPipeReadWithoutProviderEof() = cancelPipeRead(true)

    private fun cancelPipeRead(keyfile: Boolean, boundedOffset: Boolean = false) = runBlocking {
        run {
            provider("reset", Bundle().apply {
                putBoolean("blockRead", true)
                putBoolean("boundedPipe", boundedOffset)
                putLong("assetOffset", if (boundedOffset) 13 else 0)
            })
            val root = File(context.filesDir, "copy-cancel-${if (keyfile) "key" else "input"}").apply { mkdirs() }
            val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
            val runtime = File(root, "picocrypt_files").apply { mkdirs() }
            val sentinel = File(runtime, "foreign").apply { writeText("untouched") }
            val copying = async(Dispatchers.IO) {
                if (keyfile) FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, 0)
                else FileCopyService.copyFileToInternalStorage(isolated, CopyBoundaryProvider.URI, "plain.txt")
            }
            try {
                awaitState("pipeOpened")
                // The provider keeps its write end open and sends neither bytes nor EOF.
                SystemClock.sleep(100)
                copying.cancel()
                val deadline = SystemClock.uptimeMillis() + 2000
                while (!copying.isCompleted && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(10)
                assertTrue("Cancellation must settle a real pipe read without manual provider EOF (keyfile=$keyfile)", copying.isCompleted)
                copying.join()
                awaitState("readerClosed")
                assertEquals(listOf("foreign"), runtime.list()!!.toList())
                assertEquals("untouched", sentinel.readText())
                // A second production call must acquire the same mutex and settle.
                provider("reset")
                withTimeout(3000) {
                    val next = if (keyfile) FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, 0)
                        else FileCopyService.copyFileToInternalStorage(isolated, CopyBoundaryProvider.URI, "plain.txt")
                    assertArrayEquals(CopyBoundaryProvider.body(), File(next.getOrThrow()).readBytes())
                }
            } finally {
                // Teardown only: the settlement assertion above must pass while this FD is open.
                provider("cleanup")
                copying.cancel()
                copying.join()
                root.deleteRecursively()
            }
        }
    }

    @Test
    fun sameSourceCanCloseThenOpenAnotherProviderDescriptor() {
        provider("reset")
        val source = AndroidStagingSource(context)
        try {
            repeat(2) {
                val input = source.open(CopyBoundaryProvider.URI)
                try { assertArrayEquals(CopyBoundaryProvider.body(), input.readBytes()) }
                finally { source.close(input) }
            }
        } finally { source.cancel(); provider("cleanup") }
    }

    @Test
    fun boundedPipeEndingBeforeAssetOffsetPublishesNothing() = runBlocking {
        for (keyfile in listOf(false, true)) {
            provider("reset", Bundle().apply {
                putBoolean("boundedPipe", true); putLong("assetOffset", 13); putBoolean("shortPrefix", true)
            })
            val root = File(context.filesDir, "copy-short-prefix-${if (keyfile) "key" else "input"}").apply { mkdirs() }
            val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
            try {
                val result = if (keyfile) FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, 0)
                    else FileCopyService.copyFileToInternalStorage(isolated, CopyBoundaryProvider.URI, "plain.txt")
                assertTrue("A provider ending before its asset offset cannot produce a selected asset", result.isFailure)
                assertTrue(File(root, "picocrypt_files").list().isNullOrEmpty())
                assertTrue(provider("state").getBoolean("sourcePreserved"))
            } finally { provider("cleanup"); root.deleteRecursively() }
        }
    }

    @Test
    fun boundedPipeStopsAtDeclaredLengthWhileProviderWriterRemainsOpen() = copyBoundedPipe(0)

    @Test
    fun zeroLengthBoundedPipeCompletesWithoutReadinessOrProviderEof() = copyBoundedPipe(0, 0)

    @Test
    fun boundedPipePositiveOffsetSelectsExactAssetBytes() = copyBoundedPipe(13)

    @Test
    fun bothCopyRoutesCancelWhileWaitingForBoundedPipeOffset() {
        cancelPipeRead(false, true)
        cancelPipeRead(true, true)
    }

    private fun copyBoundedPipe(offset: Long, length: Long = 100003) = runBlocking {
        for (keyfile in listOf(false, true)) {
            provider("reset", Bundle().apply { putBoolean("boundedPipe", true); putLong("assetOffset", offset); putLong("assetLength", length) })
            val root = File(context.filesDir, "copy-bounded-${if (keyfile) "key" else "input"}").apply { mkdirs() }
            val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
            val copying = async(Dispatchers.IO) {
                if (keyfile) FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, 0)
                else FileCopyService.copyFileToInternalStorage(isolated, CopyBoundaryProvider.URI, "plain.txt")
            }
            try {
                val deadline = SystemClock.uptimeMillis() + 2000
                while (!copying.isCompleted && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(10)
                assertTrue("Declared asset EOF must complete without provider EOF (offset=$offset keyfile=$keyfile)", copying.isCompleted)
                val copied = File(copying.await().getOrThrow())
                assertArrayEquals(CopyBoundaryProvider.body().copyOfRange(offset.toInt(), (offset + length).toInt()), copied.readBytes())
                assertTrue(provider("state").getBoolean("sourcePreserved"))
                assertFalse(copied.parentFile!!.list()!!.any { it.endsWith(".incomplete") })
            } finally {
                // Teardown closes the held writer only after the completion assertion.
                provider("cleanup")
                copying.cancel()
                copying.join()
                root.deleteRecursively()
            }
        }
    }

    @Test
    fun keyfileCancellationPreservesForeignReplacementAfterPublication() = runBlocking {
        provider("reset")
        val root = File(context.filesDir, "keyfile-cancel-replacement").apply { mkdirs() }
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        val published = CompletableDeferred<Unit>()
        val runtime = File(root, "picocrypt_files")
        val target = File(runtime, "keyfile_0")
        val relocated = File(runtime, "retained-owner")
        val copying = async(Dispatchers.IO) {
            FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, 0,
                afterAcquire = {}, afterPublish = {
                    assertTrue(target.renameTo(relocated))
                    target.writeText("foreign replacement")
                    published.complete(Unit)
                    awaitCancellation()
                })
        }
        try {
            published.await()
            copying.cancel()
            copying.join()
            assertEquals("foreign replacement", target.readText())
            assertArrayEquals(CopyBoundaryProvider.body(), relocated.readBytes())
            assertTrue(provider("state").getBoolean("sourcePreserved"))
        } finally { copying.cancel(); copying.join(); root.deleteRecursively(); provider("cleanup") }
    }

    @Test
    fun bothCopyRoutesPreserveFinitePipeBytes() = copyExactBytes(Bundle().apply { putBoolean("finitePipe", true) }, CopyBoundaryProvider.body())

    @Test
    fun bothCopyRoutesRespectAssetDescriptorOffsetAndLength() = copyExactBytes(
        Bundle().apply { putBoolean("slice", true); putString("metadata", "matching-slice") },
        CopyBoundaryProvider.body().copyOfRange(13, 100016),
    )

    @Test
    fun bothCopyRoutesCopyFiniteProviderBytesExactly() = copyExactBytes(null, CopyBoundaryProvider.body())

    private fun copyExactBytes(extras: Bundle?, expected: ByteArray) = runBlocking {
        provider("reset", extras)
        val root = File(context.filesDir, "copy-exact").apply { mkdirs() }
        val isolated = object : ContextWrapper(context) { override fun getFilesDir(): File = root }
        try {
            val input = FileCopyService.copyFileToInternalStorage(isolated, CopyBoundaryProvider.URI, "plain.txt").getOrThrow()
            val key = FileCopyService.copyKeyfileToInternalStorage(isolated, CopyBoundaryProvider.URI, 0).getOrThrow()
            assertArrayEquals(expected, File(input).readBytes())
            assertArrayEquals(expected, File(key).readBytes())
            assertTrue(provider("state").getBoolean("sourcePreserved"))
            assertFalse(File(root, "picocrypt_files").list()!!.any { it.endsWith(".incomplete") })
        } finally { root.deleteRecursively(); provider("cleanup") }
    }

    private fun awaitState(key: String) {
        val deadline = SystemClock.uptimeMillis() + 3000
        while (!provider("state").getBoolean(key) && SystemClock.uptimeMillis() < deadline) SystemClock.sleep(10)
        assertTrue("Provider state $key was not reached", provider("state").getBoolean(key))
    }

    private fun provider(method: String, extras: Bundle? = null): Bundle =
        requireNotNull(context.contentResolver.call(CopyBoundaryProvider.URI, method, null, extras))
}
