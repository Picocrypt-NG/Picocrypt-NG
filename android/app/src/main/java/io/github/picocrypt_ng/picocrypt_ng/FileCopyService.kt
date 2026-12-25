package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.util.concurrent.ConcurrentHashMap

object FileCopyService {
    private const val INTERNAL_FILES_DIR = "picocrypt_files"
    private const val INPUT_WORKSPACE_PREFIX = ".picocrypt-inputs-"
    private const val RETIRED_INPUT_PREFIX = ".picocrypt-retired-inputs-"
    private const val INPUT_CUSTODY_PREFIX = ".picocrypt-input-custody-"
    private const val MAX_INPUT_WORKSPACE = 999_999_999
    private const val PCV3_RETAINED_OUTPUT_NAME = "pcv3_retained_output"
    private const val PCV3_PRIVATE_PREFIX = ".picocrypt-pcv3-"
    private const val MAX_INPUT_EXTENSION_LENGTH = 32
    private const val MAX_PCV3_DESTINATION_DISPLAY_NAME_LENGTH = 255
    private const val PCV3_RECOVERY_SUFFIX = ".pcv3-recovery"
    private const val PCV3_RECOVERY_DESTINATION_NAME_INVALID =
        "PCV3_RECOVERY_DESTINATION_NAME_INVALID"
    private const val PCV3_OUTPUT_DESCRIPTOR_OPEN_FAILED = "PCV3_OUTPUT_DESCRIPTOR_OPEN_FAILED"
    private val safeInputExtensionCharacters = Regex("[A-Za-z0-9_+-]+")
    private val startupInputName = Regex("input_file(?:\\.[^/\\\\]+)?")
    private val startupInputStageName = Regex("input_.+\\.incomplete")
    private val startupKeyfileName = Regex("keyfile_[0-9]+")
    private val startupKeyfileStageName = Regex("keyfile_[0-9]+_.+\\.incomplete")
    private val inputWorkspaceNumber = Regex("[1-9][0-9]{0,8}")
    private val retiredInputNumber = Regex("0|[1-9][0-9]{0,8}")
    private val pendingRetirements = ConcurrentHashMap<File, Int>()
    private val liveInputCustody = ConcurrentHashMap<File, Int>()
    private val inputCopyMutex = Mutex()
    private val keyfileCopyMutex = Mutex()

    internal data class FileIdentity(val device: Long, val inode: Long)

    internal interface AtomicFilePublisher {
        fun identity(file: File): FileIdentity?
        fun publishNoReplace(source: File, target: File, expected: FileIdentity): InputCopyPublication
    }

    private object AndroidAtomicFilePublisher : AtomicFilePublisher {
        override fun identity(file: File): FileIdentity? {
            val stat = try {
                Os.lstat(file.absolutePath)
            } catch (error: android.system.ErrnoException) {
                if (error.errno == OsConstants.ENOENT) return null
                throw error
            }
            if (!OsConstants.S_ISREG(stat.st_mode)) {
                throw IOException("Owned path is not a regular file")
            }
            return FileIdentity(stat.st_dev, stat.st_ino)
        }

        override fun publishNoReplace(source: File, target: File, expected: FileIdentity): InputCopyPublication =
            GoBridge.publishInputCopy(requireNotNull(source.parentFile).absolutePath,
                source.name, target.name, expected.device, expected.inode)
    }

    /**
     * Copies a file from a URI to the internal app data directory.
     * Uses fixed filename "input_file" (preserves extension if provided).
     * @return Result with file path on success, AppError on failure
     */
    suspend fun copyFileToInternalStorage(
        context: Context,
        uri: Uri,
        originalFileName: String
    ): Result<String> = copyFileToInternalStorage(
        context = context,
        uri = uri,
        originalFileName = originalFileName,
        publisher = AndroidAtomicFilePublisher,
        afterAcquire = {},
        afterPublish = {},
    )

    internal suspend fun copySelectedInput(
        context: Context, uri: Uri, name: String, metadata: StagingSourceEntry, receiver: Pcv3ProviderSelection,
    ) = copyFileToInternalStorage(context, uri, name, AndroidAtomicFilePublisher, {}, {},
        metadata = metadata, receiver = receiver)

    internal suspend fun copyFileToInternalStorage(
        context: Context,
        uri: Uri,
        originalFileName: String,
        publisher: AtomicFilePublisher,
        afterAcquire: suspend () -> Unit,
        afterPublish: suspend () -> Unit,
        source: AndroidStagingSource = AndroidStagingSource(context),
        metadata: StagingSourceEntry? = null,
        receiver: Pcv3ProviderSelection? = null,
    ): Result<String> {
        inputCopyMutex.lock()
        return try {
            afterAcquire()
            val internalDir = try {
                withContext(Dispatchers.IO) {
                    if (!retryInputRetirementLocked(context)) throw IOException("Input workspace retirement is unconfirmed")
                    inputDirectory(context)
                }
            } catch (error: IOException) {
                return Result.failure(copyFailed(context, error.message))
            }
            val ext = originalFileName.substringAfterLast(".", "")
                .takeIf {
                    it.length in 1..MAX_INPUT_EXTENSION_LENGTH &&
                        it.matches(safeInputExtensionCharacters)
                }
                .orEmpty()
            val fixedFileName = if (ext.isEmpty()) "input_file" else "input_file.$ext"
            val destFile = File(internalDir, fixedFileName)
            var incompleteFile: File? = null
            var incompleteIdentity: FileIdentity? = null
            var publishedIdentity: FileIdentity? = null
            var publicationUnconfirmed = false
            var resultDelivered = false
            var result: Result<String>? = null
            var interrupted: Throwable? = null

            try {
                result = withContext(Dispatchers.IO) {
                    try {
                        if ((!internalDir.exists() && !internalDir.mkdirs()) ||
                            !internalDir.isDirectory ||
                            internalDir.canonicalFile != File(context.filesDir.canonicalFile, internalDir.name)
                        ) {
                            throw IOException("Could not create internal input directory")
                        }
                        if (receiver != null) armInputCustody(context, internalDir)

                        val ownedIncompleteFile = File.createTempFile(
                            "input_",
                            ".incomplete",
                            internalDir,
                        )
                        incompleteFile = ownedIncompleteFile
                        val ownedIncompleteIdentity = publisher.identity(ownedIncompleteFile)
                            ?: throw IOException("Could not identify incomplete input copy")
                        incompleteIdentity = ownedIncompleteIdentity

                        if (receiver != null) {
                            requireNotNull(metadata)
                            val archiveName = if (metadata.name.isNullOrBlank()) "" else originalFileName
                            val renamed = archiveName.isNotEmpty() && archiveName != metadata.name
                            receiver.record(1, 0, destFile.absolutePath, archiveName, false, renamed,
                                metadata.size, metadata.modifiedMillis)
                            receiver.approve(renamed)
                        }
                        val actual = copyProviderInput(context, uri, ownedIncompleteFile, source, metadata, receiver)
                        currentCoroutineContext().ensureActive()

                        publicationUnconfirmed = true
                        val publication = publisher.publishNoReplace(ownedIncompleteFile, destFile, ownedIncompleteIdentity)
                        publicationUnconfirmed = publication == InputCopyPublication.INDETERMINATE
                        if (publication != InputCopyPublication.PUBLISHED && publication != InputCopyPublication.PUBLISHED_ERROR) {
                            throw IOException("Input publication was not confirmed")
                        }
                        publishedIdentity = ownedIncompleteIdentity
                        // Confirmed native publication consumed the source name. A new
                        // file at that name belongs to a different owner.
                        incompleteFile = null
                        incompleteIdentity = null
                        if (publisher.identity(destFile) != ownedIncompleteIdentity) {
                            throw IOException("Published input identity does not match its complete copy")
                        }
                        if (publication == InputCopyPublication.PUBLISHED_ERROR) {
                            throw IOException("Input publication completed with an error")
                        }
                        if (receiver != null) {
                            currentCoroutineContext().ensureActive()
                            val node = receiver.copies.remember(destFile, Pcv3FilesystemNode(
                                "${ownedIncompleteIdentity.device}:${ownedIncompleteIdentity.inode}",
                                Pcv3FilesystemKind.REGULAR,
                            ))
                            receiver.finish(1, actual, node)
                            if (publisher.identity(destFile) != ownedIncompleteIdentity) {
                                throw IOException("Published input identity changed while recording the selection")
                            }
                            receiver.seal()
                        }
                        afterPublish()
                        Result.success(destFile.absolutePath)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        Result.failure(if (e is AppError || e is Pcv3BridgeFailure) e else copyFailed(context, e.message))
                    }
                }
                resultDelivered = result.isSuccess
            } catch (failure: Throwable) {
                interrupted = failure
                throw failure
            } finally {
                if (!resultDelivered) {
                    // Until the successful result reaches FileCard this service remains
                    // the sole owner. A cancelled dispatcher handoff must not leak either
                    // name, and an identity mismatch must never delete a replacement.
                    val cleanup = withContext(NonCancellable + Dispatchers.IO) {
                        val incompleteRemoved = deleteIfOwned(incompleteFile, incompleteIdentity, publisher) &&
                            (incompleteFile == null || incompleteIdentity != null)
                        val publishedRemoved = if (receiver != null && publicationUnconfirmed) {
                            // Uncertain publication grants no deletion authority.
                            try { publisher.identity(destFile) == null } catch (_: Exception) { false }
                        } else deleteIfOwned(destFile, publishedIdentity, publisher)
                        if (receiver == null || incompleteRemoved && publishedRemoved) return@withContext null
                        val preserved = retireInputWorkspaceLocked(
                            context, internalDir, AndroidPcv3FilesystemBoundary, File::createNewFile,
                        )
                        AppError.FileError.DeleteFailed(
                            technicalMessage = if (preserved) "Preserved an unverified input workspace"
                                else "Could not clear undelivered input",
                            messageResId = if (preserved) R.string.info_pcv3_input_workspace_preserved
                                else R.string.error_delete_failed,
                        )
                    }
                    if (cleanup != null) {
                        val primary = interrupted
                        if (primary != null) primary.addSuppressed(cleanup)
                        else {
                            result?.exceptionOrNull()?.let(cleanup::addSuppressed)
                            result = Result.failure(cleanup)
                        }
                    }
                }
            }
            requireNotNull(result)
        } finally {
            inputCopyMutex.unlock()
        }
    }
    
    /**
     * Copies a keyfile from a URI to the internal app data directory.
     * Uses fixed filename "keyfile_<index>" where index is the current keyfile count.
     * A complete copy is published atomically and an existing slot is never overwritten.
     * @return Result with file path on success, AppError on failure
     */
    suspend fun copyKeyfileToInternalStorage(
        context: Context,
        uri: Uri,
        index: Int
    ): Result<String> = copyKeyfileToInternalStorage(
        context = context,
        uri = uri,
        index = index,
        afterAcquire = {},
        afterPublish = {},
    )

    internal suspend fun copyKeyfileToInternalStorage(
        context: Context,
        uri: Uri,
        index: Int,
        afterAcquire: suspend () -> Unit = {},
        afterPublish: suspend () -> Unit = {},
        publisher: AtomicFilePublisher = AndroidAtomicFilePublisher,
        source: AndroidStagingSource = AndroidStagingSource(context),
        adopt: ((String) -> Boolean)? = null,
    ): Result<String> {
        keyfileCopyMutex.lock()
        return try {
            afterAcquire()
            val internalDir = File(context.filesDir, INTERNAL_FILES_DIR)
            val destFile = File(internalDir, "keyfile_$index")
            var incompleteFile: File? = null
            var incompleteIdentity: FileIdentity? = null
            var publishedIdentity: FileIdentity? = null
            var resultDelivered = false

            try {
                val result = withContext(Dispatchers.IO) {
                    try {
                        if ((!internalDir.exists() && !internalDir.mkdirs()) ||
                            !internalDir.isDirectory ||
                            internalDir.canonicalFile != File(context.filesDir.canonicalFile, INTERNAL_FILES_DIR)
                        ) {
                            throw IOException("Could not create internal keyfile directory")
                        }

                        if (destFile.exists()) throw IOException("Keyfile target already exists")

                        val ownedIncompleteFile = File.createTempFile(
                            "keyfile_${index}_",
                            ".incomplete",
                            internalDir,
                        )
                        incompleteFile = ownedIncompleteFile
                        val ownedIncompleteIdentity = publisher.identity(ownedIncompleteFile)
                            ?: throw IOException("Could not identify incomplete keyfile copy")
                        incompleteIdentity = ownedIncompleteIdentity

                        copyProviderInput(context, uri, ownedIncompleteFile, source, keyfile = true)
                        currentCoroutineContext().ensureActive()

                        val publication = publisher.publishNoReplace(ownedIncompleteFile, destFile, ownedIncompleteIdentity)
                        if (publication != InputCopyPublication.PUBLISHED && publication != InputCopyPublication.PUBLISHED_ERROR) {
                            throw IOException("Keyfile publication was not confirmed")
                        }
                        publishedIdentity = ownedIncompleteIdentity
                        // Confirmed native publication consumed the source name. A new
                        // file at that name belongs to a different owner.
                        incompleteIdentity = null
                        if (publisher.identity(destFile) != ownedIncompleteIdentity) {
                            throw IOException("Published keyfile identity does not match its complete copy")
                        }
                        if (publication == InputCopyPublication.PUBLISHED_ERROR) {
                            throw IOException("Keyfile publication completed with an error")
                        }
                        afterPublish()
                        Result.success(destFile.absolutePath)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        Result.failure(copyFailed(context, e.message))
                    }
                }
                resultDelivered = result.getOrNull()?.let { adopt?.invoke(it) ?: true } == true
                if (result.isSuccess && !resultDelivered) {
                    Result.failure(copyFailed(context, "The selected form no longer owns this keyfile import"))
                } else result
            } finally {
                if (!resultDelivered) {
                    // Rejected adoption and cancelled handoff leave this copy with
                    // the service. Delete only the identity that it staged.
                    withContext(NonCancellable + Dispatchers.IO) {
                        deleteIfOwned(incompleteFile, incompleteIdentity, publisher)
                        deleteIfOwned(destFile, publishedIdentity, publisher)
                    }
                }
            }
        } finally {
            keyfileCopyMutex.unlock()
        }
    }

    private suspend fun copyProviderInput(
        context: Context, uri: Uri, destination: File, source: AndroidStagingSource,
        metadata: StagingSourceEntry? = null, receiver: Pcv3ProviderSelection? = null,
        keyfile: Boolean = false,
    ) = source.withCancellation {
        val expected = if (keyfile) source.keyfileMetadata(uri) else metadata
        val buffer = ByteArray(64 * 1024)
        try {
            val actual = source.copyDocument(context, uri, destination, buffer, expected?.size, Long.MAX_VALUE, receiver, 1)
            if (expected != null) {
                val latest = if (keyfile) source.keyfileMetadata(uri) else source.describe(uri, single = true)
                if (!expected.matchesAfterCopy(latest, actual)) throw IOException("Source metadata changed")
            }
            actual
        } finally {
            buffer.fill(0)
        }
    }

    /**
     * Removes an owned app-private file or tree without following links. Absence is complete.
     */
    suspend fun deleteFile(context: Context, filePath: String): Boolean = withContext(Dispatchers.IO) {
        try {
            val file = File(filePath)
            val normalized = file.absoluteFile.normalize()
            inputCopyMutex.withLock {
                val marker = normalized.parentFile == context.filesDir.absoluteFile.normalize() &&
                    (retirementMarkerIndex(normalized.name) != null || inputCustodyIndex(normalized.name) != null)
                marker || isRetiredInput(context, file) || NoFollowFileTree.delete(context.filesDir, file)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Clears the original runtime directory for test teardown. Numbered input
     * workspaces have independent process custody and are outside this helper.
     */
    internal suspend fun cleanupOriginalRuntimeDirectory(context: Context): Boolean = withContext(Dispatchers.IO) {
        try {
            val filesDir = context.filesDir
            val entries = filesDir.list() ?: return@withContext false
            if (INTERNAL_FILES_DIR !in entries) {
                return@withContext true
            }

            val internalDir = File(filesDir, INTERNAL_FILES_DIR)
            val expectedInternalDir = File(filesDir.canonicalFile, INTERNAL_FILES_DIR)
            if (internalDir.canonicalFile != expectedInternalDir ||
                !internalDir.exists() ||
                !internalDir.isDirectory
            ) {
                return@withContext false
            }

            val files = internalDir.listFiles() ?: return@withContext false

            var allDeleted = true
            files.forEach { file ->
                if (!isPcv3PrivateEntry(file) && !isRetiredInput(context, file) &&
                    !NoFollowFileTree.delete(filesDir, file)) {
                    allDeleted = false
                }
            }

            allDeleted
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Removes only app-private entries whose transient ownership is proven by
     * their production writer. Published or uncertain outputs, retained PCV3
     * trees, and unknown future entries remain untouched until their exact owner
     * authorizes removal.
     */
    suspend fun cleanupStartupTransientFiles(context: Context): Boolean = withContext(Dispatchers.IO) {
        try {
            val filesDir = context.filesDir
            val entries = filesDir.list() ?: return@withContext false
            val activeInputs = inputDirectory(context)
            val internalDir = File(filesDir, INTERNAL_FILES_DIR).absoluteFile
            val files = if (INTERNAL_FILES_DIR !in entries) {
                emptyArray()
            } else {
                if (internalDir.canonicalFile != File(filesDir.canonicalFile, INTERNAL_FILES_DIR) ||
                    !internalDir.isDirectory
                ) return@withContext false
                internalDir.listFiles() ?: return@withContext false
            }
            val inputFiles = when {
                activeInputs == internalDir -> files
                activeInputs.name !in entries -> emptyArray()
                else -> activeInputs.listFiles() ?: return@withContext false
            }
            var allDeleted = true
            inputFiles.forEach { file ->
                when {
                    file.name == "staging" -> if (!NoFollowFileTree.delete(filesDir, file)) allDeleted = false
                    isInputFileName(file.name) -> if (!deleteStartupFile(activeInputs, file)) allDeleted = false
                }
            }
            files.forEach { file ->
                val transientFile =
                    file.name.matches(startupKeyfileName) ||
                    file.name.matches(startupKeyfileStageName) ||
                    file.name == "output_file.incomplete" ||
                    file.name == "output_file.pcv.incomplete"

                if (transientFile && !deleteStartupFile(internalDir, file)) allDeleted = false
            }
            allDeleted
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Confidentiality-first process-start discard for the one clean PCV3 output.
     * Receipt custody is decided by [StartupCleanup] before this exact-name path
     * can be called. Unexpected entries are preserved and block UI startup.
     */
    suspend fun cleanupPcv3RetainedOutputAtStartup(context: Context): Boolean =
        cleanupPcv3RetainedOutputAtStartup(context, AndroidAtomicFilePublisher)

    internal suspend fun cleanupPcv3RetainedOutputAtStartup(
        context: Context,
        publisher: AtomicFilePublisher,
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            val filesDir = context.filesDir
            val rootEntries = filesDir.list() ?: return@withContext false
            if (INTERNAL_FILES_DIR !in rootEntries) return@withContext true

            val internalDir = File(filesDir, INTERNAL_FILES_DIR)
            val expectedInternalDir = File(filesDir.canonicalFile, INTERNAL_FILES_DIR)
            if (internalDir.canonicalFile != expectedInternalDir ||
                !internalDir.exists() ||
                !internalDir.isDirectory
            ) {
                return@withContext false
            }

            val retainedEntries = internalDir.list() ?: return@withContext false
            if (PCV3_RETAINED_OUTPUT_NAME !in retainedEntries) return@withContext true

            val retainedOutput = File(internalDir, PCV3_RETAINED_OUTPUT_NAME)
            val identity = publisher.identity(retainedOutput) ?: return@withContext false
            deletePcv3RetainedOutputIfOwned(
                filesDir = filesDir,
                retainedOutput = retainedOutput,
                expectedIdentity = identity,
                publisher = publisher,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Gets the internal storage directory path.
     */
    fun getInternalStoragePath(context: Context): String {
        return File(context.filesDir, INTERNAL_FILES_DIR).absolutePath
    }

    /**
     * Numbered directories live beside the original runtime directory. A retirement
     * marker reserves the next number even if its directory could not be created.
     * Older paths remain in place and are excluded from import and cleanup.
     */
    internal fun inputDirectory(context: Context): File = resolveInputDirectory(context, retryingRetirement = false)

    private fun resolveInputDirectory(context: Context, retryingRetirement: Boolean): File {
        val parent = context.filesDir.absoluteFile.normalize()
        val pending = pendingRetirements[parent]
        if (pending != null && !retryingRetirement) throw IOException("Input workspace retirement is unconfirmed")
        val names = parent.list() ?: throw IOException("Could not inspect input workspaces")
        val latest = names.mapNotNull(::inputWorkspaceIndex).maxOrNull() ?: 0
        val retired = names.mapNotNull(::retirementMarkerIndex).maxOrNull() ?: -1
        val abandoned = names.mapNotNull(::inputCustodyIndex)
            .filter { it != liveInputCustody[parent] && hasUnsettledInputCopies(parent, it) }
            .maxOrNull() ?: -1
        val number = maxOf(latest, maxOf(retired, abandoned, pending ?: -1) + 1)
        if (number > MAX_INPUT_WORKSPACE) throw IOException("Input workspace limit reached")
        val name = if (number == 0) INTERNAL_FILES_DIR else "$INPUT_WORKSPACE_PREFIX$number"
        val directory = File(parent, name)
        if (name in names &&
            (directory.canonicalFile != File(parent.canonicalFile, name) || !directory.isDirectory)
        ) throw IOException("Invalid input workspace")
        return directory
    }

    private fun inputWorkspaceIndex(name: String): Int? {
        if (!name.startsWith(INPUT_WORKSPACE_PREFIX)) return null
        return name.removePrefix(INPUT_WORKSPACE_PREFIX).takeIf(inputWorkspaceNumber::matches)?.toInt()
    }

    private fun retirementMarkerIndex(name: String): Int? {
        if (!name.startsWith(RETIRED_INPUT_PREFIX)) return null
        return name.removePrefix(RETIRED_INPUT_PREFIX).takeIf(retiredInputNumber::matches)?.toInt()
    }

    private fun inputCustodyIndex(name: String): Int? {
        if (!name.startsWith(INPUT_CUSTODY_PREFIX)) return null
        return name.removePrefix(INPUT_CUSTODY_PREFIX).takeIf(retiredInputNumber::matches)?.toInt()
    }

    private fun hasUnsettledInputCopies(parent: File, number: Int): Boolean {
        val name = if (number == 0) INTERNAL_FILES_DIR else "$INPUT_WORKSPACE_PREFIX$number"
        val workspace = File(parent, name)
        val parents = parent.list() ?: return true
        if (name !in parents) return false
        if (workspace.canonicalFile != File(parent.canonicalFile, name)) return true
        val copies = workspace.list() ?: return true
        if (copies.any(::isInputFileName)) return true
        // Even an empty directory may be an unconfirmed replacement.
        return "staging" in copies
    }

    /** A later process has no ownership proof for outstanding copies from this process. */
    @Synchronized
    internal fun armInputCustody(context: Context, workspace: File) {
        val parent = context.filesDir.absoluteFile.normalize()
        val number = inputWorkspaceIndex(workspace.name) ?: 0
        val marker = File(parent, "$INPUT_CUSTODY_PREFIX$number")
        if (liveInputCustody[parent] == number && marker.isFile) return
        if (inputDirectory(context) != workspace) throw IOException("Input workspace changed")
        if (!marker.createNewFile() && !marker.isFile) throw IOException("Could not record input custody")
        val synced = if (System.getProperty("java.vm.name").equals("Dalvik", ignoreCase = true)) {
            verifyPcv3Directory(parent, AndroidPcv3FilesystemBoundary, sync = true)
        } else {
            FileChannel.open(parent.toPath(), StandardOpenOption.READ).use { it.force(true) }
            true
        }
        if (!synced) throw IOException("Could not persist input custody")
        liveInputCustody[parent] = number
    }

    private fun isInputFileName(name: String): Boolean = startupInputName.matches(name) || startupInputStageName.matches(name)

    private fun inputWorkspaceForPath(context: Context, file: File): File? {
        val root = context.filesDir.absoluteFile.normalize().toPath()
        val target = file.absoluteFile.normalize().toPath()
        if (target == root || !target.startsWith(root)) return null
        val relative = root.relativize(target)
        val name = relative.getName(0).toString()
        if (inputWorkspaceIndex(name) != null) return File(root.toFile(), name)
        if (name != INTERNAL_FILES_DIR || relative.nameCount < 2) return null
        val component = relative.getName(1).toString()
        return File(root.toFile(), name).takeIf { component == "staging" || isInputFileName(component) }
    }

    internal fun isRetiredInput(context: Context, file: File): Boolean {
        val workspace = inputWorkspaceForPath(context, file) ?: return false
        val active = inputDirectory(context)
        return isRetiredInput(workspace, active, file)
    }

    internal fun hasRetiredInputs(context: Context, paths: List<String>): Boolean {
        val active = inputDirectory(context)
        return paths.any { path ->
            val file = File(path)
            val workspace = inputWorkspaceForPath(context, file)
            workspace != null && isRetiredInput(workspace, active, file)
        }
    }

    private fun isRetiredInput(workspace: File, active: File, file: File): Boolean {
        // Keep the workspace directory itself: its existence records retirement even
        // when an earlier workspace contained no data at the time of the failure.
        val generation = inputWorkspaceIndex(workspace.name) ?: 0
        val activeGeneration = inputWorkspaceIndex(active.name) ?: 0
        return generation < activeGeneration || generation > 0 && file.absoluteFile.normalize() == workspace
    }

    internal suspend fun retireInputDirectory(
        context: Context,
        source: File,
        filesystem: Pcv3FilesystemBoundary = AndroidPcv3FilesystemBoundary,
        recordRetirement: (File) -> Boolean = File::createNewFile,
    ): Boolean = inputCopyMutex.withLock {
        val workspace = inputWorkspaceForPath(context, source) ?: return@withLock false
        retireInputWorkspaceLocked(context, workspace, filesystem, recordRetirement)
    }

    internal suspend fun retryInputRetirement(context: Context): Boolean = withContext(Dispatchers.IO) {
        inputCopyMutex.withLock { retryInputRetirementLocked(context) }
    }

    private fun retryInputRetirementLocked(context: Context): Boolean {
        val parent = context.filesDir.absoluteFile.normalize()
        val generation = pendingRetirements[parent] ?: return true
        val name = if (generation == 0) INTERNAL_FILES_DIR else "$INPUT_WORKSPACE_PREFIX$generation"
        return retireInputWorkspaceLocked(context, File(parent, name), AndroidPcv3FilesystemBoundary, File::createNewFile)
    }

    private fun retireInputWorkspaceLocked(
        context: Context,
        workspace: File,
        filesystem: Pcv3FilesystemBoundary,
        recordRetirement: (File) -> Boolean,
    ): Boolean {
        return try {
            val active = resolveInputDirectory(context, retryingRetirement = true)
            val parent = context.filesDir.absoluteFile.normalize()
            val generation = inputWorkspaceIndex(workspace.name) ?: 0
            if (workspace != active && generation >= (inputWorkspaceIndex(active.name) ?: 0)) return false
            // Block cleanup immediately. The marker is synced before trying to
            // allocate the successor, which can fail on a full filesystem.
            pendingRetirements.merge(parent, generation, ::maxOf)
            val parentIdentity = filesystem.lstat(parent) ?: return false
            if (!verifyPcv3Directory(parent, filesystem, sync = false)) return false
            val marker = File(parent, "$RETIRED_INPUT_PREFIX$generation")
            if (filesystem.lstat(marker) == null && !recordRetirement(marker)) return false
            if (!verifyPcv3Directory(parent, filesystem, sync = true) ||
                filesystem.lstat(parent) != parentIdentity
            ) return false
            pendingRetirements.remove(parent, generation)

            val newInputs = inputDirectory(context)
            if (filesystem.lstat(newInputs) == null) filesystem.createDirectory(newInputs)
            val identity = filesystem.lstat(newInputs) ?: return false
            verifyPcv3Directory(newInputs, filesystem, sync = true) &&
                verifyPcv3Directory(parent, filesystem, sync = true) &&
                filesystem.lstat(parent) == parentIdentity &&
                inputDirectory(context) == newInputs && filesystem.lstat(newInputs) == identity
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        }
    }

    /**
     * Creates the existing app-private PCV3 parent on a clean install, then pins
     * and validates both directory identities without following a replacement.
     */
    suspend fun ensurePcv3PrivateParent(context: Context): File? =
        ensurePcv3PrivateParent(context, AndroidPcv3FilesystemBoundary)

    internal suspend fun ensurePcv3PrivateParent(
        context: Context,
        filesystem: Pcv3FilesystemBoundary,
    ): File? = withContext(Dispatchers.IO) {
        try {
            val filesDir = context.filesDir.absoluteFile.normalize()
            if (!verifyPcv3Directory(filesDir, filesystem, sync = false)) return@withContext null
            val parent = File(filesDir, INTERNAL_FILES_DIR).absoluteFile.normalize()
            if (parent.parentFile != filesDir) return@withContext null

            when (val existing = filesystem.lstat(parent)) {
                null -> {
                    filesystem.createDirectory(parent)
                    if (!verifyPcv3Directory(filesDir, filesystem, sync = true)) return@withContext null
                }
                else -> if (existing.kind != Pcv3FilesystemKind.DIRECTORY) return@withContext null
            }
            parent.takeIf { verifyPcv3Directory(it, filesystem, sync = false) }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }

    /** Returns the sole app-private target accepted by Android PCV3 operations. */
    fun getPcv3RetainedOutputPath(context: Context): String {
        return File(context.filesDir, "$INTERNAL_FILES_DIR/$PCV3_RETAINED_OUTPUT_NAME").absolutePath
    }

    internal fun isOwnedLegacyInput(context: Context, path: String): Boolean = try {
        val file = File(path)
        isOwnedLegacyPath(context, file, startupInputName::matches, inputDirectory(context)) && file.isFile
    } catch (_: Exception) { false }

    private fun isOwnedLegacyPath(context: Context, file: File, admittedName: (String) -> Boolean, root: File): Boolean {
        val expected = File(context.filesDir.canonicalFile, root.name)
        if (root.name in (context.filesDir.list() ?: return false) && !root.isDirectory) return false
        val entries = if (root.isDirectory) root.list() ?: return false else emptyArray()
        return admittedName(file.name) && file.isAbsolute && file.absoluteFile.parentFile == root &&
            root.canonicalFile == expected && file.canonicalFile == File(expected, file.name) &&
            (file.name !in entries || file.isFile)
    }

    /**
     * Cleans up files from a specific operation (input, output, and keyfiles).
     * Returns true if all deletions succeeded or files didn't exist.
     */
    suspend fun cleanupOperationFiles(
        context: Context,
        inputFilePath: String?,
        outputFilePath: String?,
        keyfilePaths: List<String>
    ): Boolean = withContext(Dispatchers.IO) {
        try {
            var allSuccess = true
            
            fun deleteOwned(path: String?, admittedName: (String) -> Boolean, fromInputWorkspace: Boolean = false) {
                if (path.isNullOrEmpty()) return
                val file = File(path)
                if (fromInputWorkspace && isRetiredInput(context, file)) return
                val directory = if (fromInputWorkspace) inputDirectory(context) else File(context.filesDir, INTERNAL_FILES_DIR).absoluteFile
                if (!isOwnedLegacyPath(context, file, admittedName, directory) ||
                    (file.exists() && (!file.delete() || file.exists()))) allSuccess = false
            }
            inputCopyMutex.withLock {
                deleteOwned(inputFilePath, startupInputName::matches, fromInputWorkspace = true)
            }
            deleteOwned(outputFilePath, { it == "output_file" || it == "output_file.pcv" })
            keyfilePaths.forEach { deleteOwned(it, startupKeyfileName::matches) }
            allSuccess
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }
    
    /**
     * Saves a file from internal storage to a user-selected URI.
     * @param context Android context
     * @param sourceFilePath Path to source file in internal storage
     * @param destinationUri Destination URI selected by user
     * @param ownsSource Whether the initiating operation still owns this save
     * @return Result with Unit on success, AppError on failure
     */
    suspend fun saveFileToUri(
        context: Context,
        sourceFilePath: String,
        destinationUri: Uri,
        ownsSource: () -> Boolean,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            currentCoroutineContext().ensureActive()
            if (!ownsSource()) return@withContext Result.failure(saveFailed(context, "Save owner changed"))
            val sourceFile = File(sourceFilePath)
            if (!sourceFile.exists()) {
                return@withContext Result.failure(
                    saveFailed(context, "File does not exist: $sourceFilePath")
                )
            }
            
            // Pin the selected output before a provider call can suspend ownership
            // or allow the pathname to be reused by a later operation.
            FileInputStream(sourceFile).use { inputStream ->
                currentCoroutineContext().ensureActive()
                if (!ownsSource()) return@withContext Result.failure(saveFailed(context, "Save owner changed"))
                context.contentResolver.openOutputStream(destinationUri)?.use { outputStream ->
                    currentCoroutineContext().ensureActive()
                    if (!ownsSource()) return@withContext Result.failure(saveFailed(context, "Save owner changed"))
                    val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
                    try {
                        while (true) {
                            currentCoroutineContext().ensureActive()
                            if (!ownsSource()) return@withContext Result.failure(saveFailed(context, "Save owner changed"))
                            val count = inputStream.read(buffer)
                            if (count < 0) break
                            currentCoroutineContext().ensureActive()
                            if (!ownsSource()) return@withContext Result.failure(saveFailed(context, "Save owner changed"))
                            outputStream.write(buffer, 0, count)
                        }
                    } finally {
                        buffer.fill(0)
                    }
                } ?: return@withContext Result.failure(
                    saveFailed(context, "Could not open output stream for URI: $destinationUri")
                )
            }
            
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(
                saveFailed(context, e.message)
            )
        }
    }

    /**
     * Validates the provider-owned display name for a Force recovery destination.
     * The content URI remains opaque; missing or untrusted metadata fails closed.
     */
    suspend fun validatePcv3RecoveryDestination(
        context: Context,
        destinationUri: Uri,
    ): Result<Unit> = withContext(Dispatchers.IO) {
        try {
            val displayName = context.contentResolver.query(
                destinationUri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null,
            )?.use { cursor ->
                val nameColumn = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (nameColumn < 0 || !cursor.moveToFirst()) null else cursor.getString(nameColumn)
            }
            if (displayName != null &&
                displayName.length in 1..MAX_PCV3_DESTINATION_DISPLAY_NAME_LENGTH &&
                displayName.endsWith(PCV3_RECOVERY_SUFFIX)
            ) {
                Result.success(Unit)
            } else {
                Result.failure(saveFailed(context, PCV3_RECOVERY_DESTINATION_NAME_INVALID))
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            Result.failure(saveFailed(context, PCV3_RECOVERY_DESTINATION_NAME_INVALID))
        }
    }

    // Go repeats this check after descriptor ownership transfers. Refuse unsupported
    // providers here so the retained output remains available for another destination.
    internal fun supportsPcv3OutputDescriptor(descriptor: ParcelFileDescriptor): Boolean = try {
        OsConstants.S_ISREG(Os.fstat(descriptor.fileDescriptor).st_mode) &&
            Os.lseek(descriptor.fileDescriptor, 0, OsConstants.SEEK_CUR) >= 0
    } catch (_: Exception) {
        false
    }

    /**
     * Opens an opaque SAF destination for transfer to the Go-owned output action.
     * The successful descriptor is returned open and owned by the caller.
     */
    internal suspend fun openPcv3OutputDescriptor(
        context: Context,
        destinationUri: Uri,
        supportsDescriptor: (ParcelFileDescriptor) -> Boolean = ::supportsPcv3OutputDescriptor,
    ): Result<ParcelFileDescriptor> {
        var openedDescriptor: ParcelFileDescriptor? = null
        var resultDelivered = false
        try {
            val result = withContext(Dispatchers.IO) {
                try {
                    val descriptor = context.contentResolver.openFileDescriptor(destinationUri, "rwt")
                        ?: return@withContext Result.failure(
                            saveFailed(context, PCV3_OUTPUT_DESCRIPTOR_OPEN_FAILED),
                        )
                    openedDescriptor = descriptor
                    if (!supportsDescriptor(descriptor)) {
                        return@withContext Result.failure(
                            AppError.FileError.SaveFailed(
                                userMessage = context.getString(R.string.pcv3_output_provider_unsupported),
                                technicalMessage = "PCV3_OUTPUT_PROVIDER_UNSUPPORTED",
                                messageResId = R.string.pcv3_output_provider_unsupported,
                            ),
                        )
                    }
                    Result.success(descriptor)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    Result.failure(saveFailed(context, PCV3_OUTPUT_DESCRIPTOR_OPEN_FAILED))
                }
            }
            resultDelivered = result.isSuccess
            return result
        } finally {
            if (!resultDelivered) {
                withContext(NonCancellable + Dispatchers.IO) {
                    try {
                        openedDescriptor?.close()
                    } catch (_: Exception) {
                        // The primary cancellation/failure remains authoritative.
                    }
                }
            }
        }
    }
    
    /**
     * Generates the output file path based on operation type.
     * Uses fixed filename "output_file.pcv" for encryption, "output_file" for decryption.
     * @param context Android context
     * @param inputFilePath Path to input file (used to get parent directory)
     * @param isEncrypt True for encryption, false for decryption
     * @return Absolute path to output file
     */
    fun getOutputFilePath(
        context: Context,
        inputFilePath: String,
        isEncrypt: Boolean
    ): String {
        val inputFile = File(inputFilePath)
        val internalDir = File(context.filesDir, INTERNAL_FILES_DIR)
        
        return if (isEncrypt) {
            // For encryption: use fixed name "output_file.pcv"
            File(internalDir, "output_file.pcv").absolutePath
        } else {
            // For decryption: use fixed name "output_file"
            File(internalDir, "output_file").absolutePath
        }
    }
    
    /**
     * Validates that a file exists at the given path.
     * @param filePath Path to file to validate
     * @return True if file exists, false otherwise
     */
    fun validateFileExists(filePath: String): Boolean {
        return try {
            val file = File(filePath)
            file.exists() && file.isFile
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }
    
    /**
     * Cleans up all .incomplete files from previous failed operations.
     * Removes files matching pattern: output_file.pcv.incomplete, output_file.incomplete
     */
    suspend fun cleanupIncompleteFiles(context: Context): Boolean = withContext(Dispatchers.IO) {
        try {
            inputCopyMutex.withLock {
                val filesDir = context.filesDir
                val entries = filesDir.list() ?: return@withLock false
                val internalDir = File(filesDir, INTERNAL_FILES_DIR).absoluteFile
                val activeInputs = inputDirectory(context)
                var allSuccess = true
                if (INTERNAL_FILES_DIR in entries) {
                    if (internalDir.canonicalFile != File(filesDir.canonicalFile, INTERNAL_FILES_DIR) ||
                        !internalDir.isDirectory
                    ) return@withLock false
                    val files = internalDir.listFiles() ?: return@withLock false
                    files.forEach { file ->
                        if (file.name.endsWith(".incomplete") && !isPcv3PrivateEntry(file) &&
                            (activeInputs == internalDir || !isInputFileName(file.name)) &&
                            !deleteStartupFile(internalDir, file)
                        ) allSuccess = false
                    }
                }
                if (activeInputs != internalDir && activeInputs.name in entries) {
                    val files = activeInputs.listFiles() ?: return@withLock false
                    files.forEach { file ->
                        if (startupInputStageName.matches(file.name) && !deleteStartupFile(activeInputs, file)) {
                            allSuccess = false
                        }
                    }
                }
                allSuccess
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }
    
    /**
     * Cleans up all keyfile files (keyfile_0, keyfile_1, etc.) from internal storage.
     */
    suspend fun cleanupKeyfiles(context: Context): Boolean {
        keyfileCopyMutex.lock()
        return try {
            withContext(Dispatchers.IO) {
                try {
                    val filesDir = context.filesDir
                    // File.exists() follows live links and treats dangling links as absent.
                    // Inspect the parent entry first, then require the root to resolve in place.
                    val entries = filesDir.list() ?: return@withContext false
                    if (INTERNAL_FILES_DIR !in entries) {
                        return@withContext true
                    }

                    val internalDir = File(filesDir, INTERNAL_FILES_DIR)
                    val expectedInternalDir = File(filesDir.canonicalFile, INTERNAL_FILES_DIR)
                    if (internalDir.canonicalFile != expectedInternalDir ||
                        !internalDir.exists() ||
                        !internalDir.isDirectory
                    ) {
                        return@withContext false
                    }

                    val files = internalDir.listFiles() ?: return@withContext false

                    var allSuccess = true
                    files.forEach { file ->
                        if (file.name.startsWith("keyfile_")) {
                            if (!file.isFile || !file.delete() || file.exists()) {
                                allSuccess = false
                            }
                        }
                    }

                    allSuccess
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    false
                }
            }
        } finally {
            keyfileCopyMutex.unlock()
        }
    }
    
    /**
     * Cleans up operation files (input, output, and incomplete variants).
     * Used before starting a new operation to prevent contamination.
     */
    suspend fun cleanupOperationFilesBeforeStart(context: Context): Boolean = withContext(Dispatchers.IO) {
        try {
            val filesDir = context.filesDir
            val entries = filesDir.list() ?: return@withContext false
            if (INTERNAL_FILES_DIR !in entries) {
                return@withContext true
            }

            val internalDir = File(filesDir, INTERNAL_FILES_DIR)
            val expectedInternalDir = File(filesDir.canonicalFile, INTERNAL_FILES_DIR)
            if (internalDir.canonicalFile != expectedInternalDir ||
                !internalDir.exists() ||
                !internalDir.isDirectory
            ) {
                return@withContext false
            }

            val files = internalDir.listFiles() ?: return@withContext false
            var allSuccess = true
            
            // NOTE: Do NOT delete input file here - it's needed for the operation!
            // Input file cleanup happens after operation completes via cleanupOperationFiles()
            
            // Clean up output files (output_file.pcv, output_file, and .incomplete variants)
            // NOTE: Do NOT delete input file or keyfiles here - they're needed for the operation!
            // Input file and keyfiles cleanup happens after operation completes via cleanupOperationFiles()
            val outputFiles = listOf(
                "output_file.pcv",
                "output_file.pcv.incomplete",
                "output_file",
                "output_file.incomplete"
            )
            files.forEach { file ->
                if (file.name in outputFiles) {
                    if (!isRegularFileInDirectory(internalDir, file) ||
                        !file.delete() ||
                        file.exists()
                    ) {
                        allSuccess = false
                    }
                }
            }

            // Clean up any remaining incomplete files (but not input/keyfiles)
            if (!cleanupIncompleteFiles(context)) {
                allSuccess = false
            }

            allSuccess
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            false
        }
    }

    private fun isRegularFileInDirectory(directory: File, file: File): Boolean {
        return file.isFile && file.canonicalFile == File(directory.canonicalFile, file.name)
    }

    private fun deleteStartupFile(directory: File, file: File): Boolean =
        isRegularFileInDirectory(directory, file) && file.delete() && !file.exists()

    private fun isPcv3PrivateEntry(file: File): Boolean =
        file.name == PCV3_RETAINED_OUTPUT_NAME || file.name.startsWith(PCV3_PRIVATE_PREFIX)

    private fun deleteIfOwned(
        file: File?,
        expectedIdentity: FileIdentity?,
        publisher: AtomicFilePublisher,
    ): Boolean {
        if (file == null || expectedIdentity == null) return true
        return try {
            val currentIdentity = publisher.identity(file) ?: return true
            currentIdentity == expectedIdentity && file.delete() && !file.exists()
        } catch (_: Exception) {
            false
        }
    }

    private fun deletePcv3RetainedOutputIfOwned(
        filesDir: File,
        retainedOutput: File,
        expectedIdentity: FileIdentity,
        publisher: AtomicFilePublisher,
    ): Boolean {
        return try {
            val currentIdentity = publisher.identity(retainedOutput) ?: return false
            currentIdentity == expectedIdentity &&
                NoFollowFileTree.delete(filesDir, retainedOutput) &&
                publisher.identity(retainedOutput) == null
        } catch (_: Exception) {
            false
        }
    }

    private fun copyFailed(context: Context, technicalMessage: String?) =
        AppError.FileError.CopyFailed(
            userMessage = context.getString(R.string.error_copy_failed),
            technicalMessage = technicalMessage,
            messageResId = R.string.error_copy_failed,
        )

    private fun saveFailed(context: Context, technicalMessage: String?) =
        AppError.FileError.SaveFailed(
            userMessage = context.getString(R.string.error_save_failed),
            technicalMessage = technicalMessage,
            messageResId = R.string.error_save_failed,
        )
}
