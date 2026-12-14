package io.github.picocrypt_ng.picocrypt_ng

import android.content.Context
import android.net.Uri
import androidx.annotation.StringRes
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import mobile.PCV3ProviderArchiveSource
import java.io.File
import java.io.IOException
import java.util.ArrayDeque
import java.util.Collections
import java.util.IdentityHashMap

enum class SelectionKind { SINGLE_FILE, MULTI_FILE, FOLDER }

data class StagingChange(@StringRes val reason: Int, val path: String, val newName: String? = null)

data class StagingSummary(
    val files: Int,
    val emptyFolders: Int,
    val renamed: Int,
    val virtual: Int,
    val missingName: Int,
    val missingType: Int,
    val changes: List<StagingChange> = emptyList(),
    val unknownLengths: Int = 0,
    val directArchive: Boolean = false,
) {
    val skipped: Int get() = virtual + missingName + missingType
}

class StagedSelection internal constructor(
    val kind: SelectionKind,
    val displayName: String,
    val stagingRoot: String,
    val inputFiles: List<String>,
    val onlyFolders: List<String>,
    val onlyFiles: List<String>,
    val suggestedOutputName: String,
    val summary: StagingSummary,
    internal val providerSelection: Pcv3ProviderSelection,
)

object StagingService {
    // ---- pure helpers (JVM-testable) ----
    fun resolveCollision(existing: Set<String>, name: String): String {
        if (name !in existing) return name
        val dot = name.lastIndexOf('.')
        val stem = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var i = 1
        while ("$stem ($i)$ext" in existing) i++
        return "$stem ($i)$ext"
    }
    fun folderOutputName(rootName: String): String = "$rootName.zip.pcv"
    fun multiFileOutputName(unixSeconds: Long): String = "encrypted-$unixSeconds.zip.pcv"

    const val SPACE_MARGIN_BYTES: Long = 16L * 1024 * 1024 // 16 MiB headroom

    // Copies overlap with the sealed ZIP. The writer rechecks actual output
    // space after releasing them, including the selected RS and D1 overhead.
    fun requiredBytes(total: Long): Long =
        if (total < 0 || total > (Long.MAX_VALUE - SPACE_MARGIN_BYTES) / 2) Long.MAX_VALUE
        else 2L * total + SPACE_MARGIN_BYTES
    fun hasSpaceFor(total: Long, usable: Long): Boolean = total >= 0 && usable >= 0 &&
        total <= (Long.MAX_VALUE - SPACE_MARGIN_BYTES) / 2 && usable >= requiredBytes(total)

    private val stagingMutex = kotlinx.coroutines.sync.Mutex()
    private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var discardedSelection: Deferred<Boolean>? = null

    private fun stagingDir(context: Context): File = File(FileCopyService.inputDirectory(context), "staging")

    /** Match only the two shapes we produced. Neither a provider URI nor a
     * path supplied by the native worker is ever used to choose a deletion. */
    internal fun archiveRelease(context: Context, request: Pcv3WriteRequest,
        selection: Pcv3ProviderSelection? = null): (() -> Boolean)? {
        if (request.inputFiles.isEmpty() || request.source != request.inputFiles.first() ||
            request.target != FileCopyService.getPcv3RetainedOutputPath(context) ||
            request.keyfiles.any { File(it).parentFile != File(FileCopyService.getInternalStoragePath(context)) }
        ) return null
        val root = try {
            stagingDir(context)
        } catch (_: IOException) {
            return null
        }
        fun directChild(path: String): Boolean {
            val file = File(path)
            return file.path == path && file.parentFile == root && file.name != "." && file.name != ".."
        }
        val folder = request.onlyFolders.singleOrNull()
        val copies = when {
            folder != null && request.onlyFiles.isEmpty() && directChild(folder) &&
                request.inputFiles.all { it == folder || it.startsWith("$folder/") && File(it).normalize().path == it } ->
                listOf(File(folder))
            request.onlyFolders.isEmpty() && request.onlyFiles == request.inputFiles &&
                (request.inputFiles.size > 1 || request.compress || selection?.subset == true) && request.inputFiles.all(::directChild) ->
                request.inputFiles.map(::File)
            else -> return null
        }
        val identities = selection?.copies ?: try {
            StagedFileIdentities().also { owned ->
                val paths = mutableSetOf<File>()
                request.inputFiles.forEach { path ->
                    var file = File(path)
                    while (file != root && paths.add(file)) file = file.parentFile ?: return null
                }
                paths.forEach { owned.remember(it) }
            }
        } catch (_: Exception) {
            return null
        }
        return { releaseCopies(context, copies, identities) }
    }

    @Synchronized
    internal fun scheduleSelectionCleanup(context: Context, receipt: Pcv3ProviderSelection): Boolean {
        receipt.close()
        if (receipt.copies.root == null) return false
        val previous = discardedSelection
        discardedSelection = cleanupScope.async {
            val priorClean = previous?.await() ?: true
            discardSelection(context, receipt) && priorClean
        }
        return true
    }

    internal suspend fun awaitSelectionCleanup(): Boolean {
        var clean = true
        while (true) {
            val pending = synchronized(this) { discardedSelection } ?: return clean
            clean = pending.await() && clean
            synchronized(this) {
                if (discardedSelection === pending) discardedSelection = null
            }
        }
    }

    internal suspend fun discardSelection(context: Context, receipt: Pcv3ProviderSelection): Boolean =
        withContext(NonCancellable + Dispatchers.IO) {
            receipt.close()
            if (receipt.directArchive) return@withContext true
            val root = receipt.copies.root ?: return@withContext false
            stagingMutex.withLock {
                if (!FileCopyService.retryInputRetirement(context)) return@withLock false
                val clean = try {
                    FileCopyService.isRetiredInput(context, root) ||
                        receipt.copies.unchanged() && NoFollowFileTree.delete(context.filesDir, root)
                } catch (_: Exception) {
                    false
                }
                clean || FileCopyService.retireInputDirectory(context, root)
            }
        }

    private fun releaseCopies(context: Context, copies: List<File>, identities: StagedFileIdentities): Boolean {
        if (!stagingMutex.tryLock()) return false
        return try {
            copies.all { FileCopyService.isRetiredInput(context, it) } ||
                identities.unchanged() && copies.all {
                    FileCopyService.isRetiredInput(context, it) || NoFollowFileTree.delete(context.filesDir, it)
                }
        } catch (_: Exception) {
            false
        } catch (_: LinkageError) {
            false
        } finally {
            stagingMutex.unlock()
        }
    }

    fun wipeStaging(context: Context): Boolean {
        if (!stagingMutex.tryLock()) return false
        return try {
            wipeStagingUnlocked(context)
        } catch (_: IOException) {
            false
        } finally {
            stagingMutex.unlock()
        }
    }

    private fun wipeStagingUnlocked(context: Context): Boolean =
        NoFollowFileTree.delete(context.filesDir, stagingDir(context))

    internal suspend fun retireInputDirectory(context: Context, source: File): Boolean =
        stagingMutex.withLock { FileCopyService.retireInputDirectory(context, source) }

    suspend fun copyTreeToStaging(
        context: Context,
        treeUri: Uri,
        confirmChanges: (suspend (StagingSummary) -> Boolean)? = null,
    ): Result<StagedSelection> =
        stageSelection(context, R.string.error_read_folder_failed, confirmChanges, directTree = treeUri, reconcile = { source, plan ->
            val operationContext = currentCoroutineContext()
            reconcileTree(source, treeUri, plan) { operationContext.ensureActive() }
        }) { source, budget ->
            buildTreePlan(context, treeUri, source, budget)
        }

    suspend fun copyFilesToStaging(
        context: Context,
        uris: List<Uri>,
        nowUnixSeconds: Long,
        confirmChanges: (suspend (StagingSummary) -> Boolean)? = null,
    ): Result<StagedSelection> {
        currentCoroutineContext().ensureActive()
        // Even the shortest accepted file costs at least this much plan memory.
        if (uris.size.toLong() > PCV3_SAF_MAX_WORKING_BYTES / 3072) return Result.failure(resourceLimit())
        val selected = uris.toList()
        return stageSelection(context, R.string.error_copy_files_failed, confirmChanges, reconcile = { source, plan ->
            for ((index, uri) in selected.withIndex()) {
                currentCoroutineContext().ensureActive()
                plan.reconcileRow(null, index.toString(), source.describe(uri))
            }
        }) { source, budget ->
            if (selected.isEmpty()) throw copyError(context, R.string.error_no_files_selected, null)
            val plan = StagingPlan(SelectionKind.MULTI_FILE, stagingDir(context), budget,
                context.resources.getQuantityString(R.plurals.selected_files_count, selected.size, selected.size),
                multiFileOutputName(nowUnixSeconds))
            val names = mutableSetOf<String>()
            for (uri in selected) {
                currentCoroutineContext().ensureActive()
                plan.admitUri(source, uri)
                val metadata = source.describe(uri)
                val observation = plan.observe(null, metadata)
                val reason = metadata.exclusion()
                if (reason != null) {
                    plan.note(reason, "", metadata.name)
                    continue
                }
                if (metadata.directory) throw IOException("Expected a file")
                val name = resolveCollision(names, plan.admitName(requireNotNull(metadata.name)))
                if (name != metadata.name) plan.note(R.string.selection_rename, "", metadata.name, name)
                names.add(name)
                plan.add(uri, plan.path(plan.directory.path, name), observation)
            }
            plan
        }
    }

    /** The mutex includes dispatch delivery: cancelled waiters never acquire tree custody. */
    private suspend fun stageSelection(
        context: Context,
        @StringRes errorResource: Int,
        confirmChanges: (suspend (StagingSummary) -> Boolean)?,
        directTree: Uri? = null,
        reconcile: suspend (AndroidStagingSource, StagingPlan) -> Unit,
        collect: suspend (AndroidStagingSource, Pcv3SafMemoryBudget) -> StagingPlan,
    ): Result<StagedSelection> {
        stagingMutex.lock()
        try {
            var ownedStaging: File? = null
            var stagingIdentityRecorded = false
            var receipt: Pcv3ProviderSelection? = null
            val owned = StagedFileIdentities()
            var delivered = false
            var primaryFailure: Throwable? = null
            try {
                val selection = try {
                    withContext(Dispatchers.IO) {
                        if (!FileCopyService.retryInputRetirement(context)) throw cleanupError("before staging")
                        val source = AndroidStagingSource(context)
                        val watcher = CoroutineScope(currentCoroutineContext()).launch(start = CoroutineStart.UNDISPATCHED) {
                            try {
                                awaitCancellation()
                            } finally {
                                source.cancel()
                            }
                        }
                        try {
                            currentCoroutineContext().ensureActive()
                            val memory = workingBudget(source)
                            val plan = collect(source, memory)
                            val summary = plan.summary()
                            if (plan.inputs.isEmpty()) {
                                val message = if (plan.kind == SelectionKind.FOLDER) R.string.error_selected_folder_empty
                                    else R.string.error_selected_files_unusable
                                throw copyError(context, message, null)
                            }
                            val receiver = source.beginSelection(plan.rows.size, false)
                            receipt = receiver
                            plan.register(receiver)
                            val needsReview = summary.skipped > 0 || summary.renamed > 0
                            if (needsReview) {
                                if (confirmChanges == null) throw copyError(context, R.string.selection_review_title, null)
                                if (!confirmChanges(summary)) throw CancellationException("Selection declined")
                            }
                            currentCoroutineContext().ensureActive()
                            receiver.approve(needsReview)
                            if (!wipeStagingUnlocked(context)) throw cleanupError("before staging")
                            val available = context.filesDir.usableSpace
                            if (!hasSpaceFor(plan.declaredBytes, available)) {
                                if (directTree != null && !needsReview &&
                                    plan.declaredBytes <= available - SPACE_MARGIN_BYTES &&
                                    source.supportsDirectArchive(directTree) &&
                                    plan.entries.all { it.directory || it.declaredSize != null }
                                ) {
                                    receiver.sealDirect(directArchiveSource(context.applicationContext, directTree, plan))
                                    return@withContext plan.selection(summary.copy(directArchive = true), receiver)
                                }
                                throw insufficientStorageError(context, plan.declaredBytes, available)
                            }
                            FileCopyService.armInputCustody(context, requireNotNull(plan.directory.parentFile))
                            if (!plan.directory.mkdirs() || !plan.directory.isDirectory) {
                                throw IOException("Could not create staging directory")
                            }
                            ownedStaging = plan.directory
                            val rootNode = owned.remember(plan.directory)
                            receiver.copies.remember(plan.directory, rootNode)
                            stagingIdentityRecorded = true
                            copyPlan(context, plan, source, (available - SPACE_MARGIN_BYTES) / 2, receiver, owned)
                            // Reconcile against a fresh listing, without reopening document streams
                            // or silently replacing the accepted plan or its consent.
                            reconcile(source, plan)
                            if (!plan.allRowsReconciled()) throw IOException("Source selection changed")
                            currentCoroutineContext().ensureActive()
                            receiver.seal()
                            plan.selection(summary, receiver)
                        } finally {
                            withContext(NonCancellable) { watcher.cancelAndJoin() }
                        }
                    }
                } catch (failure: Throwable) {
                    primaryFailure = when (failure) {
                        is Exception -> cancellationOrFailure(failure)
                        is LinkageError -> Pcv3BridgeFailure("PCV3_BRIDGE_FAILURE")
                        else -> failure
                    }
                    throw requireNotNull(primaryFailure)
                }
                delivered = true
                return Result.success(selection)
            } finally {
                if (!delivered) receipt?.close()
                val stage = ownedStaging
                if (stage != null && !delivered) {
                    withContext(NonCancellable) {
                        withContext(Dispatchers.IO) {
                            val cleanup = try {
                                val confirmed = stagingIdentityRecorded && owned.unchanged()
                                when {
                                    confirmed && NoFollowFileTree.delete(context.filesDir, stage) -> null
                                    confirmed -> cleanupError("after undelivered staging")
                                    else -> preserveUndeliveredStaging(context, stage)
                                }
                            } catch (inspection: Exception) {
                                preserveUndeliveredStaging(context, stage).also { it.addSuppressed(inspection) }
                            }
                            if (cleanup != null) {
                                val cause = primaryFailure
                                if (cause is CancellationException) cause.addSuppressed(cleanup)
                                else {
                                    cause?.let(cleanup::addSuppressed)
                                    throw cleanup
                                }
                            }
                        }
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            val actual = cancellationOrFailure(failure)
            if (actual is CancellationException) throw actual
            return Result.failure(when (actual) {
                is AppError, is Pcv3BridgeFailure -> actual
                else -> localizedCopyError(context, errorResource, actual)
            })
        } finally {
            stagingMutex.unlock()
        }
    }

    private suspend fun cancellationOrFailure(failure: Exception): Exception = try {
        currentCoroutineContext().ensureActive()
        failure
    } catch (cancelled: CancellationException) {
        // Coroutine stack recovery can return a copy; async settlement retains
        // the Job's original cancellation. Attach cleanup to that original.
        if (failure !is CancellationException) cancelled.addSuppressed(failure)
        else if (failure !== cancelled) {
            failure.suppressed.forEach { diagnostic ->
                if (diagnostic !is CancellationException && cancelled.suppressed.none { it === diagnostic }) {
                    cancelled.addSuppressed(diagnostic)
                }
            }
        }
        cancelled
    }

    internal fun cleanupFailure(cancellation: CancellationException): AppError.FileError.DeleteFailed? {
        val seen = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = cancellation
        while (current != null && seen.add(current)) {
            current.suppressed.forEach { if (it is AppError.FileError.DeleteFailed) return it }
            current = current.cause
        }
        return null
    }

    private fun workingBudget(source: AndroidStagingSource): Pcv3SafMemoryBudget {
        val facts = source.observation() ?: throw resourceLimit()
        if (facts.lowMemory || facts.effectiveAvailableBytes <= 0 || facts.platformThresholdBytes <= 0 ||
            facts.processFootprintBytes <= 0 || facts.effectiveAvailableBytes < facts.platformThresholdBytes ||
            facts.effectiveAvailableBytes - facts.platformThresholdBytes < facts.processFootprintBytes ||
            facts.effectiveAvailableBytes - facts.platformThresholdBytes - facts.processFootprintBytes < PCV3_SAF_MAX_WORKING_BYTES
        ) throw resourceLimit()
        return Pcv3SafMemoryBudget(PCV3_SAF_MAX_WORKING_BYTES).also {
            if (!it.reserve(8L * 1024 * 1024)) throw resourceLimit()
        }
    }

    private class StagingObservation(val row: Long, val metadata: StagingSourceEntry) {
        var copiedSize: Long? = null
        var reconciled = false
    }

    private class StagingEntry(
        val uri: Uri, val path: String, val directory: Boolean, val declaredSize: Long?, val modifiedMillis: Long?,
        val observation: StagingObservation, val parent: Long, val renamed: Boolean,
    ) {
        val row: Long get() = observation.row
    }
    private data class PendingDirectory(val documentId: String, val path: String)

    private class StagingPlan(
        val kind: SelectionKind,
        val directory: File,
        private val memory: Pcv3SafMemoryBudget,
        val displayName: String,
        private val outputName: String,
    ) {
        val entries = mutableListOf<StagingEntry>()
        val inputs = mutableListOf<String>()
        var emptyFolders = 0
        private val changes = mutableListOf<StagingChange>()
        private val paths = mutableMapOf<String, Long>()
        val rows = mutableMapOf<Pair<String?, String>, StagingObservation>()
        private val directories = mutableSetOf<String>()
        var folderRoot: String? = null
        var declaredBytes = 0L
            private set

        fun admitUri(source: AndroidStagingSource, uri: Uri) {
            val bytes = source.uriWorkingBytes(uri) ?: throw resourceLimit()
            if (bytes <= 0 || !memory.reserve(bytes)) throw resourceLimit()
        }

        fun documentUri(source: AndroidStagingSource, tree: Uri, id: String, treeCharge: Long): Uri {
            val allowance = uriConstructionBytes(id, treeCharge)
            if (!memory.reserve(allowance)) throw resourceLimit()
            var transferred = false
            try {
                val uri = source.documentUri(tree, id)
                val retained = source.uriWorkingBytes(uri) ?: throw resourceLimit()
                if (retained <= 0 || retained > allowance) throw resourceLimit()
                memory.release(allowance - retained)
                transferred = true
                return uri
            } finally {
                if (!transferred) memory.release(allowance)
            }
        }

        fun forEachChild(source: AndroidStagingSource, tree: Uri, id: String, treeCharge: Long,
            visit: (StagingSourceEntry) -> Unit) {
            val allowance = uriConstructionBytes(id, treeCharge)
            if (!memory.reserve(allowance)) throw resourceLimit()
            try {
                // The query URI and cursor remain live while its rows grow the plan.
                source.forEachChild(tree, id, visit)
            } finally {
                memory.release(allowance)
            }
        }

        fun admitDirectoryIdentity(id: String) {
            if (id.isEmpty()) throw IOException("Missing source directory identity")
            val bytes = id.strictUtf8Size((PCV3_SAF_MAX_WORKING_BYTES / 4).toInt()) ?: throw resourceLimit()
            if (!memory.reserve(128L + 4L * bytes)) throw resourceLimit()
            if (!directories.add(id)) throw IOException("Repeated source directory identity")
        }

        fun admitName(raw: String): String {
            return admittedName(memory, raw)
        }

        fun path(parent: String, name: String): String {
            val parentBytes = parent.strictUtf8Size(GoBridge.PCV3_MAX_PATH_BYTES) ?: throw resourceLimit()
            val nameBytes = name.strictUtf8Size(GoBridge.PCV3_MAX_PATH_BYTES) ?: throw resourceLimit()
            if (parentBytes.toLong() + 1 + nameBytes > GoBridge.PCV3_MAX_PATH_BYTES) throw resourceLimit()
            return File(parent, name).absolutePath
        }

        fun setRoot(path: String) {
            folderRoot = path
        }

        fun observe(parentId: String?, metadata: StagingSourceEntry): StagingObservation {
            val id = if (kind == SelectionKind.FOLDER) metadata.documentId ?: throw IOException("Missing source identity")
                else rows.size.toString()
            if (!memory.reserve(observationBytes(id, metadata))) throw resourceLimit()
            val observation = StagingObservation(rows.size.toLong() + 1, metadata)
            if (rows.put(parentId to id, observation) != null) throw IOException("Repeated source identity")
            return observation
        }

        fun reconcileRow(parentId: String?, id: String, metadata: StagingSourceEntry) {
            val charge = observationBytes(id, metadata)
            if (!memory.reserve(charge)) throw resourceLimit()
            try {
                val observation = rows[parentId to id] ?: throw IOException("Source selection changed")
                if (observation.reconciled || !observation.metadata.matchesAfterCopy(metadata, observation.copiedSize)) {
                    throw IOException("Source selection changed")
                }
                observation.reconciled = true
            } finally {
                memory.release(charge)
            }
        }

        fun allRowsReconciled(): Boolean = rows.values.all { it.reconciled }

        private fun observationBytes(id: String, metadata: StagingSourceEntry): Long {
            val bytes = id.length.toLong() + metadata.name.orEmpty().length + metadata.mimeType.orEmpty().length
            return 512L + 4L * bytes
        }

        fun add(uri: Uri, path: String, observation: StagingObservation) {
            val metadata = observation.metadata
            val pathBytes = path.strictUtf8Size(GoBridge.PCV3_MAX_PATH_BYTES) ?: throw resourceLimit()
            // Both the Kotlin owner and Go evidence remain live during transfer.
            if (!memory.reserve(3072L + 16L * pathBytes)) throw resourceLimit()
            if (paths.put(path, observation.row) != null) throw IOException("Ambiguous staging destination")
            val size = metadata.size
            if (!metadata.directory) {
                addInput(path)
                if (size != null) {
                    if (size < 0 || size > Long.MAX_VALUE - declaredBytes) throw IOException("Invalid aggregate source size")
                    declaredBytes += size
                }
            }
            val file = File(path)
            entries.add(StagingEntry(uri, path, metadata.directory, size, metadata.modifiedMillis,
                observation, paths[requireNotNull(file.parent)] ?: 0L, file.name != metadata.name))
        }

        fun register(receiver: Pcv3ProviderSelection) {
            var next = 1L
            for (entry in entries) {
                while (next < entry.row) receiver.skip(next++)
                receiver.record(entry.row, entry.parent, entry.path, File(entry.path).name,
                    entry.directory, entry.renamed, entry.declaredSize, entry.modifiedMillis)
                next++
            }
            while (next <= rows.size) receiver.skip(next++)
        }

        fun addInput(path: String) {
            inputs.add(path)
        }

        // Retain provider display names for this review only, never document IDs or URIs.
        fun note(@StringRes reason: Int, parent: String, name: String?, newName: String? = null) {
            val bytes = name.orEmpty().strictUtf8Size(GoBridge.PCV3_MAX_PATH_BYTES) ?: throw resourceLimit()
            if (!memory.reserve(256L + 4L * (parent.length + bytes + (newName?.length ?: 0)))) throw resourceLimit()
            val path = when {
                name.isNullOrEmpty() -> parent
                parent.isEmpty() -> name
                else -> "$parent/$name"
            }
            changes.add(StagingChange(reason, path, newName))
        }

        fun summary() = StagingSummary(
            files = inputs.size - emptyFolders, emptyFolders = emptyFolders,
            renamed = changes.count { it.reason == R.string.selection_rename },
            virtual = changes.count { it.reason == R.string.selection_virtual },
            missingName = changes.count { it.reason == R.string.selection_missing_name },
            missingType = changes.count { it.reason == R.string.selection_missing_type },
            changes = changes.toList(),
            unknownLengths = entries.count { !it.directory && it.declaredSize == null },
        )

        fun selection(summary: StagingSummary, receiver: Pcv3ProviderSelection): StagedSelection {
            val paths = inputs.toList()
            return StagedSelection(kind, displayName, directory.path, paths,
                folderRoot?.let(::listOf) ?: emptyList(),
                if (kind == SelectionKind.MULTI_FILE) paths else emptyList(), outputName, summary.copy(changes = emptyList()), receiver)
        }
    }

    private suspend fun buildTreePlan(
        context: Context,
        tree: Uri,
        source: AndroidStagingSource,
        memory: Pcv3SafMemoryBudget,
    ): StagingPlan {
        val rootCharge = source.uriWorkingBytes(tree) ?: throw resourceLimit()
        if (rootCharge <= 0 || !memory.reserve(rootCharge)) throw resourceLimit()
        val rootId = source.treeDocumentId(tree)
        val rootAllowance = uriConstructionBytes(rootId, rootCharge)
        if (!memory.reserve(rootAllowance)) throw resourceLimit()
        var rootTransferred = false
        val rootUri = try {
            val uri = source.documentUri(tree, rootId)
            val retained = source.uriWorkingBytes(uri) ?: throw resourceLimit()
            if (retained <= 0 || retained > rootAllowance) throw resourceLimit()
            memory.release(rootAllowance - retained)
            rootTransferred = true
            uri
        } finally {
            if (!rootTransferred) memory.release(rootAllowance)
        }
        val directory = stagingDir(context)
        val rootMetadata = source.describe(rootUri, false)
        if (rootMetadata.documentId != rootId || !rootMetadata.directory || rootMetadata.virtual) {
            throw IOException("Invalid root document")
        }
        val name = admittedName(memory, rootMetadata.name?.takeIf(String::isNotBlank) ?: "folder")
        val plan = StagingPlan(SelectionKind.FOLDER, directory, memory, name, folderOutputName(name))
        if (name != rootMetadata.name) plan.note(R.string.selection_rename, "", rootMetadata.name, name)
        val rootPath = plan.path(directory.path, name)
        plan.setRoot(rootPath)
        plan.admitDirectoryIdentity(rootId)
        plan.add(rootUri, rootPath, plan.observe(null, rootMetadata))
        val pending = ArrayDeque<PendingDirectory>()
        pending.add(PendingDirectory(rootId, rootPath))
        val operationContext = currentCoroutineContext()
        while (pending.isNotEmpty()) {
            currentCoroutineContext().ensureActive()
            val parent = pending.removeFirst()
            val before = plan.entries.size
            var hasChildren = false
            val relative = parent.path.removePrefix("${directory.path}/")
            plan.forEachChild(source, tree, parent.documentId, rootCharge) { entry ->
                operationContext.ensureActive()
                hasChildren = true
                val observation = plan.observe(parent.documentId, entry)
                val reason = entry.exclusion()
                if (reason != null) {
                    plan.note(reason, relative, entry.name)
                    return@forEachChild
                }
                val name = plan.admitName(requireNotNull(entry.name))
                if (name != entry.name) plan.note(R.string.selection_rename, relative, entry.name, name)
                val path = plan.path(parent.path, name)
                val id = entry.documentId ?: throw IOException("Missing source document identity")
                if (entry.directory) plan.admitDirectoryIdentity(id)
                val uri = plan.documentUri(source, tree, id, rootCharge)
                plan.add(uri, path, observation)
                if (entry.directory) pending.add(PendingDirectory(id, path))
            }
            // Ancestors are implicit in ZIP names. Keep empty leaves, but never
            // represent a root containing only skipped items as an empty backup.
            if (plan.entries.size == before && (!hasChildren || parent.path != rootPath)) {
                plan.addInput(parent.path)
                plan.emptyFolders++
            }
        }
        return plan
    }

    private fun StagingSourceEntry.exclusion(): Int? = when {
        virtual -> R.string.selection_virtual
        name.isNullOrBlank() -> R.string.selection_missing_name
        !regular -> R.string.selection_missing_type
        else -> null
    }

    private fun directArchiveSource(context: Context, tree: Uri, plan: StagingPlan): PCV3ProviderArchiveSource {
        val source = AndroidStagingSource(context)
        return object : PCV3ProviderArchiveSource {
            override fun open(row: Long): Long {
                if (row <= 0 || row > plan.entries.size) return -1
                val entry = plan.entries[(row - 1).toInt()]
                if (entry.row != row || entry.directory) return -1
                val size = entry.declaredSize ?: return -1
                return try {
                    if (entry.observation.metadata != source.describe(entry.uri)) return -1
                    source.detachRegular(entry.uri, size)
                } catch (_: Exception) {
                    -1
                }
            }

            override fun verify(): Boolean = try {
                plan.rows.values.forEach { it.reconciled = false }
                reconcileTree(source, tree, plan) {}
                plan.allRowsReconciled()
            } catch (_: Exception) {
                false
            }

            override fun cancel() = source.cancel()
        }
    }

    private fun reconcileTree(source: AndroidStagingSource, tree: Uri, plan: StagingPlan, checkActive: () -> Unit) {
        val treeCharge = source.uriWorkingBytes(tree) ?: throw resourceLimit()
        if (treeCharge <= 0) throw resourceLimit()
        val root = plan.entries.first()
        val rootId = source.treeDocumentId(tree)
        plan.reconcileRow(null, rootId, source.describe(root.uri, false))
        for (entry in plan.entries) {
            checkActive()
            if (!entry.directory) continue
            val parentId = entry.observation.metadata.documentId ?: throw IOException("Missing source identity")
            plan.forEachChild(source, tree, parentId, treeCharge) { metadata ->
                checkActive()
                val id = metadata.documentId ?: throw IOException("Missing source identity")
                plan.reconcileRow(parentId, id, metadata)
            }
        }
    }

    private suspend fun copyPlan(
        context: Context, plan: StagingPlan, source: AndroidStagingSource, availableBytes: Long,
        receiver: Pcv3ProviderSelection, owned: StagedFileIdentities,
    ) {
        val buffer = ByteArray(64 * 1024)
        var copied = 0L
        try {
            for (entry in plan.entries) {
                currentCoroutineContext().ensureActive()
                val target = File(entry.path)
                if (entry.directory) {
                    if (!target.mkdir()) throw IOException("Could not create exclusive staging directory")
                } else if (!target.createNewFile()) throw IOException("Staging destination already exists")
                val node = owned.remember(target)
                receiver.copies.remember(target, node)
                val size = if (entry.directory) 0L else {
                    val actual = source.copyDocument(context, entry.uri, target, buffer, entry.declaredSize,
                        availableBytes - copied, receiver, entry.row, copiedBefore = copied)
                    copied += actual
                    // Original millis travel in the native plan. This private
                    // timestamp is only a convenience, never the source of truth.
                    entry.modifiedMillis?.takeIf { it >= 0 }?.let { target.setLastModified(it) }
                    actual
                }
                currentCoroutineContext().ensureActive()
                receiver.finish(entry.row, size, node)
                if (!entry.directory) entry.observation.copiedSize = size
            }
        } finally {
            buffer.fill(0)
        }
    }

    internal suspend fun copySingleToStaging(
        context: Context, uri: Uri, confirmChanges: suspend (StagingSummary) -> Boolean,
    ): Result<StagedSelection> {
        var receiver: Pcv3ProviderSelection? = null
        var delivered = false
        try {
            val (metadata, name) = withContext(Dispatchers.IO) {
                val source = AndroidStagingSource(context)
                source.withCancellation {
                    val entry = source.describe(uri, single = true)
                    val reason = entry.exclusion()
                    val unnamedOpenable = entry.documentId == null && reason == R.string.selection_missing_name
                    if (reason != null && !unnamedOpenable) {
                        throw copyError(context, reason, null, listOf(entry.name.orEmpty()))
                    }
                    if (entry.directory) throw IOException("Expected a file")
                    // Copying one named document needs only bounded name and
                    // stream buffers. Archive jobs admit their own working memory.
                    val nameBudget = Pcv3SafMemoryBudget(6L * GoBridge.PCV3_MAX_PATH_BYTES)
                    val name = if (unnamedOpenable) "input_file" else admittedName(nameBudget, requireNotNull(entry.name))
                    if (FormData.isSplitVolumeChunkName(name)) throw AppError.ValidationError.SplitVolumeNotSupported
                    receiver = source.beginSelection(1, true)
                    entry to name
                }
            }
            val selection = requireNotNull(receiver)
            val rename = !metadata.name.isNullOrBlank() && metadata.name != name
            val summary = StagingSummary(1, 0, if (rename) 1 else 0, 0, 0, 0,
                unknownLengths = if (metadata.size == null) 1 else 0)
            if (rename && !confirmChanges(summary.copy(changes = listOf(
                    StagingChange(R.string.selection_rename, requireNotNull(metadata.name), name),
                )))
            ) throw CancellationException("Selection declined")
            val path = FileCopyService.copySelectedInput(context, uri, name, metadata, selection).getOrThrow()
            val result = StagedSelection(SelectionKind.SINGLE_FILE, name, requireNotNull(File(path).parent),
                listOf(path), emptyList(), emptyList(), "", summary, selection)
            delivered = true
            return Result.success(result)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: LinkageError) {
            return Result.failure(Pcv3BridgeFailure("PCV3_BRIDGE_FAILURE"))
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            return Result.failure(if (failure is AppError || failure is Pcv3BridgeFailure) failure
                else localizedCopyError(context, R.string.error_copy_files_failed, failure))
        } finally {
            if (!delivered) receiver?.close()
        }
    }

    internal fun sanitizeName(name: String): String =
        File(name).name.replace('/', '_').replace('\\', '_').takeUnless { it.isEmpty() || it == ".." } ?: "_"

    private fun admittedName(memory: Pcv3SafMemoryBudget, raw: String): String {
        val bytes = raw.strictUtf8Size((PCV3_SAF_MAX_WORKING_BYTES / 6).toInt()) ?: throw resourceLimit()
        val temporary = 6L * bytes
        if (!memory.reserve(temporary)) throw resourceLimit()
        return try {
            sanitizeName(raw).also {
                if (it == "." || '\u0000' in it) throw IOException("Invalid source display name")
                if (it.strictUtf8Size(GoBridge.PCV3_MAX_PATH_BYTES) == null) throw resourceLimit()
            }
        } finally {
            memory.release(temporary)
        }
    }

    private fun uriConstructionBytes(id: String, treeCharge: Long): Long {
        // Percent encoding can expand UTF-8 threefold. Allow for UTF-16 backing,
        // builder/result copies and Parcel sizing, while the original tree stays live.
        // This is a working-memory estimate, not an exact heap/RSS measurement.
        val idBytes = id.strictUtf8Size((PCV3_SAF_MAX_WORKING_BYTES / 32).toInt()) ?: throw resourceLimit()
        val variable = 32L * idBytes + 1024
        if (treeCharge <= 0 || treeCharge > (Long.MAX_VALUE - variable) / 4) throw resourceLimit()
        return 4 * treeCharge + variable
    }

    private fun resourceLimit() = Pcv3BridgeFailure("PCV3_RESOURCE_LIMIT")
    private fun cleanupError(phase: String) = AppError.FileError.DeleteFailed(
        technicalMessage = "Could not clear staging $phase",
    )

    // The caller already owns the staging mutex.
    private suspend fun preserveUndeliveredStaging(context: Context, stage: File): AppError.FileError.DeleteFailed =
        if (FileCopyService.retireInputDirectory(context, stage)) {
            AppError.FileError.DeleteFailed(
                technicalMessage = "Preserved an unverified input workspace",
                messageResId = R.string.info_pcv3_input_workspace_preserved,
            )
        } else cleanupError("after undelivered staging")

    internal fun insufficientStorageError(context: Context, total: Long, usable: Long): AppError.FileError.InsufficientStorage {
        val required = requiredBytes(total)
        val bytesPerGiB = 1L shl 30
        // Round the requirement up and free space down. Scale only the
        // fractional GiB, so large byte counts cannot overflow.
        val requiredHundredths = (100 * (required % bytesPerGiB) + bytesPerGiB - 1) / bytesPerGiB
        val usableHundredths = 100 * (usable % bytesPerGiB) / bytesPerGiB
        val requiredGiB = required / bytesPerGiB + requiredHundredths / 100.0
        val usableGiB = usable / bytesPerGiB + usableHundredths / 100.0
        return AppError.FileError.InsufficientStorage(
            userMessage = context.getString(R.string.error_insufficient_storage, requiredGiB, usableGiB),
            technicalMessage = "required=$required usable=$usable",
            messageResId = R.string.error_insufficient_storage,
            messageArgs = listOf(requiredGiB, usableGiB),
        )
    }

    internal fun localizedCopyError(
        context: Context,
        @StringRes messageResId: Int,
        error: Throwable,
    ): AppError.FileError.CopyFailed {
        val reasonResId = failureReasonResId(error)
        val fallbackReason = context.getString(reasonResId)
        return AppError.FileError.CopyFailed(
            userMessage = context.getString(messageResId, fallbackReason),
            technicalMessage = error.message ?: error.toString(),
            messageResId = messageResId,
            messageArgs = listOf(LocalizedMessageArg(reasonResId)),
        )
    }

    private fun copyError(
        context: Context,
        @StringRes messageResId: Int,
        tech: String?,
        messageArgs: List<Any> = emptyList(),
    ) = AppError.FileError.CopyFailed(
        userMessage = if (messageArgs.isEmpty()) {
            context.getString(messageResId)
        } else {
            context.getString(messageResId, *messageArgs.toTypedArray())
        },
        technicalMessage = tech,
        messageResId = messageResId,
        messageArgs = messageArgs,
    )
}
