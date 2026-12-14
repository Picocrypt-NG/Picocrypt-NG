package io.github.picocrypt_ng.picocrypt_ng

import android.content.ContentResolver
import android.net.Uri
import android.os.CancellationSignal
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicBoolean

internal const val PCV3_SAF_DIRECTORY_MIME = DocumentsContract.Document.MIME_TYPE_DIR
internal const val PCV3_SAF_FILE_MIME = "application/octet-stream"
internal const val PCV3_SAF_FIXED_WRITE_ERROR = "Picocrypt NG archive export failed"

private const val PCV3_SAF_MAX_COMPONENT_BYTES = 255
private const val PCV3_SAF_MAX_PATH_BYTES = 4_096
private const val PCV3_SAF_MAX_DEPTH = 128
internal const val PCV3_SAF_MAX_WORKING_BYTES = 192L * 1_024 * 1_024
private const val PCV3_SAF_FIXED_WORKING_BYTES = 8L * 1_024 * 1_024
private const val PCV3_SAF_ENTRY_WORKING_BYTES = 768L
private const val PCV3_SAF_READBACK_TIMEOUT_SECONDS = 30L

data class Pcv3ArchiveEntryData(
    val name: String,
    val parentIndex: Long,
    val isDirectory: Boolean,
    val size: Long,
)

data class Pcv3ArchiveStepData(
    val kind: String,
    val nextIndex: Long,
)

/** Closed Kotlin owner around one Go SAF session. Finish and Abort remain lifecycle-only. */
interface Pcv3ArchiveSessionCapability {
    fun hostMemoryBudgetBytes(): Long
    fun entryCount(): Long
    fun entry(index: Long): Pcv3ArchiveEntryData?
    fun confirmCrashReceiptPersisted(receipt: String): Pcv3ArchiveStepData
    fun attempt(index: Long): Pcv3ArchiveStepData
    fun ackDirectory(index: Long): Pcv3ArchiveStepData
    fun writeFd(index: Long, descriptor: Long): Pcv3ArchiveStepData
    fun requiresReadback(): Boolean = false
    fun checkDestination(index: Long, descriptor: Long, observation: String): Boolean = false
    fun cancel(): Pcv3ArchiveStepData
    fun finish(): Pcv3SnapshotData
    fun abort(): Pcv3SnapshotData
}

internal class Pcv3SafManifest internal constructor(
    val entries: List<Pcv3ArchiveEntryData>,
    internal val memory: Pcv3SafMemoryBudget,
)

/** One host allowance left by the native owner; provider data cannot enlarge it. */
internal class Pcv3SafMemoryBudget(private val limit: Long) {
    private var used = 0L
    var resourceLimited = false
        private set

    fun reserve(bytes: Long): Boolean {
        if (bytes < 0 || limit <= 0 || used > limit || bytes > limit - used) {
            resourceLimited = true
            return false
        }
        used += bytes
        return true
    }

    fun release(bytes: Long) {
        check(bytes >= 0 && bytes <= used)
        used -= bytes
    }
}

/**
 * Reads the gomobile manifest exactly once into a path-free immutable value and
 * independently revalidates every bound before Android can persist a receipt.
 */
internal fun capturePcv3SafManifest(
    session: Pcv3ArchiveSessionCapability,
    memoryBudgetBytes: Long = PCV3_SAF_MAX_WORKING_BYTES,
    isCancelled: () -> Boolean = { false },
    onResourceLimit: () -> Unit = {},
): Pcv3SafManifest? = try {
    if (isCancelled() || memoryBudgetBytes !in 1..PCV3_SAF_MAX_WORKING_BYTES) return null
    val allowance = minOf(memoryBudgetBytes, session.hostMemoryBudgetBytes())
    if (allowance <= 0) {
        onResourceLimit()
        return null
    }
    val memory = Pcv3SafMemoryBudget(allowance)
    if (!memory.reserve(PCV3_SAF_FIXED_WORKING_BYTES)) {
        onResourceLimit()
        return null
    }
    val count = session.entryCount()
    if (count !in 1..Int.MAX_VALUE.toLong()) return null
    if (count > (allowance - PCV3_SAF_FIXED_WORKING_BYTES) / PCV3_SAF_ENTRY_WORKING_BYTES ||
        !memory.reserve(count * PCV3_SAF_ENTRY_WORKING_BYTES)
    ) {
        onResourceLimit()
        return null
    }

    val entries = ArrayList<Pcv3ArchiveEntryData>(count.toInt())
    val pathBytes = IntArray(count.toInt())
    val depths = IntArray(count.toInt())
    val siblings = HashSet<Pcv3SafSibling>(count.toInt())
    var totalFileBytes = 0L

    repeat(count.toInt()) { index ->
        if (isCancelled()) return null
        val entry = session.entry(index.toLong()) ?: return null
        val componentBytes = entry.name.strictUtf8Size(PCV3_SAF_MAX_COMPONENT_BYTES) ?: return null
        if (componentBytes !in 1..PCV3_SAF_MAX_COMPONENT_BYTES ||
            entry.name == "." || entry.name == ".." ||
            entry.name.any { it == '\u0000' || it == '/' || it == '\\' } ||
            entry.parentIndex < -1 || entry.parentIndex >= index ||
            entry.parentIndex == -1L && entry.name.hasWindowsDrivePrefix() ||
            entry.size < 0 || entry.isDirectory && entry.size != 0L
        ) {
            return null
        }

        val depth: Int
        val fullPathBytes: Int
        if (entry.parentIndex == -1L) {
            depth = 1
            fullPathBytes = componentBytes
        } else {
            val parentIndex = entry.parentIndex.toInt()
            if (!entries[parentIndex].isDirectory) return null
            depth = depths[parentIndex] + 1
            fullPathBytes = pathBytes[parentIndex] + 1 + componentBytes
        }
        if (depth > PCV3_SAF_MAX_DEPTH || fullPathBytes > PCV3_SAF_MAX_PATH_BYTES) return null

        if (!memory.reserve(6L * componentBytes)) {
            onResourceLimit()
            return null
        }
        if (!entry.isDirectory) {
            if (totalFileBytes > Long.MAX_VALUE - entry.size) return null
            totalFileBytes += entry.size
        }
        if (!siblings.add(Pcv3SafSibling(entry.parentIndex, entry.name))) return null

        entries += entry
        pathBytes[index] = fullPathBytes
        depths[index] = depth
    }
    if (isCancelled()) return null
    Pcv3SafManifest(Collections.unmodifiableList(entries), memory)
} catch (_: Exception) {
    null
} catch (_: LinkageError) {
    null
}

private data class Pcv3SafSibling(val parentIndex: Long, val name: String)

internal fun String.strictUtf8Size(maxBytes: Int): Int? {
    var index = 0
    var bytes = 0
    while (index < length) {
        val current = this[index]
        val width = when {
            current.isHighSurrogate() -> {
                if (index + 1 >= length || !this[index + 1].isLowSurrogate()) return null
                index += 2
                4
            }
            current.isLowSurrogate() -> return null
            else -> {
                index += 1
                when {
                    current.code <= 0x7f -> 1
                    current.code <= 0x7ff -> 2
                    else -> 3
                }
            }
        }
        if (width > maxBytes - bytes) return null
        bytes += width
    }
    return bytes
}

private fun String.hasWindowsDrivePrefix(): Boolean =
    length >= 2 && this[1] == ':' && (this[0] in 'A'..'Z' || this[0] in 'a'..'z')

internal enum class Pcv3SafPublicationResult {
    READY_TO_FINISH,
    NEEDS_ABORT,
}

internal data class Pcv3SafDocumentMetadata(
    val authority: String?,
    val queriedDocumentId: String?,
    val uriDocumentId: String?,
    val displayName: String?,
    val mimeType: String?,
)

internal interface Pcv3SafCancellation {
    fun markRequested() {}
    fun isCancelled(): Boolean
    fun cancel()
}

internal interface Pcv3SafDuplicateDescriptor {
    fun detachFd(): Int
    fun close()
}

internal interface Pcv3SafOriginalDescriptor {
    fun duplicate(): Pcv3SafDuplicateDescriptor
    fun close()
    fun closeWithError(message: String)
}

/** Direct Android boundary. It performs no retries, deletes, renames, URI logging, or persistence. */
internal interface Pcv3SafPlatform {
    fun newCancellation(): Pcv3SafCancellation
    fun normalizeTreeRoot(tree: Uri): Uri?
    fun retainedUriWorkingBytes(document: Uri): Long?
    fun documentIdentity(document: Uri): Pcv3SafDocumentIdentity?
    fun createDocument(parent: Uri, mimeType: String, displayName: String): Uri?
    fun queryDocument(document: Uri, cancellation: Pcv3SafCancellation): Pcv3SafDocumentMetadata?
    fun openDocument(
        document: Uri,
        mode: String,
        cancellation: Pcv3SafCancellation,
    ): Pcv3SafOriginalDescriptor?
}

/** Provider-facing least authority: no receipt, cancellation, or terminal session methods. */
internal interface Pcv3SafEntrySession {
    fun attempt(index: Long): Pcv3ArchiveStepData
    fun ackDirectory(index: Long): Pcv3ArchiveStepData
    fun writeFd(index: Long, descriptor: Long): Pcv3ArchiveStepData
    fun requiresReadback(): Boolean = false
    fun checkDestination(index: Long, descriptor: Long, observation: String): Boolean = false
}

/**
 * Executes provider entry effects only. The lifecycle owner must confirm the
 * durable crash receipt before invoking this class and retains Finish/Abort.
 */
internal interface Pcv3SafPublisher {
    fun newCancellation(): Pcv3SafCancellation
    fun publish(
        root: Uri,
        manifest: Pcv3SafManifest,
        session: Pcv3SafEntrySession,
        cancellation: Pcv3SafCancellation,
    ): Pcv3SafPublicationResult
}

internal class Pcv3SafArchiveProvider(
    private val platform: Pcv3SafPlatform,
) : Pcv3SafPublisher {
    companion object {
        // A provider can ignore cancellation. Limit detached readback preparation
        // to one worker for the whole process, including any late close.
        internal val readbackSlot = Semaphore(1)
        private val readbackWorker = Executors.newSingleThreadExecutor { task ->
            Thread(task, "picocrypt-saf-readback").apply { isDaemon = true }
        }
        private val readbackCancellationWorker = Executors.newSingleThreadExecutor { task ->
            Thread(task, "picocrypt-saf-readback-cancel").apply { isDaemon = true }
        }
    }

    private data class DestinationCheck(
        val observation: String,
        val descriptor: Pcv3SafDuplicateDescriptor? = null,
    )

    override fun newCancellation(): Pcv3SafCancellation = platform.newCancellation()

    override fun publish(
        root: Uri,
        manifest: Pcv3SafManifest,
        session: Pcv3SafEntrySession,
        cancellation: Pcv3SafCancellation,
    ): Pcv3SafPublicationResult {
        if (cancellation.isCancelled()) return Pcv3SafPublicationResult.NEEDS_ABORT
        val treeUriCharge = uriCharge(root) ?: return Pcv3SafPublicationResult.NEEDS_ABORT
        if (!manifest.memory.reserve(treeUriCharge)) return Pcv3SafPublicationResult.NEEDS_ABORT
        val normalizedRoot = platformCall { platform.normalizeTreeRoot(root) }
            ?: return Pcv3SafPublicationResult.NEEDS_ABORT
        if (normalizedRoot !== root) {
            val rootUriCharge = uriCharge(normalizedRoot) ?: return Pcv3SafPublicationResult.NEEDS_ABORT
            if (!manifest.memory.reserve(rootUriCharge)) return Pcv3SafPublicationResult.NEEDS_ABORT
        }
        val rootIdentity = platformCall { platform.documentIdentity(normalizedRoot) }
            ?: return Pcv3SafPublicationResult.NEEDS_ABORT
        if (!reserveIdentity(manifest.memory, rootIdentity)) return Pcv3SafPublicationResult.NEEDS_ABORT
        val rootAuthority = rootIdentity.authority
        val readback = safStep { session.requiresReadback() } ?: return Pcv3SafPublicationResult.NEEDS_ABORT

        val documents = arrayOfNulls<Uri>(manifest.entries.size)
        val writtenIdentities = if (readback) arrayOfNulls<Pcv3SafDocumentIdentity>(manifest.entries.size) else null
        val identities = HashSet<Pcv3SafDocumentIdentity>(manifest.entries.size + 1).apply {
            add(rootIdentity)
        }
        manifest.entries.forEachIndexed { index, entry ->
            if (cancellation.isCancelled()) return Pcv3SafPublicationResult.NEEDS_ABORT
            val attempted = safStep { session.attempt(index.toLong()) }
            if (attempted?.kind != "attempted" || attempted.nextIndex != index.toLong()) {
                return Pcv3SafPublicationResult.NEEDS_ABORT
            }
            if (cancellation.isCancelled()) return Pcv3SafPublicationResult.NEEDS_ABORT

            val parent = if (entry.parentIndex == -1L) {
                normalizedRoot
            } else {
                documents[entry.parentIndex.toInt()]
                    ?: return Pcv3SafPublicationResult.NEEDS_ABORT
            }
            val expectedMime = if (entry.isDirectory) PCV3_SAF_DIRECTORY_MIME else PCV3_SAF_FILE_MIME
            val created = platformCall {
                platform.createDocument(parent, expectedMime, entry.name)
            } ?: return Pcv3SafPublicationResult.NEEDS_ABORT
            if (cancellation.isCancelled()) return Pcv3SafPublicationResult.NEEDS_ABORT

            val uriCharge = uriCharge(created) ?: return Pcv3SafPublicationResult.NEEDS_ABORT
            if (!manifest.memory.reserve(uriCharge)) return Pcv3SafPublicationResult.NEEDS_ABORT
            val createdIdentity = platformCall { platform.documentIdentity(created) }
                ?.takeIf { it.authority == rootAuthority }
                ?: return Pcv3SafPublicationResult.NEEDS_ABORT
            if (!reserveIdentity(manifest.memory, createdIdentity)) return Pcv3SafPublicationResult.NEEDS_ABORT
            if (!identities.add(createdIdentity)) return Pcv3SafPublicationResult.NEEDS_ABORT

            val metadata = platformCall { platform.queryDocument(created, cancellation) }
                ?: return Pcv3SafPublicationResult.NEEDS_ABORT
            if (!metadata.isExactMetadata(
                expectedIdentity = createdIdentity,
                expectedName = entry.name,
                expectedMime = expectedMime,
                directory = entry.isDirectory,
            )) return Pcv3SafPublicationResult.NEEDS_ABORT
            if (entry.isDirectory || readback) documents[index] = created
            writtenIdentities?.set(index, createdIdentity)
            if (cancellation.isCancelled()) return Pcv3SafPublicationResult.NEEDS_ABORT

            if (entry.isDirectory) {
                val acknowledged = safStep { session.ackDirectory(index.toLong()) }
                if (acknowledged?.kind != "ready" || acknowledged.nextIndex != index.toLong() + 1L) {
                    return Pcv3SafPublicationResult.NEEDS_ABORT
                }
            } else {
                if (publishFile(created, index, session, cancellation, readback) != Pcv3SafPublicationResult.READY_TO_FINISH) {
                    return Pcv3SafPublicationResult.NEEDS_ABORT
                }
                if (!readback) manifest.memory.release(uriCharge)
            }
        }
        if (writtenIdentities != null) {
            if (safStep { session.checkDestination(-1, -1, "writes-closed") } != true) {
                return Pcv3SafPublicationResult.NEEDS_ABORT
            }
            manifest.entries.forEachIndexed { index, entry ->
                if (cancellation.isCancelled()) return Pcv3SafPublicationResult.NEEDS_ABORT
                val document = documents[index] ?: return Pcv3SafPublicationResult.NEEDS_ABORT
                val expected = writtenIdentities[index] ?: return Pcv3SafPublicationResult.NEEDS_ABORT
                if (!checkDestination(document, expected, entry, index.toLong(), session, cancellation)) {
                    return Pcv3SafPublicationResult.NEEDS_ABORT
                }
            }
        }
        return Pcv3SafPublicationResult.READY_TO_FINISH
    }

    private fun checkDestination(
        document: Uri,
        identity: Pcv3SafDocumentIdentity,
        entry: Pcv3ArchiveEntryData,
        index: Long,
        session: Pcv3SafEntrySession,
        cancellation: Pcv3SafCancellation,
    ): Boolean {
        val preparationCancellation = platform.newCancellation()
        val mismatchObserved = AtomicBoolean(false)
        val prepared = awaitDestinationCheck(cancellation, preparationCancellation) {
            prepareDestinationCheck(document, identity, entry, preparationCancellation, mismatchObserved)
        }
        if (cancellation.isCancelled()) {
            prepared?.descriptor.closeQuietly()
            if (mismatchObserved.get()) {
                safStep { session.checkDestination(index, -1, "mismatch") }
            }
            return false
        }
        val duplicate = prepared?.descriptor
        if (duplicate == null) {
            val observation = prepared?.observation ?: if (mismatchObserved.get()) "mismatch" else "unavailable"
            return safStep { session.checkDestination(index, -1, observation) } == true
        }
        val fd = platformCall { duplicate.detachFd() }
        if (fd == null) {
            duplicate.closeQuietly()
            return safStep { session.checkDestination(index, -1, "unavailable") } == true
        }
        return safStep { session.checkDestination(index, fd.toLong(), "read") } == true
    }

    private fun awaitDestinationCheck(
        cancellation: Pcv3SafCancellation,
        preparationCancellation: Pcv3SafCancellation,
        prepare: () -> DestinationCheck,
    ): DestinationCheck? {
        if (cancellation.isCancelled() || !readbackSlot.tryAcquire()) return null
        val result = CompletableFuture<DestinationCheck>()
        val cancellationSettled = CompletableFuture<Unit>()
        readbackWorker.execute {
            var transferred = false
            try {
                val prepared = platformCall(prepare) ?: DestinationCheck("unavailable")
                synchronized(result) {
                    if (!result.isCancelled) {
                        // The caller can immediately check the next member.
                        readbackSlot.release()
                        transferred = true
                        result.complete(prepared)
                    }
                }
                if (!transferred) prepared.descriptor.closeQuietly()
            } finally {
                if (!transferred) {
                    result.cancel(false)
                    // Bound both provider calls even when either ignores cancellation.
                    cancellationSettled.thenRun { readbackSlot.release() }
                }
            }
        }

        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(PCV3_SAF_READBACK_TIMEOUT_SECONDS)
        try {
            while (!cancellation.isCancelled() && System.nanoTime() < deadline) {
                try {
                    val prepared = result.get(50, TimeUnit.MILLISECONDS)
                    return prepared
                } catch (_: TimeoutException) {
                    // Report local cancellation even if the provider is still in Binder.
                } catch (_: java.util.concurrent.CancellationException) {
                    break
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
        }
        val cancelledPreparation = synchronized(result) { result.cancel(false) }
        if (cancelledPreparation) {
            readbackCancellationWorker.execute {
                try {
                    platformCall { preparationCancellation.cancel() }
                } finally {
                    cancellationSettled.complete(Unit)
                }
            }
        } else {
            result.getNow(null)?.descriptor.closeQuietly()
        }
        return null
    }

    private fun prepareDestinationCheck(
        document: Uri,
        identity: Pcv3SafDocumentIdentity,
        entry: Pcv3ArchiveEntryData,
        cancellation: Pcv3SafCancellation,
        mismatchObserved: AtomicBoolean,
    ): DestinationCheck {
        fun observation(): String? {
            val metadata = platformCall { platform.queryDocument(document, cancellation) } ?: return "unavailable"
            val mime = if (entry.isDirectory) PCV3_SAF_DIRECTORY_MIME else PCV3_SAF_FILE_MIME
            if (metadata.isExactMetadata(identity, entry.name, mime, entry.isDirectory)) return null
            // Report the observation before any provider close can stall.
            mismatchObserved.set(true)
            return "mismatch"
        }
        val before = observation()
        if (before != null || entry.isDirectory) {
            return DestinationCheck(before ?: "directory")
        }
        val original = platformCall { platform.openDocument(document, "r", cancellation) }
            ?: return DestinationCheck("unavailable")
        val prepared = try {
            val afterOpen = observation()
            if (afterOpen != null) DestinationCheck(afterOpen)
            else platformCall { original.duplicate() }?.let { DestinationCheck("read", it) }
                ?: DestinationCheck("unavailable")
        } catch (failure: Throwable) {
            platformCall { original.close() }
            throw failure
        }
        if (platformCall { original.close() } == null) {
            prepared.descriptor.closeQuietly()
            return if (prepared.observation == "mismatch") prepared else DestinationCheck("unavailable")
        }
        return prepared
    }

    private fun uriCharge(document: Uri): Long? {
        val bytes = platformCall { platform.retainedUriWorkingBytes(document) } ?: return null
        if (bytes <= 0) return null
        return bytes
    }

    private fun reserveIdentity(memory: Pcv3SafMemoryBudget, identity: Pcv3SafDocumentIdentity): Boolean {
        val authority = identity.authority.strictUtf8Size(PCV3_SAF_MAX_WORKING_BYTES.toInt() / 4) ?: return false
        val id = identity.documentId.strictUtf8Size(PCV3_SAF_MAX_WORKING_BYTES.toInt() / 4) ?: return false
        return memory.reserve(4L * (authority.toLong() + id))
    }

    private fun publishFile(
        document: Uri,
        index: Int,
        session: Pcv3SafEntrySession,
        cancellation: Pcv3SafCancellation,
        readback: Boolean,
    ): Pcv3SafPublicationResult {
        val original = platformCall {
            platform.openDocument(document, "w", cancellation)
        } ?: return Pcv3SafPublicationResult.NEEDS_ABORT
        if (cancellation.isCancelled()) {
            original.closeWithFixedError()
            return Pcv3SafPublicationResult.NEEDS_ABORT
        }

        var duplicate: Pcv3SafDuplicateDescriptor? = null
        var detached = false
        var originalSettled = false
        return try {
            duplicate = original.duplicate()
            if (cancellation.isCancelled()) {
                duplicate.closeQuietly()
                originalSettled = true
                original.closeWithError(PCV3_SAF_FIXED_WRITE_ERROR)
                return Pcv3SafPublicationResult.NEEDS_ABORT
            }
            val rawDescriptor = duplicate.detachFd()
            detached = true
            val written = session.writeFd(index.toLong(), rawDescriptor.toLong())
            if (written.kind == "ready" && written.nextIndex == index.toLong() + 1L &&
                !cancellation.isCancelled()
            ) {
                originalSettled = true
                original.close()
                if (!readback || session.checkDestination(index.toLong(), -1, "write-closed")) {
                    Pcv3SafPublicationResult.READY_TO_FINISH
                } else Pcv3SafPublicationResult.NEEDS_ABORT
            } else {
                originalSettled = true
                original.closeWithError(PCV3_SAF_FIXED_WRITE_ERROR)
                Pcv3SafPublicationResult.NEEDS_ABORT
            }
        } catch (_: Exception) {
            if (!detached) duplicate.closeQuietly()
            if (!originalSettled) original.closeWithFixedError()
            Pcv3SafPublicationResult.NEEDS_ABORT
        } catch (_: LinkageError) {
            if (!detached) duplicate.closeQuietly()
            if (!originalSettled) original.closeWithFixedError()
            Pcv3SafPublicationResult.NEEDS_ABORT
        }
    }
}

internal data class Pcv3SafDocumentIdentity(val authority: String, val documentId: String)

private fun Pcv3SafDocumentMetadata.isExactMetadata(
    expectedIdentity: Pcv3SafDocumentIdentity,
    expectedName: String,
    expectedMime: String,
    directory: Boolean,
): Boolean = authority == expectedIdentity.authority &&
    queriedDocumentId == expectedIdentity.documentId &&
    displayName == expectedName &&
    if (directory) {
        mimeType == expectedMime
    } else {
        !mimeType.isNullOrBlank() && mimeType != PCV3_SAF_DIRECTORY_MIME
    }

private inline fun <T> safStep(call: () -> T): T? = try {
    call()
} catch (_: Exception) {
    null
} catch (_: LinkageError) {
    null
}

private inline fun <T> platformCall(call: () -> T): T? = try {
    call()
} catch (_: Exception) {
    null
} catch (_: LinkageError) {
    null
}

private fun Pcv3SafDuplicateDescriptor?.closeQuietly() {
    try {
        this?.close()
    } catch (_: Exception) {
        // The descriptor remains publication-uncertain; no second effect is attempted.
    } catch (_: LinkageError) {
        // The descriptor remains publication-uncertain; no second effect is attempted.
    }
}

private fun Pcv3SafOriginalDescriptor.closeWithFixedError() {
    try {
        closeWithError(PCV3_SAF_FIXED_WRITE_ERROR)
    } catch (_: Exception) {
        // Closing is already uncertain and must remain a terminal Abort.
    } catch (_: LinkageError) {
        // Closing is already uncertain and must remain a terminal Abort.
    }
}

internal class AndroidPcv3SafPlatform(
    private val resolver: ContentResolver,
) : Pcv3SafPlatform {
    override fun newCancellation(): Pcv3SafCancellation = AndroidPcv3SafCancellation()

    override fun normalizeTreeRoot(tree: Uri): Uri? =
        DocumentsContract.buildDocumentUriUsingTree(tree, DocumentsContract.getTreeDocumentId(tree))

    // Framework/provider responses and this measurement allocate before admission.
    // Account serialized backing, an encoded-path copy and the string/list cache
    // that getDocumentId or normalizeTreeRoot may materialize for every segment.
    // Counting separators does not allocate pathSegments. No application URI string
    // conversion/logging/persistence; framework writeToParcel may build a string.
    override fun retainedUriWorkingBytes(document: Uri): Long? {
        val parcel = Parcel.obtain()
        return try {
            document.writeToParcel(parcel, 0)
            val serialized = parcel.dataSize().toLong()
            if (serialized <= 0) return null
            val encodedPath = document.encodedPath
            var components = if (encodedPath.isNullOrEmpty()) 0L else 1L
            encodedPath?.forEach { if (it == '/') components++ }
            Math.addExact(
                Math.multiplyExact(serialized, 4L),
                Math.addExact(
                    Math.multiplyExact(components, 64L),
                    Math.multiplyExact(encodedPath?.length?.toLong() ?: 0L, 2L),
                ),
            )
        } finally {
            parcel.recycle()
        }
    }

    override fun documentIdentity(document: Uri): Pcv3SafDocumentIdentity? {
        val authority = document.authority?.takeIf { it.isNotBlank() } ?: return null
        val documentId = DocumentsContract.getDocumentId(document).takeIf { it.isNotBlank() } ?: return null
        return Pcv3SafDocumentIdentity(authority, documentId)
    }

    override fun createDocument(parent: Uri, mimeType: String, displayName: String): Uri? =
        DocumentsContract.createDocument(resolver, parent, mimeType, displayName)

    override fun queryDocument(
        document: Uri,
        cancellation: Pcv3SafCancellation,
    ): Pcv3SafDocumentMetadata? {
        val androidCancellation = cancellation as? AndroidPcv3SafCancellation ?: return null
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
        )
        val cursor = resolver.query(
            document,
            projection,
            null,
            null,
            null,
            androidCancellation.signal,
        ) ?: return null
        return cursor.use {
            if (!it.moveToFirst()) return@use null
            val idColumn = it.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            val nameColumn = it.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
            val mimeColumn = it.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
            if (idColumn < 0 || nameColumn < 0 || mimeColumn < 0) return@use null
            val queriedId = it.getString(idColumn)
            val displayName = it.getString(nameColumn)
            val mimeType = it.getString(mimeColumn)
            if (it.moveToNext()) return@use null
            Pcv3SafDocumentMetadata(
                authority = document.authority,
                queriedDocumentId = queriedId,
                uriDocumentId = null,
                displayName = displayName,
                mimeType = mimeType,
            )
        }
    }

    override fun openDocument(
        document: Uri,
        mode: String,
        cancellation: Pcv3SafCancellation,
    ): Pcv3SafOriginalDescriptor? {
        val androidCancellation = cancellation as? AndroidPcv3SafCancellation ?: return null
        return resolver.openFileDescriptor(document, mode, androidCancellation.signal)
            ?.let(::AndroidPcv3SafOriginalDescriptor)
    }
}

internal class AndroidPcv3SafCancellation : Pcv3SafCancellation {
    val signal = CancellationSignal()
    private val cancelled = AtomicBoolean(false)

    override fun isCancelled(): Boolean = cancelled.get()

    override fun markRequested() {
        cancelled.set(true)
    }

    override fun cancel() {
        markRequested()
        signal.cancel()
    }
}

private class AndroidPcv3SafOriginalDescriptor(
    private val descriptor: ParcelFileDescriptor,
) : Pcv3SafOriginalDescriptor {
    override fun duplicate(): Pcv3SafDuplicateDescriptor =
        AndroidPcv3SafDuplicateDescriptor(ParcelFileDescriptor.dup(descriptor.fileDescriptor))

    override fun close() = descriptor.close()

    override fun closeWithError(message: String) = descriptor.closeWithError(message)
}

private class AndroidPcv3SafDuplicateDescriptor(
    private val descriptor: ParcelFileDescriptor,
) : Pcv3SafDuplicateDescriptor {
    override fun detachFd(): Int = descriptor.detachFd()

    override fun close() = descriptor.close()
}
