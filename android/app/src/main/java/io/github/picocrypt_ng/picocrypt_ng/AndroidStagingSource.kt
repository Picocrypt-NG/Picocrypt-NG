package io.github.picocrypt_ng.picocrypt_ng

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import java.io.IOException
import java.io.FilterInputStream
import java.io.InputStream
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import mobile.Mobile

internal data class StagingSourceEntry(
    val documentId: String?,
    val name: String?,
    val directory: Boolean,
    val virtual: Boolean,
    val size: Long?,
    val regular: Boolean = true,
    val modifiedMillis: Long? = null,
    val mimeType: String? = null,
) {
    fun matchesAfterCopy(latest: StagingSourceEntry, copiedSize: Long?): Boolean =
        latest == this || copiedSize != null && size == null && latest.size == copiedSize && latest.copy(size = null) == this
}

private interface StagingAsset {
    val assetLength: Long?
}

internal fun InputStream.expectedLength(declaredSize: Long?): Long? {
    val length = (this as? StagingAsset)?.assetLength
    if (declaredSize != null && (declaredSize < 0 || length != null && declaredSize != length)) {
        throw IOException("Conflicting provider sizes")
    }
    return length ?: declaredSize
}

/** Consume a single logical asset through EOF, including any late provider error. */
internal suspend fun AndroidStagingSource.copyDocument(
    context: Context, uri: Uri, target: File, buffer: ByteArray, declaredSize: Long?,
    remaining: Long, receiver: Pcv3ProviderSelection?, row: Long, copiedBefore: Long = 0,
): Long {
    val input = open(uri)
    var actual = 0L
    try {
        val expected = input.expectedLength(declaredSize)
        FileOutputStream(target).use { output ->
            while (true) {
                currentCoroutineContext().ensureActive()
                val count = input.read(buffer)
                currentCoroutineContext().ensureActive()
                if (count == -1) break
                if (count <= 0 || count > buffer.size) throw IOException("Invalid source read progress")
                if (expected != null && count > expected - actual) throw IOException("Source exceeds declared size")
                val usable = context.filesDir.usableSpace
                if (count > remaining - actual || usable < StagingService.SPACE_MARGIN_BYTES ||
                    count > usable - StagingService.SPACE_MARGIN_BYTES
                ) {
                    val copied = copiedBefore + actual
                    val minimum = copied + minOf(count.toLong(), Long.MAX_VALUE - copied)
                    throw StagingService.insufficientStorageError(context, minimum, usable)
                }
                output.write(buffer, 0, count)
                receiver?.write(row, buffer, count)
                actual += count
            }
            if (expected != null && actual != expected) throw IOException("Source ended before declared size")
        }
    } finally {
        close(input)
    }
    currentCoroutineContext().ensureActive()
    return actual
}

/** Android IPC boundary; cursors are consumed one row at a time and always closed. */
internal class AndroidStagingSource(private val context: Context) {
    private val resolver = context.contentResolver
    private val signal by lazy { CancellationSignal() }
    private class ActiveSource(val descriptor: AssetFileDescriptor) {
        @Volatile var input: InputStream? = null
        private val closed = AtomicBoolean()

        @Synchronized fun close() {
            if (!closed.compareAndSet(false, true)) return
            try { input?.close() } finally { descriptor.close() }
        }
    }

    private val activeSource = AtomicReference<ActiveSource?>()
    private val uriSizer = AndroidPcv3SafPlatform(resolver)

    fun observation(): Pcv3AndroidResourceObservation? = Pcv3AndroidResourceObservationReader(context).read()
    fun beginSelection(rows: Int, single: Boolean) = Pcv3ProviderSelection(rows, single)
    fun supportsDirectArchive(tree: Uri): Boolean {
        val authority = tree.authority ?: return false
        return authority == "com.android.externalstorage.documents" &&
            context.packageManager.resolveContentProvider(authority, PackageManager.MATCH_SYSTEM_ONLY) != null
    }

    fun uriWorkingBytes(uri: Uri): Long? = uriSizer.retainedUriWorkingBytes(uri)
    fun treeDocumentId(tree: Uri): String = DocumentsContract.getTreeDocumentId(tree)
    fun documentUri(tree: Uri, documentId: String): Uri = DocumentsContract.buildDocumentUriUsingTree(tree, documentId)

    fun displayName(uri: Uri): String? {
        val cursor = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null, signal)
            ?: return null
        return cursor.use {
            signal.throwIfCanceled()
            if (!it.moveToFirst()) return@use null
            val name = it.optionalString(OpenableColumns.DISPLAY_NAME)
                ?.takeIf { value -> value.length <= 255 && value.isNotBlank() }
            if (it.moveToNext()) return@use null
            signal.throwIfCanceled()
            name
        }
    }

    // A keyfile is consumed once. It must not be adopted if the provider
    // reports a partial document or a size inconsistent with the copied bytes.
    fun keyfileMetadata(uri: Uri): StagingSourceEntry {
        if (DocumentsContract.isDocumentUri(context, uri)) {
            val entry = describe(uri, single = true)
            if (entry.directory || entry.virtual || !entry.regular) throw IOException("Expected a keyfile")
            return entry
        }
        // GetContent also accepts unnamed, non-document streams. The display
        // name is optional and is never used to identify the staged copy.
        val cursor = try {
            resolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null, signal)
        } catch (_: IllegalArgumentException) {
            // Some providers do not implement this optional query.
            null
        }
        val size = cursor?.use {
            signal.throwIfCanceled()
            val length = if (it.moveToFirst()) it.optionalSize() else null
            if (it.moveToNext()) throw IOException("Ambiguous keyfile metadata")
            it.requireComplete()
            length
        }
        signal.throwIfCanceled()
        return StagingSourceEntry(null, null, false, false, size)
    }

    private val projection = arrayOf(
        DocumentsContract.Document.COLUMN_DOCUMENT_ID,
        DocumentsContract.Document.COLUMN_DISPLAY_NAME,
        DocumentsContract.Document.COLUMN_MIME_TYPE,
        DocumentsContract.Document.COLUMN_FLAGS,
        DocumentsContract.Document.COLUMN_SIZE,
        DocumentsContract.Document.COLUMN_LAST_MODIFIED,
    )

    fun describe(uri: Uri, includeSize: Boolean = true, single: Boolean = false): StagingSourceEntry {
        val document = DocumentsContract.isDocumentUri(context, uri)
        val opaque = if (single && !document) StagingSourceEntry(null, null, false, false, null) else null
        val projection = if (document) projection else arrayOf(
            OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE, DocumentsContract.Document.COLUMN_LAST_MODIFIED,
        )
        val cursor = try {
            resolver.query(uri, projection, null, null, null, signal)
        } catch (failure: IllegalArgumentException) {
            if (document) throw failure
            // Some openable providers accept only the standard name/size columns.
            signal.throwIfCanceled()
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null, signal)
        }
        if (cursor == null) {
            signal.throwIfCanceled()
            return opaque ?: throw IOException("Source metadata unavailable")
        }
        return cursor.use {
            signal.throwIfCanceled()
            if (!it.moveToFirst()) {
                it.requireComplete()
                return@use opaque ?: throw IOException("Source metadata missing")
            }
            val entry = it.sourceEntry(includeSize, requireMime = document && !single)
            if (document && entry.documentId != DocumentsContract.getDocumentId(uri)) throw IOException("Document identity changed")
            if (it.moveToNext()) throw IOException("Ambiguous source metadata")
            it.requireComplete()
            entry
        }
    }

    // Older Android versions cannot require this flag, but a provider which
    // explicitly sets the same bit must never be treated as complete.
    @SuppressLint("InlinedApi")
    private fun Cursor.sourceEntry(includeSize: Boolean, requireMime: Boolean = true): StagingSourceEntry {
        val flagsColumn = getColumnIndex(DocumentsContract.Document.COLUMN_FLAGS)
        val flags = if (flagsColumn >= 0 && !isNull(flagsColumn)) getLong(flagsColumn) else 0L
        if (flags and DocumentsContract.Document.FLAG_PARTIAL.toLong() != 0L) throw IOException("Incomplete source document")
        val virtual = flags and DocumentsContract.Document.FLAG_VIRTUAL_DOCUMENT.toLong() != 0L
        val mime = optionalString(DocumentsContract.Document.COLUMN_MIME_TYPE)
        val regular = !requireMime || !mime.isNullOrBlank()
        val directory = mime == DocumentsContract.Document.MIME_TYPE_DIR
        val name = optionalString(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
        val file = !directory && !virtual && regular && (!requireMime || !name.isNullOrBlank())
        return StagingSourceEntry(
            optionalString(DocumentsContract.Document.COLUMN_DOCUMENT_ID), name, directory, virtual,
            if (file && includeSize) optionalSize() else null,
            regular, modifiedMillis(), mime,
        )
    }

    private fun Cursor.requireComplete() {
        signal.throwIfCanceled()
        if (extras.getBoolean(DocumentsContract.EXTRA_LOADING) || extras.getString(DocumentsContract.EXTRA_ERROR) != null) {
            throw IOException("Incomplete source metadata")
        }
    }

    fun forEachChild(tree: Uri, documentId: String, visit: (StagingSourceEntry) -> Unit) {
        val children = DocumentsContract.buildChildDocumentsUriUsingTree(tree, documentId)
        val cursor = resolver.query(children, projection, null, null, null, signal)
            ?: throw IOException("Folder metadata unavailable")
        cursor.use {
            val idColumn = it.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
            if (idColumn < 0) throw IOException("Document identity unavailable")
            while (it.moveToNext()) {
                signal.throwIfCanceled()
                val entry = it.sourceEntry(true)
                if (entry.documentId.isNullOrEmpty()) throw IOException("Document identity missing")
                visit(entry)
            }
            // A cloud provider may return cached rows while it loads the rest.
            // The number of missing rows is unknown, so there is no plan to approve.
            it.requireComplete()
        }
    }

    fun detachRegular(uri: Uri, size: Long): Long {
        val descriptor = resolver.openFileDescriptor(uri, "r", signal)
            ?: throw IOException("Source descriptor unavailable")
        return descriptor.use {
            signal.throwIfCanceled()
            val info = Os.fstat(it.fileDescriptor)
            if (it.fd <= 0 || !OsConstants.S_ISREG(info.st_mode) || info.st_size != size) {
                throw IOException("Source descriptor changed")
            }
            it.detachFd().toLong()
        }
    }

    fun open(uri: Uri): InputStream {
        val descriptor = resolver.openAssetFileDescriptor(uri, "r", signal)
            ?: throw IOException("Source stream unavailable")
        val owner = ActiveSource(descriptor)
        if (!activeSource.compareAndSet(null, owner)) {
            owner.close()
            throw IOException("Source stream already active")
        }
        try {
            signal.throwIfCanceled()
            val mode = Os.fstat(descriptor.fileDescriptor).st_mode
            val nonblocking = OsConstants.S_ISFIFO(mode) || OsConstants.S_ISSOCK(mode)
            if (nonblocking) {
                // Keep the borrowed number alive across the native call. Closing
                // concurrently could recycle it into an unrelated descriptor.
                synchronized(owner) {
                    Mobile.setInputNonblocking(descriptor.parcelFileDescriptor.fd.toLong())
                }
            }
            // Framework bounded pipe streams skip offsets in their constructor.
            // Keep that work in the cancellation-aware reader owned above.
            val stream = if (nonblocking) ParcelFileDescriptor.AutoCloseInputStream(descriptor.parcelFileDescriptor)
                else descriptor.createInputStream()
            owner.input = stream
            val readiness = arrayOf(StructPollfd().apply {
                fd = descriptor.fileDescriptor
                events = OsConstants.POLLIN.toShort()
            })
            val input = object : FilterInputStream(stream), StagingAsset {
                override val assetLength = descriptor.declaredLength.takeUnless { it == AssetFileDescriptor.UNKNOWN_LENGTH }
                    ?.also { if (it < 0) throw IOException("Invalid asset length") }
                private var offsetRemaining = if (nonblocking) descriptor.startOffset else 0L
                private var remaining = descriptor.declaredLength

                private fun readReady(buffer: ByteArray, offset: Int, length: Int): Int {
                    while (true) {
                        signal.throwIfCanceled()
                        if (Os.poll(readiness, 100) == 0) continue
                        signal.throwIfCanceled()
                        val count = stream.read(buffer, offset, length)
                        // Android's IoBridge maps EAGAIN on an empty nonblocking
                        // pipe to zero. Another reader may consume ready bytes.
                        if (!nonblocking || count != 0) return count
                    }
                }

                private fun skipOffset() {
                    if (offsetRemaining == 0L) return
                    val scratch = ByteArray(minOf(offsetRemaining, 8192L).toInt())
                    try {
                        while (offsetRemaining > 0) {
                            val count = readReady(scratch, 0, minOf(offsetRemaining, scratch.size.toLong()).toInt())
                            if (count == -1) throw IOException("Source ended before asset offset")
                            offsetRemaining -= count
                        }
                    } finally {
                        scratch.fill(0)
                    }
                }

                override fun read(): Int {
                    val single = ByteArray(1)
                    try {
                        return if (read(single, 0, 1) == -1) -1 else single[0].toInt() and 0xff
                    } finally {
                        single.fill(0)
                    }
                }

                override fun read(buffer: ByteArray): Int = read(buffer, 0, buffer.size)

                override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
                    if (offset < 0 || length < 0 || offset > buffer.size - length) throw IndexOutOfBoundsException()
                    if (length == 0) return 0
                    // A bounded asset's EOF is local, even while its pipe writer
                    // remains open and there is no descriptor readiness event.
                    if (remaining == 0L) {
                        synchronized(owner) {
                            signal.throwIfCanceled()
                            try {
                                descriptor.parcelFileDescriptor.checkError()
                            } catch (_: IOException) {
                                throw IOException("Provider reported an unsuccessful transfer")
                            }
                        }
                        return -1
                    }
                    skipOffset()
                    val limit = if (remaining < 0) length else minOf(remaining, length.toLong()).toInt()
                    val count = readReady(buffer, offset, limit)
                    if (count < 0 && remaining > 0) throw IOException("Source ended before asset boundary")
                    if (count > 0 && remaining >= 0) remaining -= count
                    return count
                }
            }
            owner.input = input
            signal.throwIfCanceled()
            return input
        } catch (failure: Throwable) {
            activeSource.compareAndSet(owner, null)
            runCatching { owner.close() }.exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
    }

    fun close(input: InputStream) {
        val owner = activeSource.get()
        if (owner != null && owner.input === input && activeSource.compareAndSet(owner, null)) owner.close()
        else input.close()
    }

    fun cancel() {
        // The descriptor owner exists before stream construction or offset skip.
        // Close first, even if cooperative provider cancellation later stalls.
        try { activeSource.get()?.close() } catch (_: Exception) { }
        try { signal.cancel() } catch (_: Exception) { }
    }

    private fun Cursor.optionalString(column: String): String? {
        val index = getColumnIndex(column)
        return if (index >= 0 && !isNull(index)) getString(index) else null
    }

    private fun Cursor.optionalSize(): Long? {
        val index = getColumnIndex(OpenableColumns.SIZE)
        if (index < 0 || isNull(index)) return null
        return getLong(index).also { if (it < 0) throw IOException("Invalid source size") }
    }

    private fun Cursor.modifiedMillis(): Long? {
        val index = getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)
        if (index < 0 || isNull(index)) return null
        // The archive registry represents UTC years 1 through 9999.
        return getLong(index).takeIf { it in -62_135_596_800_000L until 253_402_300_800_000L }
    }
}

/** Keep cancellation ownership alive until provider work and descriptor cleanup settle. */
internal suspend fun <T> AndroidStagingSource.withCancellation(block: suspend () -> T): T = coroutineScope {
    val watcher = launch(start = CoroutineStart.UNDISPATCHED) {
        try {
            awaitCancellation()
        } finally {
            this@withCancellation.cancel()
        }
    }
    try {
        currentCoroutineContext().ensureActive()
        block()
    } finally {
        withContext(NonCancellable) { watcher.cancelAndJoin() }
    }
}

internal suspend fun readKeyfileDisplayName(context: Context, uri: Uri): String? = withContext(Dispatchers.IO) {
    val source = AndroidStagingSource(context)
    source.withCancellation {
        try {
            source.displayName(uri)
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            null
        }
    }
}
