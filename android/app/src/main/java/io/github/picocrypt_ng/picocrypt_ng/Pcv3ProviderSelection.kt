package io.github.picocrypt_ng.picocrypt_ng

import android.os.Build
import mobile.Mobile
import mobile.PCV3ProviderArchiveSource
import mobile.PCV3Selection
import mobile.PCV3StagedCopies
import mobile.PCV3StartResult
import java.util.concurrent.atomic.AtomicLong

/** An opaque, one-shot first-read owner. Never put this in saved state, JSON or a receipt. */
internal class Pcv3ProviderSelection(rows: Int, single: Boolean) : AutoCloseable {
    private companion object {
        val revisions = AtomicLong()
    }

    private val revision = revisions.incrementAndGet()
    private val native: PCV3Selection = Mobile.beginPCV3Selection(revision, rows.toLong(), single)
        ?: throw Pcv3BridgeFailure("PCV3_RESOURCE_LIMIT")
    private var ready = false
    private var closed = false
    val copies = StagedFileIdentities()
    var subset = false
        private set
    var directArchive = false
        private set

    private fun accepted(ok: Boolean) {
        if (!ok) throw Pcv3BridgeFailure("PCV3_BRIDGE_INPUT_UNAVAILABLE")
    }

    fun record(
        row: Long, parent: Long, path: String, name: String, directory: Boolean, renamed: Boolean,
        declaredSize: Long?, modifiedMillis: Long?,
    ) {
        accepted(native.record(revision, row, parent, path, name, directory, renamed,
            declaredSize ?: -1, modifiedMillis != null, modifiedMillis ?: 0))
    }

    fun skip(row: Long) {
        accepted(native.skip(revision, row))
        subset = true
    }

    fun approve(confirmed: Boolean) = accepted(native.approve(revision, confirmed))

    // JNI may copy byte arrays. Send exactly the bytes already written to the
    // private copy, then clear every Kotlin-owned transfer buffer on both exits.
    fun write(row: Long, buffer: ByteArray, count: Int) {
        val bytes = if (count == buffer.size) buffer else buffer.copyOf(count)
        try {
            accepted(native.write(revision, row, bytes))
        } finally {
            bytes.fill(0)
            if (bytes !== buffer) buffer.fill(0, toIndex = count)
        }
    }

    fun finish(row: Long, size: Long, node: Pcv3FilesystemNode) =
        accepted(native.finish(revision, row, size, node.identity))

    @Synchronized fun seal() {
        accepted(native.seal(revision))
        ready = true
    }

    @Synchronized fun sealDirect(source: PCV3ProviderArchiveSource) {
        // The system storage provider's File.lastModified() truncated to seconds before Android 14.
        val wholeSecondTimes = Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE
        accepted(native.sealDirect(revision, source, wholeSecondTimes))
        directArchive = true
        ready = true
    }

    @Synchronized fun isReady(): Boolean = ready && !closed

    @Synchronized fun canCompress(): Boolean = isReady() && native.canCompress(revision)

    @Synchronized fun start(json: String, password: ByteArray, release: (() -> Boolean)?): PCV3StartResult {
        accepted(isReady())
        ready = false
        return Mobile.startPCV3WithSelection(json, password, release?.let { PCV3StagedCopies(it) }, native, revision)
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        native.close()
    }

    override fun toString(): String = "Pcv3ProviderSelection([REDACTED])"
}
