package io.github.picocrypt_ng.picocrypt_ng

import android.content.ContentResolver
import android.database.Cursor
import android.net.Uri
import android.os.CancellationSignal
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.Runs
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class Pcv3SafArchiveProviderTest {
    @Test
    fun `selected tree backing is charged even when normalization returns a small URI`() {
        val events = mutableListOf<String>()
        val root = opaqueUri("provider")
        val normalized = opaqueUri("provider")
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("folder", -1, true, 0)))
        val manifest = requireNotNull(capturePcv3SafManifest(session, 8L * 1024 * 1024 + 4096))
        val platform = RecordingSafPlatform(events, normalizer = { normalized },
            uriSize = { if (it === root) 4096 else 32 },
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(exactMetadata("provider", "id", "folder", PCV3_SAF_DIRECTORY_MIME))))
        val result = Pcv3SafArchiveProvider(platform).publish(root, manifest, session, RecordingSafCancellation(events))
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(0, platform.createCalls)
        assertEquals(0, session.attemptCalls)
    }

    @Test
    fun `capture cannot enlarge the remaining native allowance`() {
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("file", -1, false, 0)), hostAllowance = 1024)
        assertNull(capturePcv3SafManifest(session, PCV3_SAF_MAX_WORKING_BYTES))
    }

    @Test
    fun `giant provider identity refuses before query or acknowledgement`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("folder", -1, true, 0)))
        val manifest = requireNotNull(capturePcv3SafManifest(session, 8L * 1024 * 1024 + 4096))
        val platform = RecordingSafPlatform(events, creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(exactMetadata("provider", "x".repeat(8192), "folder", PCV3_SAF_DIRECTORY_MIME))),
            identityOverride = { _, index -> Pcv3SafDocumentIdentity("provider", if (index == 0) "root" else "x".repeat(8192)) })
        val result = Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"), manifest, session, RecordingSafCancellation(events))
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, platform.createCalls)
        assertEquals(0, platform.queryCalls)
        assertEquals(0, session.ackCalls)
    }

    @Test
    fun `giant root URI refuses before any document creation`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("folder", -1, true, 0)))
        val manifest = requireNotNull(capturePcv3SafManifest(session))
        val platform = RecordingSafPlatform(events, creations = ArrayDeque(listOf(opaqueUri("provider"))), uriBytes = 192L * 1024 * 1024)
        val result = Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"), manifest, session, RecordingSafCancellation(events))
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(0, platform.createCalls)
        assertEquals(0, session.attemptCalls)
    }

    @Test
    fun `manifest capture admits short entries above the former count limit`() {
        val entries = List(65_537) { index ->
            Pcv3ArchiveEntryData("f$index", -1, isDirectory = false, size = 0)
        }

        val manifest = capturePcv3SafManifest(RecordingArchiveSession(entries))

        assertNotNull(manifest)
        assertEquals(entries.first(), manifest?.entries?.first())
        assertEquals(entries.last(), manifest?.entries?.last())
        assertEquals(entries.size, manifest?.entries?.size)
    }

    @Test
    fun `manifest capture admits shared paths above the former aggregate path limit`() {
        val entries = deepManifest(directoryCount = 127, leafCount = 4_100, leafLength = 32)

        val manifest = capturePcv3SafManifest(RecordingArchiveSession(entries))

        assertNotNull(manifest)
        assertEquals(entries, manifest?.entries)
    }

    @Test
    fun `captured manifest cannot be changed before provider publication`() {
        val entries = listOf(
            Pcv3ArchiveEntryData("file", -1, isDirectory = false, size = 7),
            Pcv3ArchiveEntryData("second", -1, isDirectory = false, size = 11),
        )
        val manifest = requireNotNull(capturePcv3SafManifest(RecordingArchiveSession(entries)))

        try {
            @Suppress("UNCHECKED_CAST")
            (manifest.entries as MutableList<Pcv3ArchiveEntryData>)[0] =
                Pcv3ArchiveEntryData("replacement", -1, isDirectory = false, size = 99)
        } catch (_: UnsupportedOperationException) {
            // The captured metadata must retain the exact validated entry.
        }

        assertEquals(entries, manifest.entries)
    }

    @Test
    fun `manifest capture reads each bounded immutable entry once`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            entries = listOf(
                Pcv3ArchiveEntryData("folder", -1, isDirectory = true, size = 0),
                Pcv3ArchiveEntryData("empty", 0, isDirectory = false, size = 0),
            ),
            events = events,
        )

        val manifest = capturePcv3SafManifest(session)

        assertNotNull(manifest)
        assertEquals(
            listOf("entry-count", "entry:0", "entry:1"),
            events,
        )
        assertEquals(
            listOf(
                Pcv3ArchiveEntryData("folder", -1, isDirectory = true, size = 0),
                Pcv3ArchiveEntryData("empty", 0, isDirectory = false, size = 0),
            ),
            manifest?.entries,
        )
    }

    @Test
    fun `manifest capture rejects traversal topology and contradictory directory sizes`() {
        val invalid = listOf(
            listOf(Pcv3ArchiveEntryData("..", -1, isDirectory = false, size = 1)),
            listOf(Pcv3ArchiveEntryData("a/b", -1, isDirectory = false, size = 1)),
            listOf(Pcv3ArchiveEntryData("directory", -1, isDirectory = true, size = 1)),
            listOf(Pcv3ArchiveEntryData("negative", -1, isDirectory = false, size = -1)),
            listOf(Pcv3ArchiveEntryData("child", 0, isDirectory = false, size = 1)),
            listOf(
                Pcv3ArchiveEntryData("file", -1, isDirectory = false, size = 1),
                Pcv3ArchiveEntryData("child", 0, isDirectory = false, size = 1),
            ),
            listOf(
                Pcv3ArchiveEntryData("same", -1, isDirectory = false, size = 1),
                Pcv3ArchiveEntryData("same", -1, isDirectory = false, size = 1),
            ),
            listOf(Pcv3ArchiveEntryData("bad\u0000name", -1, isDirectory = false, size = 1)),
            listOf(Pcv3ArchiveEntryData("bad\\name", -1, isDirectory = false, size = 1)),
            listOf(Pcv3ArchiveEntryData("C:relative", -1, isDirectory = false, size = 1)),
            listOf(Pcv3ArchiveEntryData("\uD800", -1, isDirectory = false, size = 1)),
        )

        invalid.forEach { entries ->
            assertNull(entries.toString(), capturePcv3SafManifest(RecordingArchiveSession(entries)))
        }

        assertNull(
            "total file bytes must reject Long.MAX_VALUE + 1 without wrapping",
            capturePcv3SafManifest(
                RecordingArchiveSession(
                    listOf(
                        Pcv3ArchiveEntryData("maximum", -1, isDirectory = false, size = Long.MAX_VALUE),
                        Pcv3ArchiveEntryData("overflow", -1, isDirectory = false, size = 1),
                    ),
                ),
            ),
        )
    }

    @Test
    fun `manifest capture enforces count component path depth and total path bounds`() {
        assertNull(capturePcv3SafManifest(CountOnlySession(0)))
        assertNull(capturePcv3SafManifest(CountOnlySession(Long.MAX_VALUE)))
        assertNotNull(
            capturePcv3SafManifest(
                RecordingArchiveSession(
                    listOf(Pcv3ArchiveEntryData("a".repeat(255), -1, false, 0)),
                ),
            ),
        )
        assertNull(
            capturePcv3SafManifest(
                RecordingArchiveSession(
                    listOf(Pcv3ArchiveEntryData("a".repeat(256), -1, false, 0)),
                ),
            ),
        )

        val maximumPath = deepManifest(directoryCount = 127, leafCount = 1, leafLength = 32)
        assertNotNull(capturePcv3SafManifest(RecordingArchiveSession(maximumPath)))
        val excessiveDepth = List(128) { index ->
            Pcv3ArchiveEntryData("d", index.toLong() - 1L, true, 0)
        } + Pcv3ArchiveEntryData("leaf", 127, false, 0)
        assertNull(capturePcv3SafManifest(RecordingArchiveSession(excessiveDepth)))

        assertNotNull(
            capturePcv3SafManifest(
                RecordingArchiveSession(deepManifest(127, 4_000, 32)),
            ),
        )
        assertNotNull(
            capturePcv3SafManifest(
                RecordingArchiveSession(deepManifest(127, 4_100, 32)),
            ),
        )
    }

    @Test
    fun `manifest capture accepts the exact 65536 entry bound`() {
        val entries = List(65_536) { index ->
            Pcv3ArchiveEntryData("f$index", -1, isDirectory = false, size = 0)
        }

        val manifest = capturePcv3SafManifest(RecordingArchiveSession(entries))

        assertNotNull(manifest)
        assertEquals(65_536, manifest?.entries?.size)
    }

    private fun deepManifest(
        directoryCount: Int,
        leafCount: Int,
        leafLength: Int,
    ): List<Pcv3ArchiveEntryData> = buildList {
        repeat(directoryCount) { index ->
            add(Pcv3ArchiveEntryData("d".repeat(31), index.toLong() - 1L, true, 0))
        }
        repeat(leafCount) { index ->
            val suffix = index.toString(36)
            add(
                Pcv3ArchiveEntryData(
                    "_".repeat(leafLength - suffix.length) + suffix,
                    directoryCount.toLong() - 1L,
                    false,
                    0,
                ),
            )
        }
    }

    @Test
    fun `provider orders attempt before each single create and verifies identity before acknowledgement`() {
        val events = mutableListOf<String>()
        val root = opaqueUri("provider")
        val normalizedRoot = opaqueUri("provider")
        val directory = opaqueUri("provider")
        val file = opaqueUri("provider")
        val descriptor = RecordingOriginalDescriptor(events)
        val session = RecordingArchiveSession(
            entries = listOf(
                Pcv3ArchiveEntryData("folder", -1, isDirectory = true, size = 0),
                Pcv3ArchiveEntryData("file.bin", 0, isDirectory = false, size = 7),
            ),
            events = events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(directory, file)),
            metadata = ArrayDeque(
                listOf(
                    exactMetadata("provider", "directory-id", "folder", PCV3_SAF_DIRECTORY_MIME),
                    exactMetadata("provider", "file-id", "file.bin", "application/x-provider-file"),
                ),
            ),
            descriptor = descriptor,
            normalizer = { normalizedRoot },
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            root = root,
            manifest = manifest,
            session = session,
            cancellation = RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.READY_TO_FINISH, result)
        assertEquals(
            listOf(
                "normalize",
                "attempt:0",
                "create:folder:$PCV3_SAF_DIRECTORY_MIME",
                "query:0",
                "ack:0",
                "attempt:1",
                "create:file.bin:$PCV3_SAF_FILE_MIME",
                "query:1",
                "open:w",
                "dup",
                "detach",
                "write:1:73",
                "write-return",
                "original-close",
            ),
            events,
        )
        assertSame(normalizedRoot, platform.createdParents.first())
        assertFalse(descriptor.duplicate.closed)
    }

    @Test
    fun `invalid tree URI fails before Attempt and provider effects`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val platform = RecordingSafPlatform(events, normalizer = { null })

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(listOf("normalize"), events)
        assertEquals(0, session.attemptCalls)
        assertEquals(0, platform.createCalls)
        assertEquals(0, platform.queryCalls)
        assertEquals(0, platform.openCalls)
    }

    @Test
    fun `cancellation signal releases a blocked metadata query before publication settles`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val queryEntered = CountDownLatch(1)
        val cancellation = RecordingSafCancellation(events)
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            queryEntered = queryEntered,
            waitForQueryCancellation = true,
        )
        var result: Pcv3SafPublicationResult? = null
        val worker = thread(start = true) {
            result = Pcv3SafArchiveProvider(platform).publish(
                opaqueUri("provider"),
                manifest,
                session,
                cancellation,
            )
        }
        assertTrue(queryEntered.await(5, TimeUnit.SECONDS))

        cancellation.cancel()
        worker.join(5_000)

        assertFalse("query cancellation must settle the provider call", worker.isAlive)
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, platform.queryCalls)
        assertEquals(0, platform.openCalls)
        assertEquals(0, session.writeCalls)
    }

    @Test
    fun `production query receives the exact lifecycle owned cancellation signal`() {
        val resolver = mockk<ContentResolver>()
        val cursor = mockk<Cursor>()
        val capturedSignals = mutableListOf<CancellationSignal>()
        every {
            resolver.query(
                any<Uri>(),
                any<Array<String>>(),
                null,
                null,
                null,
                capture(capturedSignals),
            )
        } returns cursor
        every { cursor.close() } just Runs
        every { cursor.moveToFirst() } returns false
        val platform = AndroidPcv3SafPlatform(resolver)
        val lifecycleCancellation = platform.newCancellation() as AndroidPcv3SafCancellation
        val unrelatedCancellation = platform.newCancellation() as AndroidPcv3SafCancellation

        assertNull(platform.queryDocument(mockk(relaxed = true), lifecycleCancellation))
        assertEquals(1, capturedSignals.size)
        assertSame(lifecycleCancellation.signal, capturedSignals.single())
        assertFalse("a fresh signal must not be substituted", unrelatedCancellation.signal === capturedSignals.single())
    }

    @Test
    fun `production cursor boundary rejects zero and multiple metadata rows`() {
        listOf(false, true).forEach { hasMultipleRows ->
            val resolver = mockk<ContentResolver>()
            val cursor = mockk<Cursor>()
            every {
                resolver.query(
                    any<Uri>(),
                    any<Array<String>>(),
                    null,
                    null,
                    null,
                    any<CancellationSignal>(),
                )
            } returns cursor
            every { cursor.close() } just Runs
            every { cursor.moveToFirst() } returns hasMultipleRows
            if (hasMultipleRows) {
                every { cursor.getColumnIndex(any()) } returnsMany listOf(0, 1, 2)
                every { cursor.getString(0) } returns "id"
                every { cursor.getString(1) } returns "name"
                every { cursor.getString(2) } returns PCV3_SAF_FILE_MIME
                every { cursor.moveToNext() } returns true
            }
            val platform = AndroidPcv3SafPlatform(resolver)

            val metadata = platform.queryDocument(mockk(relaxed = true), platform.newCancellation())

            assertNull(if (hasMultipleRows) "multiple rows" else "zero rows", metadata)
        }
    }

    @Test
    fun `metadata uncertainty stops after one provider effect without retry delete or acknowledgement`() {
        data class Case(
            val name: String,
            val metadata: Pcv3SafDocumentMetadata?,
            val expectedQueries: Int = 1,
        )

        val cases = listOf(
            Case(
                "auto rename",
                exactMetadata("provider", "id", "name (1)", PCV3_SAF_FILE_MIME),
            ),
            Case(
                "wrong mime",
                exactMetadata("provider", "id", "name", PCV3_SAF_DIRECTORY_MIME),
            ),
            Case(
                "document id mismatch",
                exactMetadata("provider", "queried", "name", PCV3_SAF_FILE_MIME).copy(
                    uriDocumentId = "uri",
                ),
            ),
            Case(
                "authority mismatch",
                exactMetadata("foreign", "id", "name", PCV3_SAF_FILE_MIME),
                expectedQueries = 0,
            ),
            Case("missing row", null),
        )

        cases.forEach { case ->
            val events = mutableListOf<String>()
            val root = opaqueUri("provider")
            val created = opaqueUri("provider")
            val entries = listOf(
                Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1),
                Pcv3ArchiveEntryData("later", -1, isDirectory = false, size = 1),
            )
            val session = RecordingArchiveSession(entries, events)
            val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
            val platform = RecordingSafPlatform(
                events = events,
                creations = ArrayDeque(listOf(created)),
                metadata = ArrayDeque(listOf(case.metadata)),
            )

            val result = Pcv3SafArchiveProvider(platform).publish(
                root,
                manifest,
                session,
                RecordingSafCancellation(events),
            )

            assertEquals(case.name, Pcv3SafPublicationResult.NEEDS_ABORT, result)
            assertEquals(case.name, 1, platform.createCalls)
            assertEquals(case.name, case.expectedQueries, platform.queryCalls)
            assertEquals(case.name, 0, platform.openCalls)
            assertEquals(case.name, 0, session.ackCalls)
            assertEquals(case.name, 0, session.writeCalls)
            assertFalse(case.name, events.any { it.startsWith("create:later") })
        }
    }

    @Test
    fun `duplicate provider identities fail before a second directory acknowledgement`() {
        val events = mutableListOf<String>()
        val root = opaqueUri("provider")
        val first = opaqueUri("provider")
        val second = opaqueUri("provider")
        val session = RecordingArchiveSession(
            listOf(
                Pcv3ArchiveEntryData("one", -1, isDirectory = true, size = 0),
                Pcv3ArchiveEntryData("two", -1, isDirectory = true, size = 0),
            ),
            events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val platform = RecordingSafPlatform(
            events,
            ArrayDeque(listOf(first, second)),
            ArrayDeque(
                listOf(
                    exactMetadata("provider", "same-id", "one", PCV3_SAF_DIRECTORY_MIME),
                    exactMetadata("provider", "same-id", "two", PCV3_SAF_DIRECTORY_MIME),
                ),
            ),
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            root,
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(2, platform.createCalls)
        assertEquals(1, platform.queryCalls)
        assertEquals(1, session.ackCalls)
    }

    @Test
    fun `created root identity is rejected before metadata query`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            listOf(Pcv3ArchiveEntryData("directory", -1, isDirectory = true, size = 0)),
            events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val rootIdentity = Pcv3SafDocumentIdentity("provider", "root-id")
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            identityOverride = { _, _ -> rootIdentity },
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, platform.createCalls)
        assertEquals(0, platform.queryCalls)
        assertEquals(0, session.ackCalls)
    }

    @Test
    fun `rejected attempt produces zero provider calls`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            entries = listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events = events,
            attemptResult = Pcv3ArchiveStepData("rejected", -1),
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val platform = RecordingSafPlatform(events)

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(listOf("normalize", "attempt:0"), events)
        assertEquals(0, platform.createCalls)
    }

    @Test
    fun `detached descriptor is never closed by Kotlin when native write fails`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            entries = listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events = events,
            writeResult = Pcv3ArchiveStepData("poisoned", -1),
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val descriptor = RecordingOriginalDescriptor(events)
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(
                listOf(exactMetadata("provider", "id", "name", PCV3_SAF_FILE_MIME)),
            ),
            descriptor = descriptor,
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertFalse("detached raw FD belongs to Go even on an ambiguous return", descriptor.duplicate.closed)
        assertEquals(0, descriptor.closeCalls)
        assertEquals(1, descriptor.closeWithErrorCalls)
        assertTrue(events.contains("write:0:73"))
        assertTrue(events.contains("original-close-error:$PCV3_SAF_FIXED_WRITE_ERROR"))
    }

    @Test
    fun `descriptor duplication detach and close failures all fail closed`() {
        data class Case(
            val name: String,
            val descriptor: (MutableList<String>) -> RecordingOriginalDescriptor,
            val writeResult: Pcv3ArchiveStepData = Pcv3ArchiveStepData("ready", 1),
            val expectedWriteCalls: Int,
            val expectedOriginalCloseCalls: Int,
            val expectedCloseWithErrorCalls: Int,
            val expectedDuplicateCloseCalls: Int,
            val detached: Boolean,
        )
        val cases = listOf(
            Case(
                "duplicate",
                { RecordingOriginalDescriptor(it, duplicateFailure = IllegalStateException("dup")) },
                expectedWriteCalls = 0,
                expectedOriginalCloseCalls = 0,
                expectedCloseWithErrorCalls = 1,
                expectedDuplicateCloseCalls = 0,
                detached = false,
            ),
            Case(
                "detach",
                { RecordingOriginalDescriptor(it, detachFailure = IllegalStateException("detach")) },
                expectedWriteCalls = 0,
                expectedOriginalCloseCalls = 0,
                expectedCloseWithErrorCalls = 1,
                expectedDuplicateCloseCalls = 1,
                detached = false,
            ),
            Case(
                "normal close",
                { RecordingOriginalDescriptor(it, closeFailure = IllegalStateException("close")) },
                expectedWriteCalls = 1,
                expectedOriginalCloseCalls = 1,
                expectedCloseWithErrorCalls = 0,
                expectedDuplicateCloseCalls = 0,
                detached = true,
            ),
            Case(
                "close with error",
                { RecordingOriginalDescriptor(it, closeWithErrorFailure = IllegalStateException("close error")) },
                writeResult = Pcv3ArchiveStepData("poisoned", -1),
                expectedWriteCalls = 1,
                expectedOriginalCloseCalls = 0,
                expectedCloseWithErrorCalls = 1,
                expectedDuplicateCloseCalls = 0,
                detached = true,
            ),
        )

        cases.forEach { case ->
            val events = mutableListOf<String>()
            val session = RecordingArchiveSession(
                entries = listOf(Pcv3ArchiveEntryData("file", -1, false, 1)),
                events = events,
                writeResult = case.writeResult,
            )
            val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
            val descriptor = case.descriptor(events)
            val platform = RecordingSafPlatform(
                events = events,
                creations = ArrayDeque(listOf(opaqueUri("provider"))),
                metadata = ArrayDeque(listOf(exactMetadata("provider", "id", "file", PCV3_SAF_FILE_MIME))),
                descriptor = descriptor,
            )

            val result = Pcv3SafArchiveProvider(platform).publish(
                opaqueUri("provider"),
                manifest,
                session,
                RecordingSafCancellation(events),
            )

            assertEquals(case.name, Pcv3SafPublicationResult.NEEDS_ABORT, result)
            assertEquals("${case.name}: one Attempt", 1, session.attemptCalls)
            assertEquals("${case.name}: no create retry", 1, platform.createCalls)
            assertEquals("${case.name}: no query retry", 1, platform.queryCalls)
            assertEquals("${case.name}: no open retry", 1, platform.openCalls)
            assertEquals("${case.name}: native write ownership", case.expectedWriteCalls, session.writeCalls)
            assertEquals(
                "${case.name}: exact normal close ownership",
                case.expectedOriginalCloseCalls,
                descriptor.closeCalls,
            )
            assertEquals(
                "${case.name}: exact error close ownership",
                case.expectedCloseWithErrorCalls,
                descriptor.closeWithErrorCalls,
            )
            assertEquals(
                "${case.name}: exact duplicate close ownership",
                case.expectedDuplicateCloseCalls,
                descriptor.duplicate.closeCalls,
            )
            if (case.detached) {
                assertEquals("${case.name}: Kotlin must never close after detach", 0, descriptor.duplicate.closeCalls)
            }
        }
    }

    @Test
    fun `zero byte file still opens writes and closes its provider descriptor`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            listOf(Pcv3ArchiveEntryData("empty", -1, false, 0)),
            events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val descriptor = RecordingOriginalDescriptor(events)
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(exactMetadata("provider", "empty-id", "empty", "application/x-empty"))),
            descriptor = descriptor,
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.READY_TO_FINISH, result)
        assertEquals(1, platform.openCalls)
        assertEquals(1, session.writeCalls)
        assertEquals(1, descriptor.closeCalls)
    }

    @Test
    fun `manifest check reopens final documents after writes and detects changed identity`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            listOf(
                Pcv3ArchiveEntryData("first", -1, false, 3),
                Pcv3ArchiveEntryData("second", -1, false, 3),
            ),
            events,
            readback = true,
        )
        val first = exactMetadata("provider", "first-id", "first", PCV3_SAF_FILE_MIME)
        val second = exactMetadata("provider", "second-id", "second", PCV3_SAF_FILE_MIME)
        val replacement = exactMetadata("provider", "different-id", "second", PCV3_SAF_FILE_MIME)
        val writer = RecordingOriginalDescriptor(events)
        val reader = RecordingOriginalDescriptor(events)
        val firstDocument = opaqueUri("provider")
        val secondDocument = opaqueUri("provider")
        val reopened = mutableListOf<Uri>()
        val delegate = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(firstDocument, secondDocument)),
            metadata = ArrayDeque(listOf(first, second, first, first, replacement)),
            descriptor = writer,
            readDescriptor = reader,
        )
        val platform = object : Pcv3SafPlatform by delegate {
            override fun openDocument(document: Uri, mode: String, cancellation: Pcv3SafCancellation): Pcv3SafOriginalDescriptor? {
                if (mode == "r") reopened.add(document)
                return delegate.openDocument(document, mode, cancellation)
            }
        }
        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            requireNotNull(capturePcv3SafManifest(session)),
            session,
            RecordingSafCancellation(events),
        )
        assertEquals(Pcv3SafPublicationResult.READY_TO_FINISH, result)
        assertEquals(listOf("open:w", "open:w", "open:r"), events.filter { it.startsWith("open:") })
        assertEquals(listOf(firstDocument), reopened)
        assertEquals(listOf("check:0:-1:write-closed", "check:1:-1:write-closed", "check:-1:-1:writes-closed",
            "check:0:73:read", "check:1:-1:mismatch"),
            events.filter { it.startsWith("check:") })
        assertEquals(2, writer.closeCalls)
        assertEquals(1, reader.closeCalls)
        assertEquals(0, reader.duplicate.closeCalls)
    }

    @Test
    fun `failure closing a read descriptor keeps the observed destination mismatch`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("file", -1, false, 3)), events, readback = true)
        val original = exactMetadata("provider", "file-id", "file", PCV3_SAF_FILE_MIME)
        val replacement = exactMetadata("provider", "replacement-id", "file", PCV3_SAF_FILE_MIME)
        val platform = RecordingSafPlatform(
            events, creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(original, original, replacement)),
            descriptor = RecordingOriginalDescriptor(events),
            readDescriptor = RecordingOriginalDescriptor(events, closeFailure = java.io.IOException("reader close failed")),
        )
        val result = Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"),
            requireNotNull(capturePcv3SafManifest(session)), session, RecordingSafCancellation(events))
        assertEquals(Pcv3SafPublicationResult.READY_TO_FINISH, result)
        assertEquals(listOf("check:0:-1:write-closed", "check:-1:-1:writes-closed", "check:0:-1:mismatch"),
            events.filter { it.startsWith("check:") })
    }

    @Test
    fun `cancellation sends the observed mismatch while the provider still holds close`() {
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("file", -1, false, 3)), events, readback = true)
        val original = exactMetadata("provider", "file-id", "file", PCV3_SAF_FILE_MIME)
        val replacement = exactMetadata("provider", "replacement-id", "file", PCV3_SAF_FILE_MIME)
        val closeEntered = CountDownLatch(1)
        val releaseClose = CountDownLatch(1)
        val reader = object : Pcv3SafOriginalDescriptor {
            override fun duplicate() = error("an identity mismatch cannot transfer a descriptor")
            override fun close() {
                closeEntered.countDown()
                check(releaseClose.await(5, TimeUnit.SECONDS))
            }
            override fun closeWithError(message: String) = error("read-only descriptor has no write error")
        }
        val provider = RecordingSafPlatform(
            events, creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(original, original, replacement)),
            descriptor = RecordingOriginalDescriptor(events),
        )
        val platform = object : Pcv3SafPlatform by provider {
            override fun openDocument(document: Uri, mode: String, cancellation: Pcv3SafCancellation): Pcv3SafOriginalDescriptor? =
                if (mode == "r") reader else provider.openDocument(document, mode, cancellation)
        }
        val cancellation = RecordingSafCancellation(events)
        val publishing = java.util.concurrent.FutureTask {
            Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"),
                requireNotNull(capturePcv3SafManifest(session)), session, cancellation)
        }
        Thread(publishing).start()
        try {
            assertTrue("the read descriptor must reach close after the changed identity was observed",
                closeEntered.await(5, TimeUnit.SECONDS))
            cancellation.cancel()
            assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, publishing.get(2, TimeUnit.SECONDS))
            assertEquals(listOf("check:0:-1:write-closed", "check:-1:-1:writes-closed", "check:0:-1:mismatch"),
                events.filter { it.startsWith("check:") })
        } finally {
            releaseClose.countDown()
            assertTrue("detached readback still owns the worker slot",
                Pcv3SafArchiveProvider.readbackSlot.tryAcquire(5, TimeUnit.SECONDS))
            Pcv3SafArchiveProvider.readbackSlot.release()
        }
    }

    @Test
    fun `cancellation returns while provider reopen is stalled and closes its late descriptor`() {
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("file", -1, false, 3)), events, readback = true)
        val metadata = exactMetadata("provider", "file-id", "file", PCV3_SAF_FILE_MIME)
        val writer = RecordingOriginalDescriptor(events)
        val readerClosed = CountDownLatch(1)
        val preparationCancellation = RecordingSafCancellation(events)
        val reader = object : Pcv3SafOriginalDescriptor {
            override fun duplicate() = RecordingOriginalDescriptor(events).duplicate()
            override fun close() { readerClosed.countDown() }
            override fun closeWithError(message: String) = error("read-only descriptor has no write error")
        }
        val opening = CountDownLatch(1)
        val allowOpen = CountDownLatch(1)
        val provider = RecordingSafPlatform(
            events, creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(metadata, metadata, metadata)), descriptor = writer,
        )
        val platform = object : Pcv3SafPlatform by provider {
            override fun newCancellation(): Pcv3SafCancellation = preparationCancellation

            override fun openDocument(document: Uri, mode: String, cancellation: Pcv3SafCancellation): Pcv3SafOriginalDescriptor? {
                if (mode != "r") return provider.openDocument(document, mode, cancellation)
                opening.countDown()
                check(allowOpen.await(5, TimeUnit.SECONDS))
                return reader
            }
        }
        val cancellation = RecordingSafCancellation(events)
        val publishing = java.util.concurrent.FutureTask {
            Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"),
                requireNotNull(capturePcv3SafManifest(session)), session, cancellation)
        }
        Thread(publishing).start()
        try {
            assertTrue("provider did not start reopening", opening.await(5, TimeUnit.SECONDS))
            cancellation.cancel()
            assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, publishing.get(2, TimeUnit.SECONDS))
            assertTrue("reopen did not receive cancellation", preparationCancellation.awaitCancellation())
            assertEquals(listOf("check:0:-1:write-closed", "check:-1:-1:writes-closed"),
                events.filter { it.startsWith("check:") })
        } finally {
            allowOpen.countDown()
            assertTrue("late descriptor did not close", readerClosed.await(5, TimeUnit.SECONDS))
            assertTrue("detached readback still owns the worker slot",
                Pcv3SafArchiveProvider.readbackSlot.tryAcquire(5, TimeUnit.SECONDS))
            Pcv3SafArchiveProvider.readbackSlot.release()
        }
    }

    @Test
    fun `a completed provider close is acknowledged when it races cancellation`() {
        val events = mutableListOf<String>()
        val cancellation = RecordingSafCancellation(events)
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("file", -1, false, 3)), events, readback = true)
        val original = exactMetadata("provider", "file-id", "file", PCV3_SAF_FILE_MIME)
        val descriptor = RecordingOriginalDescriptor(events)
        val writer = object : Pcv3SafOriginalDescriptor by descriptor {
            override fun close() {
                descriptor.close()
                cancellation.cancel()
            }
        }
        val platform = RecordingSafPlatform(
            events, creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(original)), descriptor = writer,
        )
        val result = Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"),
            requireNotNull(capturePcv3SafManifest(session)), session, cancellation)
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(listOf("check:0:-1:write-closed", "check:-1:-1:writes-closed"),
            events.filter { it.startsWith("check:") })
        assertEquals(1, descriptor.closeCalls)
    }

    @Test
    fun `failure to close the original provider descriptor prevents write acknowledgement`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(listOf(Pcv3ArchiveEntryData("file", -1, false, 3)), events, readback = true)
        val metadata = exactMetadata("provider", "file-id", "file", PCV3_SAF_FILE_MIME)
        val failingWriter = RecordingOriginalDescriptor(events, closeFailure = java.io.IOException("provider close failed"))
        val platform = RecordingSafPlatform(
            events, creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(metadata)), descriptor = failingWriter,
        )
        val result = Pcv3SafArchiveProvider(platform).publish(opaqueUri("provider"),
            requireNotNull(capturePcv3SafManifest(session)), session, RecordingSafCancellation(events))
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, session.writeCalls)
        assertTrue(events.none { it.startsWith("check:") || it == "open:r" })
    }

    @Test
    fun `null provider descriptor stops after one open without native write`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            entries = listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events = events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(
                listOf(exactMetadata("provider", "id", "name", PCV3_SAF_FILE_MIME)),
            ),
            descriptor = null,
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, platform.openCalls)
        assertEquals(0, session.writeCalls)
    }

    @Test
    fun `JNI linkage ambiguity after detach never reclaims raw descriptor`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            entries = listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events = events,
            writeFailure = NoSuchMethodError("stale test ABI"),
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val descriptor = RecordingOriginalDescriptor(events)
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(
                listOf(exactMetadata("provider", "id", "name", PCV3_SAF_FILE_MIME)),
            ),
            descriptor = descriptor,
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            opaqueUri("provider"),
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertFalse("ownership may already have crossed JNI", descriptor.duplicate.closed)
        assertEquals(1, descriptor.closeWithErrorCalls)
    }

    @Test
    fun `a descriptor returned after cancellation is closed without reaching native write`() {
        val events = mutableListOf<String>()
        val session = RecordingArchiveSession(
            entries = listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events = events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session))
        val descriptor = RecordingOriginalDescriptor(events)
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(listOf(exactMetadata("provider", "id", "name", PCV3_SAF_FILE_MIME))),
            descriptor = descriptor,
        )
        val lateOpen = object : Pcv3SafPlatform by platform {
            override fun openDocument(
                document: Uri,
                mode: String,
                cancellation: Pcv3SafCancellation,
            ): Pcv3SafOriginalDescriptor? {
                cancellation.cancel()
                return platform.openDocument(document, mode, cancellation)
            }
        }

        val result = Pcv3SafArchiveProvider(lateOpen).publish(
            opaqueUri("provider"), manifest, session, RecordingSafCancellation(events),
        )
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, platform.openCalls)
        assertEquals(1, descriptor.closeWithErrorCalls)
        assertFalse("No duplicate of the cancelled descriptor should exist", "dup" in events)
        assertEquals(0, session.writeCalls)
    }

    @Test
    fun `cancellation during native write remains externally interruptible and returns abort ownership`() {
        val events = mutableListOf<String>()
        val writeEntered = CountDownLatch(1)
        val allowWriteReturn = CountDownLatch(1)
        val session = RecordingArchiveSession(
            entries = listOf(Pcv3ArchiveEntryData("name", -1, isDirectory = false, size = 1)),
            events = events,
            writeEntered = writeEntered,
            allowWriteReturn = allowWriteReturn,
            writeResult = Pcv3ArchiveStepData("poisoned", -1),
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val cancellation = RecordingSafCancellation(events)
        val platform = RecordingSafPlatform(
            events = events,
            creations = ArrayDeque(listOf(opaqueUri("provider"))),
            metadata = ArrayDeque(
                listOf(exactMetadata("provider", "id", "name", PCV3_SAF_FILE_MIME)),
            ),
            descriptor = RecordingOriginalDescriptor(events),
        )
        var result: Pcv3SafPublicationResult? = null
        val publisher = thread(start = true, name = "pcv3-saf-provider-test") {
            result = Pcv3SafArchiveProvider(platform).publish(
                opaqueUri("provider"),
                manifest,
                session,
                cancellation,
            )
        }

        assertTrue(writeEntered.await(5, TimeUnit.SECONDS))
        cancellation.cancel()
        session.cancel()
        allowWriteReturn.countDown()
        publisher.join(5_000)

        assertFalse("provider call must settle after the exact native writer is cancelled", publisher.isAlive)
        assertEquals(Pcv3SafPublicationResult.NEEDS_ABORT, result)
        assertEquals(1, cancellation.cancelCalls)
        assertEquals(1, session.cancelCalls)
        assertTrue(events.indexOf("cancel") < events.indexOf("write-return"))
    }

    @Test
    fun `URI values are passed opaquely without string path or log conversion`() {
        val events = mutableListOf<String>()
        val root = opaqueUri("provider", rejectStringConversion = true)
        val created = opaqueUri("provider", rejectStringConversion = true)
        val session = RecordingArchiveSession(
            listOf(Pcv3ArchiveEntryData("directory", -1, isDirectory = true, size = 0)),
            events,
        )
        val manifest = requireNotNull(capturePcv3SafManifest(session)).also { events.clear() }
        val platform = RecordingSafPlatform(
            events,
            ArrayDeque(listOf(created)),
            ArrayDeque(
                listOf(exactMetadata("provider", "id", "directory", PCV3_SAF_DIRECTORY_MIME)),
            ),
        )

        val result = Pcv3SafArchiveProvider(platform).publish(
            root,
            manifest,
            session,
            RecordingSafCancellation(events),
        )

        assertEquals(Pcv3SafPublicationResult.READY_TO_FINISH, result)
    }

    private fun opaqueUri(authority: String, rejectStringConversion: Boolean = false): Uri =
        mockk<Uri>().also { uri ->
            every { uri.authority } returns authority
            if (rejectStringConversion) {
                every { uri.toString() } throws AssertionError("URI string conversion")
                every { uri.path } throws AssertionError("URI path conversion")
            }
        }

    private fun exactMetadata(
        authority: String,
        id: String,
        displayName: String,
        mimeType: String,
    ) = Pcv3SafDocumentMetadata(
        authority = authority,
        queriedDocumentId = id,
        uriDocumentId = id,
        displayName = displayName,
        mimeType = mimeType,
    )

    private class RecordingArchiveSession(
        private val entries: List<Pcv3ArchiveEntryData>,
        private val events: MutableList<String> = mutableListOf(),
        private val attemptResult: Pcv3ArchiveStepData? = null,
        private val writeResult: Pcv3ArchiveStepData? = null,
        private val writeEntered: CountDownLatch? = null,
        private val allowWriteReturn: CountDownLatch? = null,
        private val writeFailure: Throwable? = null,
        private val hostAllowance: Long = PCV3_SAF_MAX_WORKING_BYTES,
        private val readback: Boolean = false,
    ) : Pcv3ArchiveSessionCapability, Pcv3SafEntrySession {
        var attemptCalls = 0
            private set
        var ackCalls = 0
            private set
        var writeCalls = 0
            private set
        var cancelCalls = 0
            private set

        override fun hostMemoryBudgetBytes(): Long = hostAllowance

        override fun entryCount(): Long {
            events += "entry-count"
            return entries.size.toLong()
        }

        override fun entry(index: Long): Pcv3ArchiveEntryData? {
            events += "entry:$index"
            return entries.getOrNull(index.toInt())
        }

        override fun confirmCrashReceiptPersisted(receipt: String) =
            Pcv3ArchiveStepData("ready", 0)

        override fun attempt(index: Long): Pcv3ArchiveStepData {
            attemptCalls += 1
            events += "attempt:$index"
            return attemptResult ?: Pcv3ArchiveStepData("attempted", index)
        }

        override fun ackDirectory(index: Long): Pcv3ArchiveStepData {
            ackCalls += 1
            events += "ack:$index"
            return Pcv3ArchiveStepData("ready", index + 1)
        }

        override fun writeFd(index: Long, descriptor: Long): Pcv3ArchiveStepData {
            writeCalls += 1
            events += "write:$index:$descriptor"
            writeEntered?.countDown()
            allowWriteReturn?.await(5, TimeUnit.SECONDS)
            events += "write-return"
            writeFailure?.let { throw it }
            return writeResult ?: Pcv3ArchiveStepData("ready", index + 1)
        }

        override fun requiresReadback(): Boolean = readback

        override fun checkDestination(index: Long, descriptor: Long, observation: String): Boolean {
            events += "check:$index:$descriptor:$observation"
            return true
        }

        override fun cancel(): Pcv3ArchiveStepData {
            cancelCalls += 1
            events += "cancel"
            return Pcv3ArchiveStepData("poisoned", -1)
        }

        override fun finish(): Pcv3SnapshotData = error("provider must not own Finish")

        override fun abort(): Pcv3SnapshotData = error("provider must not own Abort")
    }

    private class CountOnlySession(
        private val count: Long,
    ) : Pcv3ArchiveSessionCapability {
        override fun hostMemoryBudgetBytes(): Long = PCV3_SAF_MAX_WORKING_BYTES
        override fun entryCount(): Long = count
        override fun entry(index: Long): Pcv3ArchiveEntryData? = error("out-of-range count must fail before Entry")
        override fun confirmCrashReceiptPersisted(receipt: String) = Pcv3ArchiveStepData("rejected", -1)
        override fun attempt(index: Long) = Pcv3ArchiveStepData("rejected", -1)
        override fun ackDirectory(index: Long) = Pcv3ArchiveStepData("rejected", -1)
        override fun writeFd(index: Long, descriptor: Long) = Pcv3ArchiveStepData("rejected", -1)
        override fun cancel() = Pcv3ArchiveStepData("rejected", -1)
        override fun finish(): Pcv3SnapshotData = error("not used")
        override fun abort(): Pcv3SnapshotData = error("not used")
    }

    private class RecordingSafCancellation(
        private val events: MutableList<String>,
    ) : Pcv3SafCancellation {
        private val cancellation = CountDownLatch(1)
        @Volatile
        private var cancelled = false
        var cancelCalls = 0
            private set

        override fun isCancelled(): Boolean = cancelled

        override fun cancel() {
            cancelCalls += 1
            cancelled = true
            events += "provider-cancel"
            cancellation.countDown()
        }

        fun awaitCancellation(): Boolean = cancellation.await(5, TimeUnit.SECONDS)
    }

    private class RecordingSafPlatform(
        private val events: MutableList<String>,
        private val creations: ArrayDeque<Uri> = ArrayDeque(),
        private val metadata: ArrayDeque<Pcv3SafDocumentMetadata?> = ArrayDeque(),
        private val descriptor: Pcv3SafOriginalDescriptor? = null,
        private val normalizer: (Uri) -> Uri? = { it },
        private val queryEntered: CountDownLatch? = null,
        private val waitForQueryCancellation: Boolean = false,
        private val identityOverride: ((Uri, Int) -> Pcv3SafDocumentIdentity?)? = null,
        private val uriBytes: Long = 128,
        private val uriSize: ((Uri) -> Long)? = null,
        private val readDescriptor: RecordingOriginalDescriptor? = null,
    ) : Pcv3SafPlatform {
        private var identityCalls = 0
        var createCalls = 0
            private set
        var queryCalls = 0
            private set
        var openCalls = 0
            private set
        val createdParents = mutableListOf<Uri>()

        override fun retainedUriWorkingBytes(document: Uri): Long = 4L * (uriSize?.invoke(document) ?: uriBytes)

        override fun newCancellation(): Pcv3SafCancellation = RecordingSafCancellation(events)

        override fun normalizeTreeRoot(tree: Uri): Uri? {
            events += "normalize"
            return normalizer(tree)
        }

        override fun documentIdentity(document: Uri): Pcv3SafDocumentIdentity? {
            val call = identityCalls++
            identityOverride?.let { return it(document, call) }
            if (call == 0) return Pcv3SafDocumentIdentity("provider", "root-id")
            val next = metadata.firstOrNull()
            return if (next != null) {
                val authority = next.authority ?: return null
                val id = next.uriDocumentId ?: return null
                Pcv3SafDocumentIdentity(authority, id)
            } else {
                Pcv3SafDocumentIdentity("provider", "created-$call")
            }
        }

        override fun createDocument(parent: Uri, mimeType: String, displayName: String): Uri? {
            createCalls += 1
            createdParents += parent
            events += "create:$displayName:$mimeType"
            return if (creations.isEmpty()) null else creations.removeFirst()
        }

        override fun queryDocument(
            document: Uri,
            cancellation: Pcv3SafCancellation,
        ): Pcv3SafDocumentMetadata? {
            queryCalls += 1
            events += "query:${queryCalls - 1}"
            queryEntered?.countDown()
            if (waitForQueryCancellation) {
                (cancellation as? RecordingSafCancellation)?.awaitCancellation()
                    ?: return null
            }
            return if (metadata.isEmpty()) null else metadata.removeFirst()
        }

        override fun openDocument(
            document: Uri,
            mode: String,
            cancellation: Pcv3SafCancellation,
        ): Pcv3SafOriginalDescriptor? {
            openCalls += 1
            events += "open:$mode"
            return if (mode == "r") readDescriptor else descriptor
        }
    }

    private class RecordingOriginalDescriptor(
        private val events: MutableList<String>,
        private val duplicateFailure: Throwable? = null,
        detachFailure: Throwable? = null,
        private val closeFailure: Throwable? = null,
        private val closeWithErrorFailure: Throwable? = null,
    ) : Pcv3SafOriginalDescriptor {
        val duplicate = RecordingDuplicateDescriptor(events, detachFailure)
        var closeCalls = 0
            private set
        var closeWithErrorCalls = 0
            private set

        override fun duplicate(): Pcv3SafDuplicateDescriptor {
            events += "dup"
            duplicateFailure?.let { throw it }
            return duplicate
        }

        override fun close() {
            closeCalls += 1
            events += "original-close"
            closeFailure?.let { throw it }
        }

        override fun closeWithError(message: String) {
            closeWithErrorCalls += 1
            events += "original-close-error:$message"
            closeWithErrorFailure?.let { throw it }
        }
    }

    private class RecordingDuplicateDescriptor(
        private val events: MutableList<String>,
        private val detachFailure: Throwable? = null,
    ) : Pcv3SafDuplicateDescriptor {
        var closed = false
            private set
        var closeCalls = 0
            private set

        override fun detachFd(): Int {
            events += "detach"
            detachFailure?.let { throw it }
            return 73
        }

        override fun close() {
            closeCalls += 1
            closed = true
            events += "duplicate-close"
        }
    }
}
