package io.github.picocrypt_ng.picocrypt_ng

import android.os.Parcelable
import android.os.ParcelFileDescriptor
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.parcelize.Parcelize
import mobile.Mobile
import mobile.PCV3ArtifactInspection
import mobile.PCV3ArtifactPage
import mobile.PCV3Archive
import mobile.PCV3ArchiveBegin
import mobile.PCV3ArchiveSession
import mobile.PCV3ArchiveStep
import mobile.PCV3Operation
import mobile.PCV3Output
import mobile.PCV3OutputResult
import mobile.PCV3ResourceChallenge
import mobile.PCV3RestoredReceipt
import mobile.PCV3Snapshot
import mobile.PCV3StagedCopies
import mobile.PCV3StartResult
import mobile.ProgressResult as GoProgressResult
import org.json.JSONArray
import org.json.JSONObject

/**
 * Options for encryption operations.
 * This is the Kotlin representation of the Go EncryptOptions struct.
 */
data class EncryptOptions(
    val comments: String = "",
    val paranoid: Boolean = false,
    val reedSolomon: Boolean = false,
    val deniability: Boolean = false,
    val compress: Boolean = false,
    val keyfiles: List<String> = emptyList(),
    val keyfileOrdered: Boolean = false
)

/**
 * Options for decryption operations.
 * This is the Kotlin representation of the Go DecryptOptions struct.
 */
data class DecryptOptions(
    val keyfiles: List<String> = emptyList(),
    val forceDecrypt: Boolean = false,
    val verifyFirst: Boolean = false,
    val autoUnzip: Boolean = false,
    val sameLevel: Boolean = false,
    val recombine: Boolean = false,
    val deniability: Boolean = false
)

enum class CommentAuthenticity { UNAVAILABLE, UNVERIFIED, AUTHENTICATED }

enum class LegacySecurityWarning { NONE, UNAUTHENTICATED_V1_HEADER, V2_PASSWORD_ONLY_AUTHENTICATION }

/**
 * Decryption metadata information.
 * This contains encryption settings and requirements that can be read
 * from an encrypted file without decrypting it.
 */
@Parcelize
data class DecryptionInfo(
    val keyfilesRequired: Boolean,
    val keyfileOrdered: Boolean,
    val reedSolomon: Boolean,
    val deniability: Boolean,
    val paranoid: Boolean,
    val comments: String,
    val readable: Boolean, // false if deniable (can't read other fields without password)
    val version: String = "",
    val commentAuthenticity: CommentAuthenticity = if (readable && comments.isNotEmpty()) {
        CommentAuthenticity.UNVERIFIED
    } else {
        CommentAuthenticity.UNAVAILABLE
    },
    val securityWarning: LegacySecurityWarning = LegacySecurityWarning.NONE,
) : Parcelable

/**
 * Progress state for an operation.
 * This is the Kotlin representation of the Go ProgressResult struct.
 */
data class ProgressState(
    val status: OperationStatusData,
    val detail: OperationProgressDetail,
    val progress: Float,
    val done: Boolean,
    val technicalError: String = "",
    val errorCode: String = "",
    val legacyVersion: String = "",
    val commentAuthenticity: CommentAuthenticity = CommentAuthenticity.UNAVAILABLE,
    val legacySecurityWarning: LegacySecurityWarning = LegacySecurityWarning.NONE,
)

/** Shared authority-free identity of one strict PCV3 envelope; shape stays exact per subtype. */
sealed interface Pcv3StartRequest {
    val source: String
    val target: String
    val keyfiles: List<String>
}

/** Strict, authority-free request envelope for one explicit PCV3 read operation. */
data class Pcv3Request(
    val mode: String,
    val factorPolicy: String,
    val keyfileOrder: String,
    override val source: String,
    override val target: String,
    override val keyfiles: List<String>,
    val d1SuiteHint: String? = null,
) : Pcv3StartRequest

/**
 * Strict, authority-free request envelope for one explicit PCV3 creation. The exact
 * write-shaped field set (comment/suite/payloadRS in addition to the shared fields)
 * is enforced by [GoBridge.buildPcv3WriteRequestJson]; an invalid combination is
 * refused locally as PCV3_BRIDGE_INVALID_REQUEST before any native call.
 */
data class Pcv3WriteRequest(
    val mode: String,
    val factorPolicy: String,
    val keyfileOrder: String,
    override val source: String,
    override val target: String,
    override val keyfiles: List<String>,
    val comment: String,
    val suite: String,
    val payloadRS: Boolean,
    val inputFiles: List<String> = emptyList(),
    val onlyFiles: List<String> = emptyList(),
    val onlyFolders: List<String> = emptyList(),
    val compress: Boolean = false,
) : Pcv3StartRequest {
    override fun toString(): String = "Pcv3WriteRequest([REDACTED])"
}

enum class Pcv3Route {
    LEGACY,
    NORMAL,
    UNSUPPORTED,
    INVALID,
}

/** Static Android presentation configuration; never an operation admission. */
enum class Pcv3AndroidPolicyState {
    CONFIGURED,
    UNCONFIGURED,
}

data class Pcv3SnapshotData(
    val statusCode: String, val statusArgs: List<String>, val outcome: String, val stage: String, val code: String,
    val forceProvenance: String, val d1BootstrapProvenance: String, val detailStage: String,
    val publicationAttempted: Boolean, val publicationState: String, val publicationStage: String, val publicationCode: String,
    val diagnostic: String, val completionClass: String, val args: List<String>, val warnings: List<String>, val archivePending: Boolean,
    val restoredReceipt: String = "",
    val authenticatedComment: String = "",
    val archiveReadbackMatched: Boolean = false,
)
interface Pcv3OperationCapability {
    val id: String
    fun snapshot(): Pcv3SnapshotData
    fun consent(): Pcv3ConsentCapability?
    fun archive(): Pcv3ArchiveCapability?
    fun output(): Pcv3OutputCapability? = null
    fun artifactInspection(): Pcv3ArtifactInspectionCapability? = null
    fun resourceChallenge(): Pcv3ResourceChallengeCapability? = null
    fun cancel(): Pcv3SnapshotData
    fun release(): String
}
interface Pcv3ResourceChallengeCapability {
    fun submit(observation: Pcv3AndroidResourceObservation): Boolean
}
interface Pcv3ConsentCapability { fun mode(): String; fun roles(): List<String>; fun choose(role: String): String; fun refuse(): String }
data class Pcv3ArchiveBeginData(
    val kind: String,
    val code: String,
    val session: Pcv3ArchiveSessionCapability?,
    val snapshot: Pcv3SnapshotData?,
)

interface Pcv3ArchiveCapability {
    fun cancelPreparation()
    fun close(): Pcv3SnapshotData
    fun beginSaf(): Pcv3ArchiveBeginData
}

internal interface Pcv3ArchiveNative {
    fun cancelPreparation()
    fun close(): Pcv3SnapshotData
    fun beginSaf(): Pcv3ArchiveBeginData
}

/**
 * Projects non-owning Begin fields only after the native session authority is retained.
 * A partial ABI projection is deliberately non-actionable so the lifecycle drains the session.
 */
internal fun projectPcv3ArchiveBegin(
    capturedSession: Pcv3ArchiveSessionCapability?,
    kind: () -> String,
    code: () -> String,
    snapshot: () -> Pcv3SnapshotData?,
): Pcv3ArchiveBeginData = try {
    Pcv3ArchiveBeginData(
        kind = kind(),
        code = code(),
        session = capturedSession,
        snapshot = snapshot(),
    )
} catch (_: Exception) {
    Pcv3ArchiveBeginData("malformed", "PCV3_ARCHIVE_UNAVAILABLE", capturedSession, null)
} catch (_: LinkageError) {
    Pcv3ArchiveBeginData("malformed", "PCV3_ARCHIVE_UNAVAILABLE", capturedSession, null)
}

/** Linear Kotlin wrapper; the generated gomobile capability remains the sole authority. */
internal class GoPcv3Archive(
    private val native: Pcv3ArchiveNative,
) : Pcv3ArchiveCapability {
    override fun cancelPreparation() = native.cancelPreparation()
    override fun close(): Pcv3SnapshotData = native.close()
    override fun beginSaf(): Pcv3ArchiveBeginData = native.beginSaf()
}
data class Pcv3OutputResultData(
    val code: String,
    val cleanupIncomplete: Boolean,
    val cleanupDurabilityUncertain: Boolean = false,
)
interface Pcv3OutputCapability {
    fun save(destination: ParcelFileDescriptor): Pcv3OutputResultData
    fun discard(): Pcv3OutputResultData
}

/** Immutable path-free artifact summary exported by the generated gomobile ABI. */
data class Pcv3ArtifactMetadataData(
    val kind: String,
    val role: String,
    val plaintextLength: String,
    val finalStatus: String,
    val rangeCount: String,
    val verifiedCount: String,
    val unverifiedCount: String,
    val missingCount: String,
)

/** One immutable evidence range; every unsigned value remains canonical decimal text. */
data class Pcv3ArtifactRangeData(
    val recordIndex: String,
    val start: String,
    val end: String,
    val status: String,
)

data class Pcv3ArtifactPageData(
    val offsetDecimal: String,
    val ranges: List<Pcv3ArtifactRangeData>,
)

/** Passive inspection only: it grants no save, discard, open, path, or identity action. */
interface Pcv3ArtifactInspectionCapability {
    fun metadata(): Pcv3ArtifactMetadataData?
    fun page(offsetDecimal: String, limit: Int): Pcv3ArtifactPageData?
}
data class Pcv3StartData(val code: String, val operation: Pcv3OperationCapability?)
data class Pcv3RestoredReceiptData(
    val code: String,
    val receiptId: String,
    val operationId: String,
    val snapshot: Pcv3SnapshotData?,
)

/** A bounded PCV3 bridge refusal; raw native diagnostics never cross this boundary. */
internal class Pcv3BridgeFailure(val code: String) : IllegalStateException(code)

/** Native-only transport; tests inject a stateful contract fake at this seam. */
internal interface Pcv3Transport {
    fun start(requestJson: String, password: ByteArray): Pcv3StartData
    fun startStaged(requestJson: String, password: ByteArray, releaseCopies: () -> Boolean): Pcv3StartData =
        start(requestJson, password)
    fun startWithSelection(requestJson: String, password: ByteArray, selection: Pcv3ProviderSelection,
        releaseCopies: (() -> Boolean)?): Pcv3StartData = throw Pcv3BridgeFailure("PCV3_BRIDGE_INPUT_UNAVAILABLE")
    fun restoreReceipt(receipt: String): Pcv3RestoredReceiptData
}

/**
 * Owns the transient Kotlin password representation around a PCV3 native call.
 * A non-empty core code is data, rather than a reason to discard a returned handle:
 * [Pcv3Lifecycle] retains and drains that handle before surfacing the code.
 */
internal class Pcv3Bridge(private val transport: Pcv3Transport) {
    fun start(request: Pcv3StartRequest, password: CharArray, releaseCopies: (() -> Boolean)? = null,
        selection: Pcv3ProviderSelection? = null): Result<Pcv3StartData> {
        val requestJson = when (request) {
            is Pcv3Request -> GoBridge.buildPcv3RequestJson(request)
            is Pcv3WriteRequest -> GoBridge.buildPcv3WriteRequestJson(request, providerPaths = selection != null)
        }
        if (requestJson == null) {
            // A locally refused envelope still zeroes the caller credential.
            password.fill('\u0000')
            return Result.failure(Pcv3BridgeFailure("PCV3_BRIDGE_INVALID_REQUEST"))
        }
        var passwordBytes: ByteArray? = null
        return try {
            passwordBytes = encodePcv3Password(password)
            if (selection != null) Result.success(transport.startWithSelection(requestJson, passwordBytes, selection, releaseCopies))
            else if (releaseCopies == null) Result.success(transport.start(requestJson, passwordBytes))
            else Result.success(transport.startStaged(requestJson, passwordBytes, releaseCopies))
        } catch (_: CharacterCodingException) {
            Result.failure(Pcv3BridgeFailure("PCV3_BRIDGE_INVALID_REQUEST"))
        } catch (_: LinkageError) {
            Result.failure(Pcv3BridgeFailure("PCV3_BRIDGE_FAILURE"))
        } catch (error: CancellationException) {
            throw error
        } catch (error: Pcv3BridgeFailure) {
            Result.failure(Pcv3BridgeFailure(pcv3BridgeCode(error.code)))
        } catch (_: Exception) {
            Result.failure(Pcv3BridgeFailure("PCV3_BRIDGE_FAILURE"))
        } finally {
            password.fill('\u0000')
            passwordBytes?.fill(0)
        }
    }

    fun restoreReceipt(receipt: String): Result<Pcv3RestoredReceiptData> = try {
        Result.success(transport.restoreReceipt(receipt))
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        Result.failure(Pcv3BridgeFailure("PCV3_RECEIPT_INVALID"))
    }
}

private fun encodePcv3Password(password: CharArray): ByteArray =
    password.toUtf8BytesSecure(CodingErrorAction.REPORT)

internal fun pcv3BridgeCode(code: String): String = when (code) {
    "PCV3_BRIDGE_INVALID_REQUEST",
    "PCV3_BRIDGE_INPUT_UNAVAILABLE",
    "PCV3_BRIDGE_KEYFILE_UNAVAILABLE",
    "PCV3_BRIDGE_OPERATION_UNAVAILABLE",
    "PCV3_RECEIPT_INVALID",
    -> code
    else -> "PCV3_BRIDGE_FAILURE"
}

/** Closed, fail-safe projection of the immutable policy state exported by one AAR. */
internal fun readPcv3AndroidPolicyState(
    nativeState: () -> String,
): Pcv3AndroidPolicyState = try {
    when (nativeState()) {
        "configured" -> Pcv3AndroidPolicyState.CONFIGURED
        "unconfigured" -> Pcv3AndroidPolicyState.UNCONFIGURED
        else -> Pcv3AndroidPolicyState.UNCONFIGURED
    }
} catch (_: Exception) {
    Pcv3AndroidPolicyState.UNCONFIGURED
} catch (_: LinkageError) {
    Pcv3AndroidPolicyState.UNCONFIGURED
}

internal fun interface Pcv3JournalCleanupNative {
    fun cleanup(parentPath: String): String
}

internal enum class InputCopyPublication { PUBLISHED, PUBLISHED_ERROR, NOT_PUBLISHED, INDETERMINATE }

/** Only confirmed moved outcomes grant ownership of the final pathname. */
internal fun publishInputCopy(nativePublication: () -> String): InputCopyPublication = try {
    when (nativePublication()) {
        "published" -> InputCopyPublication.PUBLISHED
        "published-error" -> InputCopyPublication.PUBLISHED_ERROR
        "not-published" -> InputCopyPublication.NOT_PUBLISHED
        else -> InputCopyPublication.INDETERMINATE
    }
} catch (error: CancellationException) {
    throw error
} catch (_: Exception) {
    InputCopyPublication.INDETERMINATE
} catch (_: LinkageError) {
    InputCopyPublication.INDETERMINATE
}

/** Closed projection of the Go-owned exact-stage cleanup boundary. */
internal fun cleanupPcv3Journal(
    parentPath: String,
    native: Pcv3JournalCleanupNative,
): Pcv3JournalCleanupState = try {
    when (native.cleanup(parentPath)) {
        "absent" -> Pcv3JournalCleanupState.ABSENT
        "cleaned" -> Pcv3JournalCleanupState.CLEANED
        else -> Pcv3JournalCleanupState.INCOMPLETE
    }
} catch (error: CancellationException) {
    throw error
} catch (_: Exception) {
    Pcv3JournalCleanupState.INCOMPLETE
} catch (_: LinkageError) {
    Pcv3JournalCleanupState.INCOMPLETE
}

private val pcv3SaveResultCodes = setOf(
    "saved",
    "saved-cleanup-incomplete",
    "saved-cleanup-durability-uncertain",
    "save-failed",
    "save-failed-cleanup-incomplete",
    "save-failed-cleanup-durability-uncertain",
    "expired",
)
private val pcv3DiscardResultCodes = setOf(
    "discarded",
    "discard-cleanup-incomplete",
    "discard-cleanup-durability-uncertain",
    "expired",
)

private fun PCV3OutputResult?.toPcv3OutputData(
    allowedCodes: Set<String>,
    failureCode: String,
): Pcv3OutputResultData {
    if (this == null) return Pcv3OutputResultData(failureCode, cleanupIncomplete = true)
    val code = code()
    val cleanupIsIncomplete = cleanupIncomplete()
    val cleanupDurabilityIsUncertain = cleanupDurabilityUncertain()
    val codeRequiresCleanupWarning = code.endsWith("-cleanup-incomplete")
    val codeRequiresCleanupDurabilityWarning = code.endsWith("-cleanup-durability-uncertain")
    if (code !in allowedCodes || codeRequiresCleanupWarning != cleanupIsIncomplete ||
        !cleanupIsIncomplete && codeRequiresCleanupDurabilityWarning != cleanupDurabilityIsUncertain
    ) {
        return Pcv3OutputResultData(failureCode, cleanupIncomplete = true)
    }
    return Pcv3OutputResultData(code, cleanupIsIncomplete, cleanupDurabilityIsUncertain)
}

/** Narrow JNI adapter so JVM custody tests do not need to load the device library. */
internal interface Pcv3OutputNative {
    fun saveFD(descriptor: Long): Pcv3OutputResultData
    fun discard(): Pcv3OutputResultData
}

private class GoMobilePcv3Output(private val native: PCV3Output) : Pcv3OutputNative {
    override fun saveFD(descriptor: Long): Pcv3OutputResultData = native.saveFD(descriptor).toPcv3OutputData(
        allowedCodes = pcv3SaveResultCodes,
        failureCode = "save-failed-cleanup-incomplete",
    )

    override fun discard(): Pcv3OutputResultData = native.discard().toPcv3OutputData(
        allowedCodes = pcv3DiscardResultCodes,
        failureCode = "discard-cleanup-incomplete",
    )
}

/** Linear Kotlin owner around the one Go-owned retained-output capability. */
internal class GoPcv3Output(private val native: Pcv3OutputNative) : Pcv3OutputCapability {
    override fun save(destination: ParcelFileDescriptor): Pcv3OutputResultData {
        val descriptor = try {
            destination.detachFd()
        } catch (error: CancellationException) {
            destination.closeAttachedPcv3Destination()
            throw error
        } catch (_: Exception) {
            destination.closeAttachedPcv3Destination()
            return Pcv3OutputResultData("save-failed-cleanup-incomplete", cleanupIncomplete = true)
        } catch (_: LinkageError) {
            destination.closeAttachedPcv3Destination()
            return Pcv3OutputResultData("save-failed-cleanup-incomplete", cleanupIncomplete = true)
        }

        return try {
            native.saveFD(descriptor.toLong())
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            return Pcv3OutputResultData("save-failed-cleanup-incomplete", cleanupIncomplete = true)
        } catch (_: LinkageError) {
            return Pcv3OutputResultData("save-failed-cleanup-incomplete", cleanupIncomplete = true)
        }
    }

    override fun discard(): Pcv3OutputResultData = try {
        native.discard()
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        Pcv3OutputResultData("discard-cleanup-incomplete", cleanupIncomplete = true)
    } catch (_: LinkageError) {
        Pcv3OutputResultData("discard-cleanup-incomplete", cleanupIncomplete = true)
    }
}

/** Narrow native seam: fresh memory facts are the entire Android authority. */
internal interface Pcv3ResourceChallengeNative {
    fun submit(
        totalRamBytes: Long,
        effectiveAvailableBytes: Long,
        platformThresholdBytes: Long,
        processFootprintBytes: Long,
        processIs64Bit: Boolean,
        lowMemory: Boolean,
    ): Boolean
}

private class GoMobilePcv3ResourceChallenge(
    private val native: PCV3ResourceChallenge,
) : Pcv3ResourceChallengeNative {
    override fun submit(
        totalRamBytes: Long,
        effectiveAvailableBytes: Long,
        platformThresholdBytes: Long,
        processFootprintBytes: Long,
        processIs64Bit: Boolean,
        lowMemory: Boolean,
    ): Boolean = native.submit(
        totalRamBytes,
        effectiveAvailableBytes,
        platformThresholdBytes,
        processFootprintBytes,
        processIs64Bit,
        lowMemory,
    )
}

internal class GoPcv3ResourceChallenge(
    private val native: Pcv3ResourceChallengeNative,
) : Pcv3ResourceChallengeCapability {
    override fun submit(observation: Pcv3AndroidResourceObservation): Boolean = try {
        native.submit(
            observation.totalRamBytes,
            observation.effectiveAvailableBytes,
            observation.platformThresholdBytes,
            observation.processFootprintBytes,
            observation.processIs64Bit,
            observation.lowMemory,
        )
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }
}

/** Narrow generated-AAR seams keep local JVM tests independent of libgojni. */
internal interface Pcv3ArtifactInspectionNative {
    fun kind(): String
    fun role(): String
    fun plaintextLength(): String
    fun finalStatus(): String
    fun rangeCount(): String
    fun verifiedCount(): String
    fun unverifiedCount(): String
    fun missingCount(): String
    fun page(offsetDecimal: String, limit: Long): Pcv3ArtifactPageNative?
}

internal interface Pcv3ArtifactPageNative {
    fun count(): Long
    fun recordIndexAt(index: Long): String
    fun startAt(index: Long): String
    fun endAt(index: Long): String
    fun statusAt(index: Long): String
}

private class GoMobilePcv3ArtifactInspection(
    private val native: PCV3ArtifactInspection,
) : Pcv3ArtifactInspectionNative {
    override fun kind(): String = native.kind()
    override fun role(): String = native.role()
    override fun plaintextLength(): String = native.plaintextLength()
    override fun finalStatus(): String = native.finalStatus()
    override fun rangeCount(): String = native.rangeCount()
    override fun verifiedCount(): String = native.verifiedCount()
    override fun unverifiedCount(): String = native.unverifiedCount()
    override fun missingCount(): String = native.missingCount()
    override fun page(offsetDecimal: String, limit: Long): Pcv3ArtifactPageNative? =
        native.page(offsetDecimal, limit)?.let(::GoMobilePcv3ArtifactPage)
}

private class GoMobilePcv3ArtifactPage(
    private val native: PCV3ArtifactPage,
) : Pcv3ArtifactPageNative {
    override fun count(): Long = native.count()
    override fun recordIndexAt(index: Long): String = native.recordIndexAt(index)
    override fun startAt(index: Long): String = native.startAt(index)
    override fun endAt(index: Long): String = native.endAt(index)
    override fun statusAt(index: Long): String = native.statusAt(index)
}

private val pcv3ArtifactKinds = setOf("partial", "unverified-forensic")
private val pcv3ArtifactRoles = setOf("none", "primary", "backup", "d1-front", "d1-tail")
private val pcv3ArtifactStatuses = setOf("verified", "unverified", "missing")
private const val PCV3_ARTIFACT_PAGE_MAXIMUM = 128

private fun canonicalPcv3Uint(value: String): ULong? {
    if (value == "0") return 0u
    if (value.isEmpty() || value[0] !in '1'..'9' || value.any { it !in '0'..'9' }) return null
    return value.toULongOrNull()?.takeIf { it.toString() == value }
}

private fun exactPcv3CountSum(first: ULong, second: ULong, third: ULong): ULong? {
    if (first > ULong.MAX_VALUE - second) return null
    val partial = first + second
    if (partial > ULong.MAX_VALUE - third) return null
    return partial + third
}

internal fun Pcv3ArtifactMetadataData.isClosedPcv3ArtifactMetadata(): Boolean {
    if (kind !in pcv3ArtifactKinds || role !in pcv3ArtifactRoles || finalStatus !in pcv3ArtifactStatuses) {
        return false
    }
    canonicalPcv3Uint(plaintextLength) ?: return false
    val ranges = canonicalPcv3Uint(rangeCount) ?: return false
    val verified = canonicalPcv3Uint(verifiedCount) ?: return false
    val unverified = canonicalPcv3Uint(unverifiedCount) ?: return false
    val missing = canonicalPcv3Uint(missingCount) ?: return false
    return exactPcv3CountSum(verified, unverified, missing) == ranges
}

internal fun Pcv3ArtifactPageData.isClosedPcv3ArtifactPage(
    expectedOffset: String,
    limit: Int,
): Boolean {
    if (offsetDecimal != expectedOffset || canonicalPcv3Uint(offsetDecimal) == null ||
        limit !in 1..PCV3_ARTIFACT_PAGE_MAXIMUM || ranges.size !in 1..limit
    ) {
        return false
    }
    return ranges.all { range ->
        canonicalPcv3Uint(range.recordIndex) != null &&
            canonicalPcv3Uint(range.start)?.let { start ->
                canonicalPcv3Uint(range.end)?.let { end -> start <= end }
            } == true && range.status in pcv3ArtifactStatuses
    }
}

/** Validates all native fields as one closed unit before exposing immutable data. */
internal class GoPcv3ArtifactInspection(
    private val native: Pcv3ArtifactInspectionNative,
) : Pcv3ArtifactInspectionCapability {
    override fun metadata(): Pcv3ArtifactMetadataData? = try {
        val data = Pcv3ArtifactMetadataData(
            kind = native.kind(),
            role = native.role(),
            plaintextLength = native.plaintextLength(),
            finalStatus = native.finalStatus(),
            rangeCount = native.rangeCount(),
            verifiedCount = native.verifiedCount(),
            unverifiedCount = native.unverifiedCount(),
            missingCount = native.missingCount(),
        )
        data.takeIf(Pcv3ArtifactMetadataData::isClosedPcv3ArtifactMetadata)
    } catch (error: CancellationException) {
        throw error
    } catch (_: Exception) {
        null
    } catch (_: LinkageError) {
        null
    }

    override fun page(offsetDecimal: String, limit: Int): Pcv3ArtifactPageData? {
        canonicalPcv3Uint(offsetDecimal) ?: return null
        if (limit !in 1..PCV3_ARTIFACT_PAGE_MAXIMUM) return null
        return try {
            val page = native.page(offsetDecimal, limit.toLong()) ?: return null
            val count = page.count()
            if (count !in 1..limit.toLong() || count > PCV3_ARTIFACT_PAGE_MAXIMUM) return null
            val ranges = ArrayList<Pcv3ArtifactRangeData>(count.toInt())
            repeat(count.toInt()) { index ->
                val recordIndex = page.recordIndexAt(index.toLong())
                val start = page.startAt(index.toLong())
                val end = page.endAt(index.toLong())
                val status = page.statusAt(index.toLong())
                canonicalPcv3Uint(recordIndex) ?: return null
                val startValue = canonicalPcv3Uint(start) ?: return null
                val endValue = canonicalPcv3Uint(end) ?: return null
                if (startValue > endValue || status !in pcv3ArtifactStatuses) return null
                ranges += Pcv3ArtifactRangeData(recordIndex, start, end, status)
            }
            Pcv3ArtifactPageData(offsetDecimal, ranges.toList()).takeIf {
                it.isClosedPcv3ArtifactPage(offsetDecimal, limit)
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            null
        } catch (_: LinkageError) {
            null
        }
    }
}

internal fun ParcelFileDescriptor.closeAttachedPcv3Destination() {
    try {
        close()
    } catch (_: Exception) {
        // The bounded failure result already records that cleanup is not proven.
    } catch (_: LinkageError) {
        // A stale platform boundary is the same bounded cleanup-uncertain failure.
    }
}

/**
 * Kotlin wrapper for Go mobile bindings.
 * 
 * This bridge connects the Android app to the Go encryption backend
 * through gomobile bindings. The Go mobile package provides all
 * encryption/decryption functionality.
 */
object GoBridge {
    /** Production always uses this immutable gomobile transport. */
    private object NativePcv3Transport : Pcv3Transport {
        override fun start(requestJson: String, password: ByteArray): Pcv3StartData =
            with(GoBridge) { Mobile.startPCV3(requestJson, password).toStartData() }

        override fun startStaged(requestJson: String, password: ByteArray, releaseCopies: () -> Boolean): Pcv3StartData =
            with(GoBridge) { Mobile.startPCV3Staged(requestJson, password, PCV3StagedCopies(releaseCopies)).toStartData() }

        override fun startWithSelection(requestJson: String, password: ByteArray, selection: Pcv3ProviderSelection,
            releaseCopies: (() -> Boolean)?): Pcv3StartData =
            with(GoBridge) { selection.start(requestJson, password, releaseCopies).toStartData() }

        override fun restoreReceipt(receipt: String): Pcv3RestoredReceiptData =
            with(GoBridge) { Mobile.restorePCV3Receipt(receipt).toRestoredData() }
    }

    internal val pcv3Bridge = Pcv3Bridge(NativePcv3Transport)

    /** No raw error, URI, or path is returned across this startup boundary. */
    internal fun cleanupPcv3Journal(parentPath: String): Pcv3JournalCleanupState =
        cleanupPcv3Journal(parentPath, Pcv3JournalCleanupNative { Mobile.cleanupPCV3Journal(it) })

    internal fun publishInputCopy(
        parentPath: String,
        sourceName: String,
        targetName: String,
        device: Long,
        inode: Long,
    ): InputCopyPublication = publishInputCopy {
        Mobile.publishInputCopy(parentPath, sourceName, targetName, device, inode)
    }

    /**
     * One immutable presentation/configuration value for the loaded AAR. Direct
     * StartPCV3 calls still perform their own fresh native admission.
     */
    val pcv3AndroidPolicyState: Pcv3AndroidPolicyState by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        readPcv3AndroidPolicyState { Mobile.pcV3AndroidPolicyState() }
    }

    /**
     * Starts a new operation and returns its ID.
     * This should be called before StartEncrypt or StartDecrypt.
     *
     * @return Result containing the operation ID, or an AppError if the Go binding
     *   fails. A failure is never masked with a fabricated ID: a fake ID would not
     *   exist in the Go operation map, so the next call would fail with a misleading
     *   "operation not found" and hide the real cause.
     */
    fun startOperation(): Result<String> {
        return try {
            Result.success(Mobile.startOperation())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(AppError.fromException(e))
        }
    }
    
    /**
     * Detects if a file should be encrypted or decrypted.
     * @param filePath Path to the file to check
     * @return Result containing true for encrypt, false for decrypt, or error if detection fails
     */
    fun detectOperation(filePath: String): Result<Boolean> {
        return try {
            val result = Mobile.detectOperation(filePath)
            Result.success(result)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            val technicalMessage = e.message ?: e.toString()
            val mapped = AppError.fromGoError(
                errorString = technicalMessage,
                operationType = OperationType.DECRYPT,
                code = e.message.orEmpty(),
            )
            // Return error instead of fallback - Go binding failure is a critical error
            Result.failure(
                if (mapped is AppError.OperationError.PCVUnavailable) {
                    mapped
                } else {
                    AppError.OperationError.GenericOperation(
                        userMessage = "",
                        technicalMessage = "Go binding error: $technicalMessage",
                        messageResId = R.string.error_detect_operation_type_failed,
                    )
                }
            )
        }
    }

    /**
     * Classifies PCV3 content through the Go-owned detector. This is a route
     * signal only: it grants no operation, credential, or output authority.
     */
    fun detectPcv3Route(filePath: String): Result<Pcv3Route> {
        return try {
            Result.success(parsePcv3Route(Mobile.detectPCV3Route(filePath)))
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            Result.failure(
                AppError.OperationError.GenericOperation(
                    userMessage = "",
                    technicalMessage = "PCV3 route unavailable",
                    messageResId = R.string.error_detect_operation_type_failed,
                )
            )
        }
    }

    internal fun parsePcv3Route(route: String): Pcv3Route = when (route) {
        "legacy" -> Pcv3Route.LEGACY
        "normal" -> Pcv3Route.NORMAL
        "unsupported" -> Pcv3Route.UNSUPPORTED
        "invalid" -> Pcv3Route.INVALID
        else -> error("unknown PCV3 route")
    }

    internal fun pcv3NormalFactorHint(filePath: String): Pcv3NormalFactorHint? {
        val hint = Mobile.readPCV3NormalFactorHint(filePath) ?: return null
        val count = hint.keyfileCount()
        val requiresPassword = hint.requiresPassword()
        val ordered = hint.keyfilesOrdered()
        if (count !in 0L..PCV3_MAX_KEYFILES.toLong() || (count == 0L && (!requiresPassword || ordered))) return null
        return Pcv3NormalFactorHint(requiresPassword, count.toInt(), ordered)
    }
    
    /**
     * Starts an encryption operation in the background.
     * 
     * @param operationID Operation ID from startOperation()
     * @param inputFile Path to input file
     * @param outputFile Path to output file
     * @param password Password for encryption as UTF-8 bytes; zeroed before this returns
     * @param options Encryption options
     * @return Result indicating success or failure
     */
    fun startEncrypt(
        operationID: String,
        inputFile: String,
        outputFile: String,
        password: ByteArray,
        options: EncryptOptions,
        inputFiles: List<String> = emptyList(),
        onlyFolders: List<String> = emptyList(),
        onlyFiles: List<String> = emptyList()
    ): Result<Unit> {
        return try {
            // Build JSON request (password is passed separately as bytes, never in JSON)
            val requestJson = buildEncryptRequestJson(
                operationID, inputFile, outputFile, options, inputFiles, onlyFolders, onlyFiles
            )

            // Note: gomobile copies the array across JNI; that transient bridge copy is not reachable for zeroing (intrinsic to the binding).
            val errorMsg = Mobile.startEncrypt(requestJson, password)

            if (errorMsg.isNotEmpty()) {
                // Convert Go error to AppError (operation type unknown here, use generic)
                val appError = AppError.fromGoError(errorMsg, OperationType.ENCRYPT)
                Result.failure(appError)
            } else {
                Result.success(Unit)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(AppError.fromException(e))
        } finally {
            password.fill(0)
        }
    }
    
    /**
     * Starts a decryption operation in the background.
     * 
     * @param operationID Operation ID from startOperation()
     * @param inputFile Path to input file
     * @param outputFile Path to output file
     * @param password Password for decryption as UTF-8 bytes; zeroed before this returns
     * @param options Decryption options
     * @return Result indicating success or failure
     */
    fun startDecrypt(
        operationID: String,
        inputFile: String,
        outputFile: String,
        password: ByteArray,
        options: DecryptOptions
    ): Result<Unit> {
        return try {
            // Build JSON request (password is passed separately as bytes, never in JSON)
            val requestJson = buildDecryptRequestJson(operationID, inputFile, outputFile, options)

            // Note: gomobile copies the array across JNI; that transient bridge copy is not reachable for zeroing (intrinsic to the binding).
            val errorMsg = Mobile.startDecrypt(requestJson, password)

            if (errorMsg.isNotEmpty()) {
                // Convert Go error to AppError
                val appError = AppError.fromGoError(errorMsg, OperationType.DECRYPT, code = errorMsg)
                Result.failure(appError)
            } else {
                Result.success(Unit)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(AppError.fromException(e))
        } finally {
            password.fill(0)
        }
    }

    /**
     * Gets the current progress state for an operation.
     * 
     * @param operationID Operation ID to get progress for
     * @return Result containing ProgressState or error
     */
    fun getProgress(operationID: String): Result<ProgressState> {
        return try {
            val result: GoProgressResult = Mobile.getProgress(operationID)

            Result.success(result.toProgressState())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(AppError.fromException(e))
        }
    }

    internal fun supplyLegacyResourceObservation(operationID: String, reader: Pcv3ResourceObservationReader) {
        try {
            val challenge = Mobile.getLegacyResourceChallenge(operationID) ?: return
            val observation = reader.read() ?: return
            challenge.submit(
                observation.totalRamBytes,
                observation.effectiveAvailableBytes,
                observation.platformThresholdBytes,
                observation.processFootprintBytes,
                observation.processIs64Bit,
                observation.lowMemory,
            )
        } catch (error: CancellationException) {
            throw error
        } catch (_: Exception) {
            // Missing observations cause a resource refusal in Go.
        } catch (_: LinkageError) {
            // A mismatched native bridge cannot grant admission.
        }
    }
    
    /**
     * Cancels a running operation.
     * 
     * @param operationID Operation ID to cancel
     * @return Result containing the canonical terminal state, or an error
     */
    fun cancelOperation(operationID: String): Result<ProgressState> {
        return try {
            val result: GoProgressResult = Mobile.cancelOperation(operationID)
            Result.success(result.toProgressState())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(AppError.fromException(e))
        }
    }

    internal fun GoProgressResult.toProgressState(): ProgressState {
        val statusCode = getStatusCode() ?: ""
        val done = getDone()
        val technicalError = getError() ?: ""
        val errorCode = getCode() ?: ""
        val completed = done && technicalError.isEmpty() && errorCode.isEmpty() &&
            statusCode in listOf(OperationStatus.COMPLETED, OperationStatus.COMPLETED_UNVERIFIED)
        val version = if (completed) legacyVersion(getLegacyVersion()) else ""
        val authenticity = when (getCommentAuthenticity()) {
            "authenticated" -> when {
                !completed -> CommentAuthenticity.UNAVAILABLE
                version.startsWith("v2.") -> CommentAuthenticity.AUTHENTICATED
                else -> CommentAuthenticity.UNVERIFIED
            }
            "unverified" -> if (completed) CommentAuthenticity.UNVERIFIED else CommentAuthenticity.UNAVAILABLE
            else -> CommentAuthenticity.UNAVAILABLE
        }
        return ProgressState(
            status = OperationStatusData(
                code = statusCode,
                speedMiBPerSecond = getStatusSpeedMiBPerSecond(),
                eta = getStatusETA() ?: "",
            ),
            detail = OperationProgressDetail(
                code = getInfoCode() ?: "",
                current = getInfoCurrent(),
                total = getInfoTotal(),
            ),
            progress = getProgress(),
            done = done,
            technicalError = technicalError,
            errorCode = errorCode,
            legacyVersion = version,
            commentAuthenticity = authenticity,
            legacySecurityWarning = legacySecurityWarning(version, getLegacySecurityWarning()),
        )
    }
    
    /**
     * Gets decryption metadata from an encrypted file without decrypting it.
     * This allows the app to determine what credentials and settings were used
     * during encryption.
     * 
     * @param filePath Path to the encrypted file
     * @return Result containing DecryptionInfo or error
     */
    fun getDecryptionInfo(filePath: String): Result<DecryptionInfo> {
        return try {
            val jsonString = Mobile.getDecryptionInfo(filePath)
            Result.success(parseDecryptionInfo(jsonString))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(AppError.fromException(e))
        }
    }

    /**
     * Builds the encryption request JSON sent to Mobile.startEncrypt. The password is
     * intentionally NEVER included here -- it is passed to Mobile as raw bytes and zeroed.
     * Extracted so unit tests verify the REAL serialization instead of re-deriving it.
     */
    internal fun buildEncryptRequestJson(
        operationID: String,
        inputFile: String,
        outputFile: String,
        options: EncryptOptions,
        inputFiles: List<String> = emptyList(),
        onlyFolders: List<String> = emptyList(),
        onlyFiles: List<String> = emptyList()
    ): String = JSONObject().apply {
        put("operationID", operationID)
        put("inputFile", inputFile)
        // Folder/multi-file selection arrays forwarded to the Go core (it zips them).
        // Always present (empty for the single-file path) so the Go side reads a stable shape.
        put("inputFiles", JSONArray().apply { inputFiles.forEach { put(it) } })
        put("onlyFolders", JSONArray().apply { onlyFolders.forEach { put(it) } })
        put("onlyFiles", JSONArray().apply { onlyFiles.forEach { put(it) } })
        put("outputFile", outputFile)
        put("comments", options.comments)
        put("keyfiles", JSONArray().apply { options.keyfiles.forEach { put(it) } })
        put("paranoid", options.paranoid)
        put("reedSolomon", options.reedSolomon)
        put("deniability", options.deniability)
        put("compress", options.compress)
        put("keyfileOrdered", options.keyfileOrdered)
    }.toString()

    /**
     * Builds the decryption request JSON sent to Mobile.startDecrypt. As with encryption,
     * the password is never serialized. Extracted for the same testability reason.
     */
    internal fun buildDecryptRequestJson(
        operationID: String,
        inputFile: String,
        outputFile: String,
        options: DecryptOptions
    ): String = JSONObject().apply {
        put("operationID", operationID)
        put("inputFile", inputFile)
        put("outputFile", outputFile)
        put("keyfiles", JSONArray().apply { options.keyfiles.forEach { put(it) } })
        put("forceDecrypt", options.forceDecrypt)
        put("verifyFirst", options.verifyFirst)
        put("autoUnzip", options.autoUnzip)
        put("sameLevel", options.sameLevel)
        put("recombine", options.recombine)
        put("deniability", options.deniability)
    }.toString()

    /** Builds the exact Go-owned PCV3 envelope; credential bytes never enter JSON. */
    internal fun buildPcv3RequestJson(request: Pcv3Request): String? {
        if (request.d1SuiteHint != null &&
            (request.mode != "force-unverified-d1" ||
                request.d1SuiteHint !in setOf("standard", "paranoid"))
        ) return null
        return JSONObject().apply {
            put("version", 1)
            put("mode", request.mode)
            put("factorPolicy", request.factorPolicy)
            put("keyfileOrder", request.keyfileOrder)
            put("source", request.source)
            put("target", request.target)
            put("keyfiles", JSONArray().apply { request.keyfiles.forEach { put(it) } })
            request.d1SuiteHint?.let { put("d1SuiteHint", it) }
        }.toString()
    }

    /** Mirrors header.MaxCommentLen (D-02 bound source of truth). */
    private const val PCV3_MAX_COMMENT_BYTES = 99999
    private const val PCV3_MAX_KEYFILES = 64
    internal const val PCV3_MAX_PATH_BYTES = 4096
    internal const val PCV3_MAX_SELECTION_PATHS = 4096
    internal const val PCV3_MAX_ENVELOPE_BYTES = 4 * 1024 * 1024

    /**
     * Builds the exact write-shaped PCV3 creation envelope, or null when any field
     * violates the closed creation contract. The native boundary re-validates the same
     * exact field set; this local refusal keeps malformed construction off the wire.
     */
    internal fun buildPcv3WriteRequestJson(request: Pcv3WriteRequest, providerPaths: Boolean = false): String? {
        if (request.mode != "write-normal" && request.mode != "write-d1") return null
        val factorShapeValid = when (request.factorPolicy) {
            "password" -> request.keyfileOrder == "none" && request.keyfiles.isEmpty()
            "keyfiles", "password-and-keyfiles" ->
                (request.keyfileOrder == "ordered" || request.keyfileOrder == "unordered") &&
                    request.keyfiles.isNotEmpty() && request.keyfiles.size <= PCV3_MAX_KEYFILES
            else -> false
        }
        if (!factorShapeValid) return null
        if (request.suite != "standard" && request.suite != "paranoid") return null
        val pathLists = if (providerPaths) listOf(request.keyfiles)
            else listOf(request.keyfiles, request.inputFiles, request.onlyFiles, request.onlyFolders)
        if (pathLists.drop(1).any { it.size > PCV3_MAX_SELECTION_PATHS }) return null
        fun validPath(path: String): Boolean = path.isNotBlank() && '\u0000' !in path &&
            path.length <= PCV3_MAX_PATH_BYTES && path.toByteArray(Charsets.UTF_8).size <= PCV3_MAX_PATH_BYTES
        if (!validPath(request.source) || !validPath(request.target) ||
            pathLists.any { paths -> paths.any { !validPath(it) } }
        ) return null
        if (request.comment.length > PCV3_MAX_COMMENT_BYTES ||
            request.comment.toByteArray(Charsets.UTF_8).size > PCV3_MAX_COMMENT_BYTES
        ) return null
        val json = JSONObject().apply {
            put("version", if (providerPaths) 2 else 1)
            put("mode", request.mode)
            put("factorPolicy", request.factorPolicy)
            put("keyfileOrder", request.keyfileOrder)
            put("source", request.source)
            put("target", request.target)
            put("keyfiles", JSONArray())
            put("comment", request.comment)
            put("suite", request.suite)
            put("payloadRS", request.payloadRS)
            if (!providerPaths) {
                put("inputFiles", JSONArray())
                put("onlyFiles", JSONArray())
                put("onlyFolders", JSONArray())
            }
            put("compress", request.compress)
        }
        // Count each bounded string before allocating the aggregate JSON. JSON escaping
        // is significant (e.g. control characters); raw path length is not a wire bound.
        var remaining = PCV3_MAX_ENVELOPE_BYTES - json.toString().toByteArray(Charsets.UTF_8).size
        for (paths in pathLists) {
            for ((index, path) in paths.withIndex()) {
                remaining -= JSONObject.quote(path).toByteArray(Charsets.UTF_8).size + if (index == 0) 0 else 1
                if (remaining < 0) return null
            }
        }
        json.put("keyfiles", JSONArray(request.keyfiles))
        if (!providerPaths) {
            json.put("inputFiles", JSONArray(request.inputFiles))
            json.put("onlyFiles", JSONArray(request.onlyFiles))
            json.put("onlyFolders", JSONArray(request.onlyFolders))
        }
        return json.toString()
    }

    private fun PCV3StartResult.toStartData(): Pcv3StartData = Pcv3StartData(code(), operation()?.let(::GoPcv3Operation))
    private fun PCV3RestoredReceipt.toRestoredData(): Pcv3RestoredReceiptData = Pcv3RestoredReceiptData(
        code = code(),
        receiptId = receiptID(),
        operationId = operationID(),
        snapshot = snapshot()?.toData(),
    )
    private fun PCV3Snapshot.toData(): Pcv3SnapshotData = Pcv3SnapshotData(
        statusCode = statusCode(),
        statusArgs = bounded(statusArgCount()) { statusArgAt(it) },
        outcome = outcome(),
        stage = stage(),
        code = code(),
        forceProvenance = forceProvenance(),
        d1BootstrapProvenance = d1BootstrapProvenance(),
        detailStage = detailStage(),
        publicationAttempted = publicationAttempted(),
        publicationState = publicationState(),
        publicationStage = publicationStage(),
        publicationCode = publicationCode(),
        diagnostic = diagnostic(),
        completionClass = completionClass(),
        args = bounded(argCount()) { argAt(it) },
        warnings = bounded(warningCount()) { warningAt(it) },
        archivePending = archivePending(),
        archiveReadbackMatched = archiveReadbackMatched(),
        restoredReceipt = restoredReceipt(),
        authenticatedComment = authenticatedComment(),
    )
    private fun bounded(count: Long, at: (Long) -> String): List<String> = (0 until count.coerceIn(0, 8)).map(at)
    private class GoPcv3Operation(private val native: PCV3Operation) : Pcv3OperationCapability {
        override val id get() = native.id()
        override fun snapshot() = native.snapshot().toData()
        override fun consent() = native.consent()?.let(::GoPcv3Consent)
        override fun archive() = native.archive()?.let {
            GoPcv3Archive(GoMobilePcv3Archive(it))
        }
        override fun output() = native.output()?.let { GoPcv3Output(GoMobilePcv3Output(it)) }
        override fun artifactInspection() = native.artifactInspection()?.let {
            GoPcv3ArtifactInspection(GoMobilePcv3ArtifactInspection(it))
        }
        override fun resourceChallenge() = native.resourceChallenge()?.let {
            GoPcv3ResourceChallenge(GoMobilePcv3ResourceChallenge(it))
        }
        override fun cancel() = native.cancel().toData()
        override fun release() = native.release()
    }
    private class GoPcv3Consent(private val native: mobile.PCV3Consent) : Pcv3ConsentCapability {
        override fun mode() = native.mode(); override fun roles() = bounded(native.roleCount()) { native.roleAt(it) }
        override fun choose(role: String) = native.choose(role); override fun refuse() = native.refuse()
    }
    private class GoMobilePcv3Archive(
        private val native: PCV3Archive,
    ) : Pcv3ArchiveNative {
        override fun cancelPreparation() = native.cancelPreparation()
        override fun close(): Pcv3SnapshotData = native.close().toData()

        override fun beginSaf(): Pcv3ArchiveBeginData {
            val begin = native.beginSAF()
            val session = begin.session()?.let(::GoMobilePcv3ArchiveSession)
            return projectPcv3ArchiveBegin(
                capturedSession = session,
                kind = begin::kind,
                code = begin::code,
                snapshot = { begin.snapshot()?.toData() },
            )
        }
    }

    private class GoMobilePcv3ArchiveSession(
        private val native: PCV3ArchiveSession,
    ) : Pcv3ArchiveSessionCapability {
        override fun hostMemoryBudgetBytes(): Long = native.hostMemoryBudgetBytes()
        override fun entryCount(): Long = native.entryCount()

        override fun entry(index: Long): Pcv3ArchiveEntryData? = native.entry(index)?.let {
            Pcv3ArchiveEntryData(
                name = it.name(),
                parentIndex = it.parentIndex(),
                isDirectory = it.isDirectory(),
                size = it.size(),
            )
        }

        override fun confirmCrashReceiptPersisted(receipt: String): Pcv3ArchiveStepData =
            native.confirmCrashReceiptPersisted(receipt).toData()

        override fun attempt(index: Long): Pcv3ArchiveStepData = native.attempt(index).toData()

        override fun ackDirectory(index: Long): Pcv3ArchiveStepData =
            native.ackDirectory(index).toData()

        override fun writeFd(index: Long, descriptor: Long): Pcv3ArchiveStepData =
            native.writeFD(index, descriptor).toData()
        override fun requiresReadback(): Boolean = native.requiresReadback()
        override fun checkDestination(index: Long, descriptor: Long, observation: String): Boolean =
            native.checkDestination(index, descriptor, observation)

        override fun cancel(): Pcv3ArchiveStepData = native.cancel().toData()

        override fun finish(): Pcv3SnapshotData = native.finish().toData()

        override fun abort(): Pcv3SnapshotData = native.abort().toData()
    }

    private fun PCV3ArchiveStep?.toData(): Pcv3ArchiveStepData = if (this == null) {
        Pcv3ArchiveStepData("rejected", -1)
    } else {
        Pcv3ArchiveStepData(kind(), nextIndex())
    }

    /**
     * Parses the decryption-metadata JSON returned by Mobile.getDecryptionInfo. Uses
     * getBoolean/getString, which THROW on a missing field rather than silently
     * defaulting (a missing keyfilesRequired must never be read as false). Extracted so
     * the parser is unit-tested directly.
     */
    internal fun parseDecryptionInfo(jsonString: String): DecryptionInfo {
        val json = JSONObject(jsonString)
        if (json.has("errorCode")) {
            val errorCode = json.getString("errorCode")
            throw AppError.fromGoError(errorCode, OperationType.DECRYPT, code = errorCode)
        }
        val readable = json.getBoolean("readable")
        val comments = json.getString("comments")
        val keyfilesRequired = json.getBoolean("keyfilesRequired")
        val version = legacyVersion(json.opt("version") as? String)
        return DecryptionInfo(
            keyfilesRequired = keyfilesRequired,
            keyfileOrdered = json.getBoolean("keyfileOrdered"),
            reedSolomon = json.getBoolean("reedSolomon"),
            deniability = json.getBoolean("deniability"),
            paranoid = json.getBoolean("paranoid"),
            comments = comments,
            readable = readable,
            version = version,
            // GetDecryptionInfo is a preview; no wire marker can authenticate it.
            commentAuthenticity = if (readable && comments.isNotEmpty()) CommentAuthenticity.UNVERIFIED else CommentAuthenticity.UNAVAILABLE,
            securityWarning = legacySecurityWarning(version, json.opt("securityWarning") as? String,
                keyfilesRequired = keyfilesRequired),
        )
    }

    private val legacyVersionPattern = Regex("^v[12]\\.[0-9]{2}$")

    private fun legacyVersion(value: String?): String =
        value?.takeIf(legacyVersionPattern::matches) ?: ""

    private fun legacySecurityWarning(
        version: String,
        value: String?,
        keyfilesRequired: Boolean = false,
    ): LegacySecurityWarning = when {
        version.startsWith("v1.") -> LegacySecurityWarning.UNAUTHENTICATED_V1_HEADER
        version.startsWith("v2.") && (keyfilesRequired || value == "LEGACY_V2_PASSWORD_ONLY_AUTHENTICATION") ->
            LegacySecurityWarning.V2_PASSWORD_ONLY_AUTHENTICATION
        else -> LegacySecurityWarning.NONE
    }
}
