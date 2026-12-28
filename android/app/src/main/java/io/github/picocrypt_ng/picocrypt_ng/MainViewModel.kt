package io.github.picocrypt_ng.picocrypt_ng

import android.app.Application
import android.content.Context
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.AndroidViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.atomic.AtomicLong

private val nextSelectionGeneration = AtomicLong(System.nanoTime())

internal enum class CreationOption { REED_SOLOMON, PARANOID, DENIABILITY, COMPRESS, KEYFILE_ORDER }

internal class D1CommentClearRequest(private val expected: FormData) {
    fun matches(form: FormData): Boolean = form === expected
}

/**
 * ViewModel for managing form state and UI-related data.
 */
class MainViewModel(
    application: Application,
    private val savedStateHandle: SavedStateHandle
) : AndroidViewModel(application) {
    // Keys for SavedStateHandle (only for process recreation, not persistence)
    private val KEY_SELECTED_FILENAME = "selected_filename"
    private val KEY_COPIED_FILE_PATH = "copied_file_path"
    private val KEY_COMMENTS = "comments"
    
    private val restoredInputPath = (savedStateHandle.get<Any?>(KEY_COPIED_FILE_PATH) as? String)
        ?.takeIf { FileCopyService.isOwnedLegacyInput(application, it) }.orEmpty()

    // Restore only an existing regular copy in the app's input slot.
    private val initialFormData = FormData(
        selectedFilename = if (restoredInputPath.isNotEmpty())
            savedStateHandle.get<Any?>(KEY_SELECTED_FILENAME) as? String ?: "" else "",
        copiedFilePath = restoredInputPath,
        comments = if (restoredInputPath.isNotEmpty())
            savedStateHandle.get<Any?>(KEY_COMMENTS) as? String ?: "" else "",
        passwordInput = CharArray(0), // Never save passwords - use empty CharArray
        confirmPasswordInput = CharArray(0), // Never save passwords - use empty CharArray
        reedSolomon = false, // Always default, no persistence
        paranoid = false, // Always default, no persistence
        deniability = false, // Always default, no persistence
        verifyFirst = false, // Always default, no persistence
        keyfileFilenames = emptyList(), // Always default, no persistence
        keyfileOrdered = false, // Always default, no persistence
        decryptionInfo = null, // Never save decryption info (transient)
        selectionGeneration = nextSelectionGeneration.incrementAndGet(),
    )
    
    private val _formState = MutableStateFlow(initialFormData)
    private var providerSelection: Pair<Long, Pcv3ProviderSelection>? = null

    @Synchronized
    internal fun adoptProviderSelection(data: FormData, selection: Pcv3ProviderSelection): Boolean {
        val current = _formState.value
        if (current.selectionGeneration != data.selectionGeneration || current.hasSelectedInput ||
            current.keyfileMutationPending || current.legacyStartPending || !selection.isReady()
        ) return false
        val generation = nextSelectionGeneration.incrementAndGet()
        providerSelection = generation to selection
        clearSavedForm()
        _formState.value = data.copy(selectionGeneration = generation)
        return true
    }

    @Synchronized
    private fun releaseProviderSelection(cleanup: Boolean = true): Boolean {
        val receipt = providerSelection?.second ?: return false
        providerSelection = null
        if (cleanup) return StagingService.scheduleSelectionCleanup(getApplication(), receipt)
        receipt.close()
        return false
    }

    override fun onCleared() {
        val current = _formState.value
        releaseProviderSelection(cleanup = !legacyOwnsCurrentInput(current))
    }

    private fun legacyOwnsCurrentInput(form: FormData): Boolean =
        form.legacyStartPending ||
            OperationManager.currentOperation.value?.formSelectionGeneration == form.selectionGeneration
    
    val formState: StateFlow<FormData> = _formState.asStateFlow()
    private val _sensitiveInputReset = MutableStateFlow(0L)
    internal val sensitiveInputReset = _sensitiveInputReset.asStateFlow()
    
    // Error state for non-operation errors (file operations, etc.)
    private val _errorMessage = MutableStateFlow<AppError?>(null)
    val errorMessage: StateFlow<AppError?> = _errorMessage.asStateFlow()
    
    /**
     * Sets an error message to be displayed to the user.
     */
    fun setError(error: AppError) {
        _errorMessage.value = error
    }
    
    /**
     * Clears the current error message.
     */
    fun clearError() {
        _errorMessage.value = null
    }

    /** Retains the content-claimed normal PCV3 copy without entering a legacy route. */
    @Synchronized
    fun claimPcv3Normal(
        selectedFilename: String,
        ownedCopyPath: String,
        normalFactorHint: Pcv3NormalFactorHint? = null,
    ): String? = retainPcv3Selection(
        selectedFilename, ownedCopyPath, refusedError = null, normalFactorHint = normalFactorHint,
    )

    @Synchronized
    internal fun adoptStagedPcv3Normal(staged: StagedSelection, generation: Long, hint: Pcv3NormalFactorHint?): Boolean {
        val current = _formState.value
        if (current.selectionGeneration != generation || current.hasSelectedInput ||
            !staged.providerSelection.isReady()
        ) return false
        claimPcv3Normal(staged.displayName, staged.inputFiles.single(), hint)
        providerSelection = _formState.value.selectionGeneration to staged.providerSelection
        return true
    }

    /** Retains bounded refusal metadata and returns every owned copy for immediate cleanup. */
    @Synchronized
    fun retainRefusedPcv3(
        selectedFilename: String,
        ownedCopyPath: String,
        error: AppError.OperationError.PCVUnavailable,
    ): List<String> {
        if (ownedCopyPath.isBlank()) return emptyList()
        val replaced = retainPcv3Selection(selectedFilename, ownedCopyPath, refusedError = error)
        val refused = _formState.value.pcv3OwnedSource?.release()
        return listOfNotNull(replaced, refused).distinct()
    }

    private fun retainPcv3Selection(
        selectedFilename: String,
        ownedCopyPath: String,
        refusedError: AppError.OperationError.PCVUnavailable?,
        normalFactorHint: Pcv3NormalFactorHint? = null,
    ): String? {
        if (ownedCopyPath.isBlank()) {
            return null
        }
        releaseProviderSelection()
        val current = _formState.value
        current.clearPasswords()
        val releasedSource = current.pcv3OwnedSource?.release()
        val selected = current.copy(
            selectedFilename = selectedFilename,
            copiedFilePath = "",
            comments = "",
            passwordInput = CharArray(0),
            confirmPasswordInput = CharArray(0),
            reedSolomon = false,
            paranoid = false,
            deniability = false,
            verifyFirst = false,
            keyfileFilenames = emptyList(),
            keyfileOrdered = false,
            compress = false,
            inputFiles = emptyList(),
            stagingSummary = null,
            onlyFolders = emptyList(),
            onlyFiles = emptyList(),
            selectionKind = SelectionKind.SINGLE_FILE,
            suggestedOutputName = "",
            decryptionInfo = null,
            pcvUnavailable = refusedError != null,
            pcv3Intent = Pcv3OperationIntent(
                format = Pcv3FormatIntent.NORMAL,
                normalFactorHint = normalFactorHint,
            ),
            pcv3OwnedSource = Pcv3OwnedSource(ownedCopyPath),
            selectionGeneration = nextSelectionGeneration.incrementAndGet(),
            keyfileMutationPending = false,
            legacyStartPending = false,
        )

        clearSavedForm()
        _formState.value = selected
        _errorMessage.value = refusedError
        // Replacing an owner with the same deterministic app-private pathname is
        // an ownership handoff, not a request to delete the newly retained bytes.
        return releasedSource?.takeUnless { it == ownedCopyPath }
    }

    /** Moves one already-copied regular legacy candidate into explicit D1 intent. */
    @Synchronized
    fun selectPcv3D1(): Boolean {
        val current = _formState.value
        if (current.isPcv3Selection || current.pcvUnavailable ||
            current.selectionKind != SelectionKind.SINGLE_FILE ||
            current.copiedFilePath.isBlank() || current.inputFiles.isNotEmpty() ||
            current.hasAnyCredentialInput || current.keyfileMutationPending || current.legacyStartPending
        ) {
            return false
        }
        val previousReceipt = providerSelection?.second
        _formState.value = current.copy(
            copiedFilePath = "",
            comments = "",
            reedSolomon = false,
            paranoid = false,
            deniability = false,
            verifyFirst = false,
            keyfileOrdered = false,
            compress = false,
            suggestedOutputName = "",
            decryptionInfo = null,
            pcv3Intent = Pcv3OperationIntent(format = Pcv3FormatIntent.D1),
            pcv3OwnedSource = Pcv3OwnedSource(current.copiedFilePath),
            selectionGeneration = nextSelectionGeneration.incrementAndGet(),
        )
        if (previousReceipt != null) providerSelection = _formState.value.selectionGeneration to previousReceipt
        clearSavedForm()
        _errorMessage.value = null
        return true
    }

    @Synchronized
    fun setPcv3Action(action: Pcv3ActionIntent) {
        updatePcv3Intent {
            if (it.action == action) it else it.copy(action = action, d1SuiteHint = null)
        }
    }

    @Synchronized
    fun setPcv3D1SuiteHint(hint: Pcv3D1SuiteHintIntent?) {
        updatePcv3Intent {
            if (it.allowsD1SuiteHint) it.copy(d1SuiteHint = hint) else it
        }
    }

    @Synchronized
    fun setPcv3FactorPolicy(policy: Pcv3FactorPolicyIntent) {
        updatePcv3Intent { current ->
            val currentUsesKeyfiles = current.factorPolicy == Pcv3FactorPolicyIntent.KEYFILES_ONLY ||
                current.factorPolicy == Pcv3FactorPolicyIntent.PASSWORD_AND_KEYFILES
            val nextUsesKeyfiles = policy == Pcv3FactorPolicyIntent.KEYFILES_ONLY ||
                policy == Pcv3FactorPolicyIntent.PASSWORD_AND_KEYFILES
            current.copy(
                factorPolicy = policy,
                keyfileOrder = if (currentUsesKeyfiles && nextUsesKeyfiles) current.keyfileOrder else null,
            )
        }
    }

    @Synchronized
    fun setPcv3KeyfileOrder(order: Pcv3KeyfileOrderIntent?) {
        updatePcv3Intent { current ->
            if (current.factorPolicy == Pcv3FactorPolicyIntent.PASSWORD_ONLY) current
            else current.copy(keyfileOrder = order)
        }
    }

    private inline fun updatePcv3Intent(transform: (Pcv3OperationIntent) -> Pcv3OperationIntent) {
        val current = _formState.value
        val intent = current.pcv3Intent ?: return
        if (current.pcvUnavailable || current.pcv3OwnedSource?.isAvailable() != true) return
        _formState.value = current.copy(pcv3Intent = transform(intent))
        clearSavedForm()
    }

    /**
     * Atomically validates and transfers one strict PCV3 request. The source path
     * crosses Kotlin only inside [Pcv3Request], and the original mutable password
     * buffer becomes the caller's owner. A stale second take always returns null.
     */
    @Synchronized
    fun takePcv3Operation(target: String, shortcutSelection: Long? = null): Pcv3OperationTransfer? {
        val selected = _formState.value
        val current = if (shortcutSelection == null) {
            selected
        } else {
            if (selected.selectionGeneration != shortcutSelection) return null
            selected.withPcv3ShortcutIntent() ?: return null
        }
        val intent = current.pcv3Intent ?: return null
        val mode = intent.goModeOrNull() ?: return null
        val factorPolicy = intent.factorPolicyCodeOrNull() ?: return null
        val keyfileOrder = intent.keyfileOrderCodeOrNull() ?: return null
        if (target.isBlank() || !current.canStartOperation) return null
        val source = current.pcv3OwnedSource?.take() ?: return null
        val receipt = providerSelection?.second
        providerSelection = null

        val password = current.passwordInput
        current.confirmPasswordInput.fill('\u0000')
        val transfer = Pcv3OperationTransfer(
            intent = intent,
            request = Pcv3Request(
                mode = mode,
                factorPolicy = factorPolicy,
                keyfileOrder = keyfileOrder,
                source = source,
                target = target,
                keyfiles = current.keyfileFilenames.map(KeyfileInfo::internalPath),
                d1SuiteHint = intent.d1SuiteHintCodeOrNull(),
            ),
            password = password,
            providerSelection = receipt,
        )

        _formState.value = current.copy(
            selectedFilename = "",
            copiedFilePath = "",
            comments = "",
            passwordInput = CharArray(0),
            confirmPasswordInput = CharArray(0),
            keyfileFilenames = emptyList(),
            inputFiles = emptyList(),
            stagingSummary = null,
            onlyFolders = emptyList(),
            onlyFiles = emptyList(),
            suggestedOutputName = "",
            decryptionInfo = null,
            pcvUnavailable = false,
            pcv3Intent = null,
            pcv3OwnedSource = null,
            selectionGeneration = nextSelectionGeneration.incrementAndGet(),
        )
        clearSavedForm()
        _errorMessage.value = null
        return transfer
    }
    
    /**
     * Atomically validates and transfers one strict PCV3 creation request built from
     * the legacy-shaped encrypt form. Ownership of the copied source and password
     * buffer moves to the caller exactly as in [takePcv3Operation].
     */
    @Synchronized
    fun takePcv3CreateOperation(target: String): Pcv3OperationTransfer? {
        val current = _formState.value
        if (!current.isPcv3Creation || target.isBlank() || !current.canStartOperation) return null
        val factorPolicy = when {
            current.hasPassword && current.hasKeyfiles -> Pcv3FactorPolicyIntent.PASSWORD_AND_KEYFILES
            current.hasPassword -> Pcv3FactorPolicyIntent.PASSWORD_ONLY
            current.hasKeyfiles -> Pcv3FactorPolicyIntent.KEYFILES_ONLY
            else -> return null
        }
        val keyfileOrder = when (factorPolicy) {
            Pcv3FactorPolicyIntent.PASSWORD_ONLY -> null
            Pcv3FactorPolicyIntent.KEYFILES_ONLY,
            Pcv3FactorPolicyIntent.PASSWORD_AND_KEYFILES,
            -> if (current.keyfileOrdered) Pcv3KeyfileOrderIntent.SELECTED else Pcv3KeyfileOrderIntent.ANY
        }
        val intent = Pcv3OperationIntent(
            format = if (current.deniability) Pcv3FormatIntent.D1 else Pcv3FormatIntent.NORMAL,
            action = Pcv3ActionIntent.CREATE,
            factorPolicy = factorPolicy,
            keyfileOrder = keyfileOrder,
        )
        val mode = intent.goModeOrNull() ?: return null
        val factorPolicyCode = intent.factorPolicyCodeOrNull() ?: return null
        val keyfileOrderCode = intent.keyfileOrderCodeOrNull() ?: return null

        val request = Pcv3WriteRequest(
            mode = mode,
            factorPolicy = factorPolicyCode,
            keyfileOrder = keyfileOrderCode,
            source = current.copiedFilePath.ifEmpty { current.inputFiles.firstOrNull() ?: return null },
            target = target,
            keyfiles = current.keyfileFilenames.map(KeyfileInfo::internalPath),
            comment = current.comments,
            suite = if (current.paranoid) "paranoid" else "standard",
            payloadRS = current.reedSolomon,
            inputFiles = current.inputFiles, onlyFiles = current.onlyFiles, onlyFolders = current.onlyFolders, compress = current.compress,
        )
        // Refuse before clearing either credential buffer or transferring staged paths.
        if (GoBridge.buildPcv3WriteRequestJson(request, providerPaths = true) == null) {
            _errorMessage.value = AppError.OperationError.GenericOperation(
                userMessage = "",
                technicalMessage = "PCV3_BRIDGE_INVALID_REQUEST",
                messageResId = R.string.pcv3_request_too_large,
            )
            return null
        }
        val owner = providerSelection
        if (owner == null || owner.first != current.selectionGeneration || !owner.second.isReady()) {
            _errorMessage.value = AppError.fromException(Pcv3BridgeFailure("PCV3_BRIDGE_INPUT_UNAVAILABLE"))
            return null
        }
        val directArchive = current.stagingSummary?.directArchive == true
        if (directArchive && (current.deniability || current.compress)) {
            _errorMessage.value = AppError.OperationError.GenericOperation(
                userMessage = "",
                technicalMessage = "PCV3_RESOURCE_LIMIT",
                messageResId = R.string.selection_direct_archive,
            )
            return null
        }
        if (!directArchive && (current.compress || request.inputFiles.size > 1 || request.onlyFolders.isNotEmpty())) {
            val portable = try {
                owner.second.canCompress()
            } catch (_: LinkageError) {
                _errorMessage.value = AppError.fromException(Pcv3BridgeFailure("PCV3_BRIDGE_FAILURE"))
                return null
            }
            if (!portable) {
                _errorMessage.value = AppError.OperationError.GenericOperation(
                    userMessage = "",
                    technicalMessage = "PCV3_BRIDGE_INVALID_REQUEST",
                    messageResId = R.string.pcv3_compress_name_unavailable,
                )
                return null
            }
        }
        providerSelection = null
        val password = current.passwordInput
        current.confirmPasswordInput.fill('\u0000')
        val transfer = Pcv3OperationTransfer(
            intent = intent,
            request = request,
            password = password,
            providerSelection = owner.second,
            createName = if (current.deniability) {
                current.selectedFilename
            } else {
                current.suggestedOutputNameFor(OperationType.ENCRYPT)
            },
        )

        _formState.value = current.copy(
            selectedFilename = "",
            copiedFilePath = "",
            comments = "",
            passwordInput = CharArray(0),
            confirmPasswordInput = CharArray(0),
            reedSolomon = false,
            paranoid = false,
            deniability = false,
            keyfileFilenames = emptyList(),
            keyfileOrdered = false,
            compress = false,
            inputFiles = emptyList(),
            stagingSummary = null,
            onlyFiles = emptyList(),
            onlyFolders = emptyList(),
            selectionKind = SelectionKind.SINGLE_FILE,
            suggestedOutputName = "",
            decryptionInfo = null,
            selectionGeneration = nextSelectionGeneration.incrementAndGet(),
        )
        clearSavedForm()
        _errorMessage.value = null
        return transfer
    }

    @Synchronized
    internal fun beginKeyfileMutation(expectedSelection: Long): Long? {
        val current = _formState.value
        if (current.selectionGeneration != expectedSelection || current.pcvUnavailable ||
            current.keyfileMutationPending || current.legacyStartPending
        ) return null
        val version = current.keyfileMutationVersion + 1
        _formState.value = current.copy(keyfileMutationVersion = version, keyfileMutationPending = true)
        return version
    }

    @Synchronized
    internal fun ownsKeyfileMutation(selection: Long, version: Long): Boolean {
        val current = _formState.value
        return current.selectionGeneration == selection && current.keyfileMutationVersion == version &&
            current.keyfileMutationPending
    }

    @Synchronized
    internal fun finishKeyfileMutation(
        selection: Long,
        version: Long,
        added: KeyfileInfo? = null,
        cleared: Boolean = false,
        error: AppError? = null,
    ): Boolean {
        if (!ownsKeyfileMutation(selection, version)) return false
        val current = _formState.value
        val files = when {
            added != null -> current.keyfileFilenames + added
            cleared -> emptyList()
            else -> current.keyfileFilenames
        }
        _formState.value = current.copy(keyfileFilenames = files, keyfileMutationPending = false)
        if (error != null) _errorMessage.value = error
        return true
    }

    @Synchronized
    internal fun takeLegacyDecryptOperation(expected: FormData): FormData? {
        val current = _formState.value
        if (expected !== current || !current.isDecrypt || !current.canStartOperation) return null
        val selection = nextSelectionGeneration.incrementAndGet()
        val snapshot = current.copy(
            selectionGeneration = selection,
            passwordInput = current.passwordInput.copyOf(),
            confirmPasswordInput = current.confirmPasswordInput.copyOf(),
            keyfileFilenames = current.keyfileFilenames.toList(),
        )
        _formState.value = current.copy(
            selectionGeneration = selection,
            legacyStartPending = true,
        )
        return snapshot
    }

    @Synchronized
    internal fun finishLegacyDecryptStart(selection: Long) {
        val current = _formState.value
        if (current.selectionGeneration == selection) {
            _formState.value = current.copy(legacyStartPending = false)
        }
    }

    @Synchronized
    internal fun clearLegacyForm(operation: OperationState?, clearFiles: Boolean) {
        if (operation?.formSelectionGeneration == _formState.value.selectionGeneration) {
            finishLegacyDecryptStart(_formState.value.selectionGeneration)
            clearSensitiveData(clearFiles)
        }
    }

    private fun FormData.acceptsCreationEdit(displayed: FormData, allowOneModeSwitch: Boolean = false): Boolean {
        if (!isPcv3Creation || selectionGeneration != displayed.selectionGeneration) return false
        if (deniability == displayed.deniability) return commentSession == displayed.commentSession
        // Independent clicks can straddle one mode switch before recomposition, never a round trip.
        return allowOneModeSwitch && commentSession == displayed.commentSession + 1
    }

    @Synchronized
    internal fun updateComments(editor: FormData, text: String) {
        val current = _formState.value
        if (!current.acceptsCreationEdit(editor)) return
        val next = current.copy(comments = text)
        _formState.value = next
        persistFormData(next)
    }

    /**
     * Apply only the clicked option to the latest form. A non-null result
     * requires confirmation before discarding the current D1 comment.
     */
    @Synchronized
    internal fun setCreationOption(displayed: FormData, option: CreationOption, enabled: Boolean): D1CommentClearRequest? {
        val current = _formState.value
        if (!current.acceptsCreationEdit(displayed, allowOneModeSwitch = option != CreationOption.DENIABILITY)) return null
        val next = when (option) {
            CreationOption.REED_SOLOMON -> current.copy(reedSolomon = enabled)
            CreationOption.PARANOID -> current.copy(paranoid = enabled)
            CreationOption.COMPRESS -> current.copy(compress = enabled)
            CreationOption.KEYFILE_ORDER -> {
                if (current.keyfileMutationVersion != displayed.keyfileMutationVersion ||
                    current.keyfileMutationPending != displayed.keyfileMutationPending || !current.hasKeyfiles
                ) return null
                current.copy(keyfileOrdered = enabled)
            }
            CreationOption.DENIABILITY -> {
                if (!enabled && current.deniability && current.comments.isNotEmpty()) {
                    return D1CommentClearRequest(current)
                }
                current.copy(deniability = enabled)
            }
        }
        updateFormData(next)
        return null
    }

    @Synchronized
    internal fun clearCommentAndSwitchToNormal(request: D1CommentClearRequest) {
        // Confirm only the exact form shown when the user requested the switch.
        val current = _formState.value
        if (!request.matches(current) || !current.isPcv3Creation || !current.deniability ||
            current.comments.isEmpty()
        ) return
        val next = current.copy(deniability = false, comments = "", commentSession = current.commentSession + 1)
        _formState.value = next
        persistFormData(next)
    }

    /**
     * Updates the form data with new values.
     * Only saves minimal fields to SavedStateHandle for process recreation.
     * Advanced settings and keyfile settings are NOT persisted.
     */
    @Synchronized
    fun updateFormData(newData: FormData) {
        val current = _formState.value
        if (newData.selectionGeneration != 0L && newData.selectionGeneration != current.selectionGeneration) return
        // A callback from before a mode switch must never restore discarded text,
        // even after a round trip back to the same mode on the same input.
        if (current.isPcv3Creation) {
            if (newData.commentSession != current.commentSession || newData.comments != current.comments) return
            if (current.deniability && !newData.deniability && current.comments.isNotEmpty()) return
        }
        if (providerSelection != null && (newData.selectedFilename != current.selectedFilename ||
                newData.copiedFilePath != current.copiedFilePath || newData.inputFiles != current.inputFiles ||
                newData.onlyFiles != current.onlyFiles || newData.onlyFolders != current.onlyFolders ||
                newData.selectionKind != current.selectionKind || newData.stagingSummary != current.stagingSummary)
        ) return
        if (newData.keyfileMutationVersion != current.keyfileMutationVersion ||
            newData.keyfileMutationPending != current.keyfileMutationPending || current.legacyStartPending
        ) return
        if (current.isPcv3Selection) {
            // Generic UI copies are needed only for the existing keyfile picker. Route,
            // format, action, factor policy, refusal, and source ownership stay behind
            // their explicit transitions and cannot be changed by a stale FormData copy.
            if (current.pcvUnavailable || newData.pcv3OwnedSource !== current.pcv3OwnedSource) {
                return
            }
            _formState.value = current.copy(keyfileFilenames = newData.keyfileFilenames)
            clearSavedForm()
            return
        }
        // A generic legacy update cannot mint a claimed/refused PCV3 route.
        if (newData.pcv3Intent != null || newData.pcv3OwnedSource != null || newData.pcvUnavailable) {
            return
        }
        val next = if (newData.copiedFilePath != current.copiedFilePath ||
            newData.selectedFilename != current.selectedFilename || newData.inputFiles != current.inputFiles
        ) {
            newData.copy(
                selectionGeneration = nextSelectionGeneration.incrementAndGet(),
                keyfileMutationPending = false,
            )
        } else newData.copy(
            selectionGeneration = current.selectionGeneration,
            commentSession = if (current.deniability == newData.deniability) current.commentSession
                else current.commentSession + 1,
        )
        _formState.value = next
        persistFormData(next)
        // Note: passwordInput, confirmPasswordInput, decryptionInfo, advanced settings, 
        // and keyfile settings are NOT saved
    }
    
    /**
     * Updates password fields atomically to prevent race conditions.
     * Uses StateFlow.update() to ensure thread-safe updates.
     * 
     * @param password Fresh caller-owned password, consumed and wiped, or null to keep current
     * @param confirmPassword Fresh caller-owned confirmation, consumed and wiped, or null to keep current
     */
    @Synchronized
    fun updatePasswords(
        password: CharArray? = null,
        confirmPassword: CharArray? = null,
        pcv3Selection: Long? = null,
    ) {
        try {
            if (pcv3Selection != null && _formState.value.selectionGeneration != pcv3Selection) return
            if (_formState.value.isPcv3Selection && _formState.value.pcvUnavailable) return
            _formState.update { current ->
                // Store references to old password arrays for clearing
                val oldPassword = current.passwordInput
                val oldConfirm = current.confirmPasswordInput
            
                // Create new FormData with updated passwords (using copyOf to create new arrays)
                val updated = current.copy(
                    passwordInput = password?.copyOf() ?: current.passwordInput,
                    confirmPasswordInput = confirmPassword?.copyOf() ?: current.confirmPasswordInput
                )
            
                // Clear old password arrays if they're being replaced
                // We clear the old arrays since we've created new copies
                if (password != null) {
                    oldPassword.fill('\u0000')
                }
                if (confirmPassword != null) {
                    oldConfirm.fill('\u0000')
                }
            
                updated
            }
        
            // Update SavedStateHandle (passwords are not saved, but other fields might have changed)
            persistFormData(_formState.value)
        } finally {
            password?.fill('\u0000')
            confirmPassword?.fill('\u0000')
        }
    }
    
    /**
     * Clears sensitive fields from FormData while preserving convenience settings.
     * Explicitly zeros password arrays for security.
     * @param clearFiles If true, also clears file selections and keyfiles
     */
    @Synchronized
    fun clearSensitiveData(clearFiles: Boolean = true): String? {
        val current = _formState.value
        val releasedSource = if (clearFiles) current.pcv3OwnedSource?.release() else null
        var cleanupScheduled = false
        
        // Clear and zero password arrays
        current.clearPasswords()
        
        // Always clear passwords (create new empty arrays)
        var cleared = current.copy(
            passwordInput = CharArray(0),
            confirmPasswordInput = CharArray(0),
            pcv3Intent = current.pcv3Intent?.copy(d1SuiteHint = null),
        )
        
        // Conditionally clear files
        if (clearFiles) {
            cleanupScheduled = releaseProviderSelection(cleanup = !legacyOwnsCurrentInput(current))
            cleared = cleared.copy(
                selectedFilename = "",
                copiedFilePath = "",
                comments = "",
                keyfileFilenames = emptyList(),
                inputFiles = emptyList(),
                stagingSummary = null,
                onlyFolders = emptyList(),
                onlyFiles = emptyList(),
                selectionKind = SelectionKind.SINGLE_FILE,
                suggestedOutputName = "",
                decryptionInfo = null,
                pcvUnavailable = false,
                pcv3Intent = null,
                pcv3OwnedSource = null,
                selectionGeneration = nextSelectionGeneration.incrementAndGet(),
                keyfileMutationPending = false,
                legacyStartPending = false,
            )
        }
        
        _formState.value = cleared
        _sensitiveInputReset.value += 1
        persistFormData(cleared)
        return releasedSource.takeUnless { cleanupScheduled }
    }
    
    /**
     * Resets the form to default values. Used when a new file is selected.
     * Clears all fields including comments, passwords, advanced settings, and keyfiles.
     * Explicitly zeros password arrays for security.
     */
    @Synchronized
    fun resetFormToDefaults(): List<String> {
        val current = _formState.value
        val cleanupScheduled = releaseProviderSelection(cleanup = !legacyOwnsCurrentInput(current))
        val pcv3Source = current.pcv3OwnedSource?.release()
        val releasedSources = buildList {
            if (!cleanupScheduled) {
                current.copiedFilePath.takeIf(String::isNotBlank)?.let(::add)
                pcv3Source?.let(::add)
            }
        }.distinct()
        
        // Clear and zero existing password arrays
        current.clearPasswords()
        
        val reset = current.copy(
            selectedFilename = "",
            copiedFilePath = "",
            comments = "",
            passwordInput = CharArray(0),
            confirmPasswordInput = CharArray(0),
            reedSolomon = false,
            paranoid = false,
            deniability = false,
            verifyFirst = false,
            keyfileFilenames = emptyList(),
            keyfileOrdered = false,
            compress = false,
            inputFiles = emptyList(),
            stagingSummary = null,
            onlyFolders = emptyList(),
            onlyFiles = emptyList(),
            selectionKind = SelectionKind.SINGLE_FILE,
            suggestedOutputName = "",
            decryptionInfo = null,
            pcvUnavailable = false,
            pcv3Intent = null,
            pcv3OwnedSource = null,
            selectionGeneration = nextSelectionGeneration.incrementAndGet(),
            keyfileMutationPending = false,
            legacyStartPending = false,
        )
        _formState.value = reset
        _sensitiveInputReset.value += 1
        persistFormData(reset)
        return releasedSources
    }

    private fun persistFormData(data: FormData) {
        if (providerSelection != null || data.isPcv3Selection || data.pcvUnavailable) {
            clearSavedForm()
            return
        }
        // Only convenience fields survive process recreation. Intent, credentials,
        // keyfiles, source ownership, and advanced options never do.
        savedStateHandle[KEY_SELECTED_FILENAME] = data.selectedFilename
        savedStateHandle[KEY_COPIED_FILE_PATH] = data.copiedFilePath
        if (data.deniability) savedStateHandle.remove<String>(KEY_COMMENTS)
        else savedStateHandle[KEY_COMMENTS] = data.comments
    }

    private fun clearSavedForm() {
        savedStateHandle.remove<String>(KEY_SELECTED_FILENAME)
        savedStateHandle.remove<String>(KEY_COPIED_FILE_PATH)
        savedStateHandle.remove<String>(KEY_COMMENTS)
    }
}
