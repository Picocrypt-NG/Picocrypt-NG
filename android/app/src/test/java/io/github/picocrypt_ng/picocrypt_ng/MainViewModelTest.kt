package io.github.picocrypt_ng.picocrypt_ng

import android.app.Application
import androidx.arch.core.executor.testing.InstantTaskExecutorRule
import androidx.lifecycle.SavedStateHandle
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import io.github.picocrypt_ng.picocrypt_ng.testutils.TestDataBuilders
import io.mockk.mockk
import io.mockk.every
import java.io.File
import kotlin.io.path.createTempDirectory

/**
 * Unit tests for MainViewModel.
 */
class MainViewModelTest {
    
    @get:Rule
    val instantTaskExecutorRule = InstantTaskExecutorRule()
    
    private lateinit var mockApplication: Application
    private lateinit var savedStateHandle: SavedStateHandle
    private lateinit var viewModel: MainViewModel
    
    @Before
    fun setUp() {
        mockApplication = mockk<Application>(relaxed = true)
        savedStateHandle = SavedStateHandle()
        viewModel = MainViewModel(mockApplication, savedStateHandle)
    }
    
    @Test
    fun pendingKeyfileBlocksLegacyRequestUntilSelectedFactorsAreReady() {
        val first = KeyfileInfo("/private/first", "first.key")
        val second = KeyfileInfo("/private/second", "second.key")
        viewModel.updateFormData(TestDataBuilders.createDecryptFormData(keyfiles = listOf(first)))
        val staleForm = viewModel.formState.value
        val selection = staleForm.selectionGeneration
        val mutation = requireNotNull(viewModel.beginKeyfileMutation(selection))

        assertNull(viewModel.takeLegacyDecryptOperation(staleForm))
        assertNull(viewModel.takeLegacyDecryptOperation(viewModel.formState.value))
        assertTrue(viewModel.finishKeyfileMutation(selection, mutation, added = second))
        assertNull(viewModel.takeLegacyDecryptOperation(staleForm))

        val accepted = requireNotNull(viewModel.takeLegacyDecryptOperation(viewModel.formState.value))
        assertEquals(listOf(first, second), accepted.keyfileFilenames)
        accepted.clearPasswords()
        assertTrue(viewModel.formState.value.hasPassword)
    }

    @Test
    fun `formState is initialized with empty defaults`() = runTest {
        val formState = viewModel.formState.first()
        
        assertEquals("", formState.selectedFilename)
        assertEquals("", formState.copiedFilePath)
        assertEquals("", formState.comments)
        assertEquals(0, formState.passwordInput.size)
        assertEquals(0, formState.confirmPasswordInput.size)
        assertEquals(false, formState.reedSolomon)
        assertEquals(false, formState.paranoid)
        assertEquals(false, formState.deniability)
        assertEquals(emptyList<KeyfileInfo>(), formState.keyfileFilenames)
        assertEquals(false, formState.keyfileOrdered)
        assertNull(formState.decryptionInfo)
    }
    
    @Test
    fun `formState restores from SavedStateHandle`() = runTest {
        val root = createTempDirectory("viewmodel-restore-").toFile()
        val input = File(root, "picocrypt_files/input_file.txt").apply {
            parentFile!!.mkdirs(); writeText("owned copied input")
        }
        every { mockApplication.filesDir } returns root
        savedStateHandle["selected_filename"] = "test.txt"
        savedStateHandle["copied_file_path"] = input.path
        savedStateHandle["comments"] = "Test comments"
        try {
            val restoredViewModel = MainViewModel(mockApplication, savedStateHandle)
            val formState = restoredViewModel.formState.first()
            assertEquals("test.txt", formState.selectedFilename)
            assertEquals(input.path, formState.copiedFilePath)
            assertEquals("Test comments", formState.comments)
            assertEquals(0, formState.passwordInput.size)
            assertEquals(0, formState.confirmPasswordInput.size)
            restoredViewModel.updatePasswords("public fixture".toCharArray(), "public fixture".toCharArray())
            val ready = restoredViewModel.formState.value
            assertTrue(ready.canStartOperation)
            assertNull(restoredViewModel.takePcv3CreateOperation(File(root, "encrypted.pcv").path))
            assertEquals("PCV3_BRIDGE_INPUT_UNAVAILABLE", restoredViewModel.errorMessage.value?.technicalMessage)
            assertSame(ready, restoredViewModel.formState.value)
        } finally { root.deleteRecursively() }
    }
    
    @Test
    fun `updateFormData updates form state`() = runTest {
        val newFormData = TestDataBuilders.createEncryptFormData(
            selectedFilename = "newfile.txt",
            copiedFilePath = "/new/path.txt",
            comments = "New comments"
        )
        
        viewModel.updateFormData(newFormData)
        
        val formState = viewModel.formState.first()
        assertEquals("newfile.txt", formState.selectedFilename)
        assertEquals("/new/path.txt", formState.copiedFilePath)
        assertEquals("New comments", formState.comments)
    }
    
    @Test
    fun `updateFormData saves to SavedStateHandle`() = runTest {
        val newFormData = TestDataBuilders.createEncryptFormData(
            selectedFilename = "saved.txt",
            copiedFilePath = "/saved/path.txt",
            comments = "Saved comments"
        )
        
        viewModel.updateFormData(newFormData)
        
        assertEquals("saved.txt", savedStateHandle.get<String>("selected_filename"))
        assertEquals("/saved/path.txt", savedStateHandle.get<String>("copied_file_path"))
        assertEquals("Saved comments", savedStateHandle.get<String>("comments"))
    }
    
    @Test
    fun `updateFormData does not save passwords to SavedStateHandle`() = runTest {
        val newFormData = TestDataBuilders.createEncryptFormData(
            password = "secretpassword",
            confirmPassword = "secretpassword"
        )
        
        viewModel.updateFormData(newFormData)
        
        // Passwords should not be in SavedStateHandle
        assertNull(savedStateHandle.get<String>("passwordInput"))
        assertNull(savedStateHandle.get<String>("confirmPasswordInput"))
    }
    
    @Test
    fun `updatePasswords updates password fields`() = runTest {
        val password = "newpassword".toCharArray()
        val confirmPassword = "newpassword".toCharArray()
        
        viewModel.updatePasswords(password, confirmPassword)
        
        val formState = viewModel.formState.first()
        assertTrue("Password should be updated", formState.passwordInput.contentEquals("newpassword".toCharArray()))
        assertTrue("Confirm password should be updated", formState.confirmPasswordInput.contentEquals("newpassword".toCharArray()))
    }
    
    @Test
    fun `updatePasswords consumes caller arrays and retains independent values`() = runTest {
        val password = "edited secret".toCharArray()
        val confirmation = "confirmation secret".toCharArray()

        viewModel.updatePasswords(password, confirmation)

        assertTrue("Transferred password must be wiped", password.all { it == '\u0000' })
        assertTrue("Transferred confirmation must be wiped", confirmation.all { it == '\u0000' })
        assertArrayEquals("edited secret".toCharArray(), viewModel.formState.value.passwordInput)
        assertArrayEquals("confirmation secret".toCharArray(), viewModel.formState.value.confirmPasswordInput)
        assertNotSame(password, viewModel.formState.value.passwordInput)
        assertNotSame(confirmation, viewModel.formState.value.confirmPasswordInput)
    }

    @Test
    fun `updatePasswords clears old password arrays`() = runTest {
        val oldPassword = "oldpassword".toCharArray()
        val oldConfirm = "oldpassword".toCharArray()
        
        viewModel.updatePasswords(oldPassword, oldConfirm)
        
        val newPassword = "newpassword".toCharArray()
        val newConfirm = "newpassword".toCharArray()
        
        // Store references before update
        val formStateBefore = viewModel.formState.first()
        val oldPasswordRef = formStateBefore.passwordInput
        val oldConfirmRef = formStateBefore.confirmPasswordInput
        
        viewModel.updatePasswords(newPassword, newConfirm)
        
        // Old arrays should be cleared
        assertTrue("Old password should be cleared", oldPasswordRef.all { it == '\u0000' })
        assertTrue("Old confirm password should be cleared", oldConfirmRef.all { it == '\u0000' })
    }
    
    @Test
    fun `updatePasswords updates only password when confirmPassword is null`() = runTest {
        val password = "password".toCharArray()
        
        viewModel.updatePasswords(password, null)
        
        val formState = viewModel.formState.first()
        assertTrue("Password should be updated", formState.passwordInput.contentEquals("password".toCharArray()))
        // Confirm password should remain unchanged (empty in this case)
        assertEquals(0, formState.confirmPasswordInput.size)
    }
    
    @Test
    fun `updatePasswords updates only confirmPassword when password is null`() = runTest {
        val confirmPassword = "confirm".toCharArray()
        
        viewModel.updatePasswords(null, confirmPassword)
        
        val formState = viewModel.formState.first()
        // Password should remain unchanged (empty in this case)
        assertEquals(0, formState.passwordInput.size)
        assertTrue("Confirm password should be updated", formState.confirmPasswordInput.contentEquals("confirm".toCharArray()))
    }

    @Test
    fun `updatePasswords does not restore passwords through SavedStateHandle`() = runTest {
        viewModel.updatePasswords("secretpassword".toCharArray(), "secretpassword".toCharArray())

        val restoredViewModel = MainViewModel(mockApplication, savedStateHandle)
        val restoredFormState = restoredViewModel.formState.first()

        assertEquals(0, restoredFormState.passwordInput.size)
        assertEquals(0, restoredFormState.confirmPasswordInput.size)
    }

    @Test
    fun `passwords are not persisted to saved state`() = runTest {
        // Set a non-empty form (valid encrypt) AND a password through the VM.
        viewModel.updateFormData(
            TestDataBuilders.createEncryptFormData(
                selectedFilename = "secret.txt",
                password = "",
                confirmPassword = ""
            )
        )
        viewModel.updatePasswords(
            password = "secret-pass".toCharArray(),
            confirmPassword = "secret-pass".toCharArray()
        )
        // No SavedStateHandle key may hold the password value. Only file/comment
        // keys are written (KEY_SELECTED_FILENAME, KEY_COPIED_FILE_PATH, KEY_COMMENTS),
        // so this assertion fails if updatePasswords/updateFormData ever wrote the
        // password to any key.
        for (key in savedStateHandle.keys()) {
            val stored = savedStateHandle.get<Any?>(key)
            assertFalse(
                "SavedStateHandle key '$key' must not equal the password",
                stored == "secret-pass"
            )
            if (stored is String) {
                assertFalse(
                    "SavedStateHandle key '$key' must not contain the password",
                    stored.contains("secret-pass")
                )
            }
        }

        // A freshly-constructed VM (modeling process-death recreation from the same
        // handle) must have no password.
        val recreated = MainViewModel(mockApplication, savedStateHandle)
        val recreatedState = recreated.formState.first()
        assertEquals(0, recreatedState.passwordInput.size)
        assertEquals(0, recreatedState.confirmPasswordInput.size)
    }
    
    @Test
    fun `clearSensitiveData clears passwords`() = runTest {
        val formData = TestDataBuilders.createEncryptFormData(
            password = "secret",
            confirmPassword = "secret"
        )
        viewModel.updateFormData(formData)
        
        viewModel.clearSensitiveData(clearFiles = false)
        
        val formState = viewModel.formState.first()
        assertEquals(0, formState.passwordInput.size)
        assertEquals(0, formState.confirmPasswordInput.size)
    }
    
    @Test
    fun `clearSensitiveData clears files when clearFiles is true`() = runTest {
        val formData = TestDataBuilders.createEncryptFormData(
            selectedFilename = "test.txt",
            copiedFilePath = "/path/to/file.txt",
            comments = "Comments"
        )
        viewModel.updateFormData(formData)
        
        viewModel.clearSensitiveData(clearFiles = true)
        
        val formState = viewModel.formState.first()
        assertEquals("", formState.selectedFilename)
        assertEquals("", formState.copiedFilePath)
        assertEquals("", formState.comments)
        assertEquals(emptyList<KeyfileInfo>(), formState.keyfileFilenames)
        assertNull(formState.decryptionInfo)
    }
    
    @Test
    fun `clearSensitiveData preserves files when clearFiles is false`() = runTest {
        val formData = TestDataBuilders.createEncryptFormData(
            selectedFilename = "test.txt",
            copiedFilePath = "/path/to/file.txt",
            comments = "Comments"
        )
        viewModel.updateFormData(formData)
        
        viewModel.clearSensitiveData(clearFiles = false)
        
        val formState = viewModel.formState.first()
        assertEquals("test.txt", formState.selectedFilename)
        assertEquals("/path/to/file.txt", formState.copiedFilePath)
        assertEquals("Comments", formState.comments)
    }
    
    @Test
    fun `clearSensitiveData removes from SavedStateHandle when clearFiles is true`() = runTest {
        savedStateHandle["selected_filename"] = "test.txt"
        savedStateHandle["copied_file_path"] = "/path.txt"
        savedStateHandle["comments"] = "Comments"
        
        viewModel.clearSensitiveData(clearFiles = true)
        
        // updateFormData is called at the end, which sets empty strings
        // So we check for empty strings instead of null
        assertEquals("", savedStateHandle.get<String>("selected_filename"))
        assertEquals("", savedStateHandle.get<String>("copied_file_path"))
        assertEquals("", savedStateHandle.get<String>("comments"))
    }
    
    @Test
    fun `resetFormToDefaults resets all fields`() = runTest {
        val formData = TestDataBuilders.createEncryptFormData(
            comments = "Comments",
            reedSolomon = true,
            paranoid = true,
            deniability = true,
            keyfiles = listOf(TestDataBuilders.createKeyfileInfo()),
            keyfileOrdered = true
        ).copy(compress = true)
        viewModel.updateFormData(formData)
        assertTrue(viewModel.formState.value.compress)
        
        viewModel.resetFormToDefaults()
        val reset = viewModel.formState.value
        viewModel.updateFormData(reset.copy(selectedFilename = "next.txt"))
        assertEquals("next.txt.pcv", viewModel.formState.value.suggestedOutputNameFor(OperationType.ENCRYPT))
        
        val formState = viewModel.formState.first()
        assertEquals("", formState.comments)
        assertEquals(0, formState.passwordInput.size)
        assertEquals(0, formState.confirmPasswordInput.size)
        assertEquals(false, formState.reedSolomon)
        assertEquals(false, formState.paranoid)
        assertEquals(false, formState.deniability)
        assertEquals(emptyList<KeyfileInfo>(), formState.keyfileFilenames)
        assertEquals(false, formState.keyfileOrdered)
        assertNull(formState.decryptionInfo)
    }
    
    @Test
    fun `setError sets error message`() = runTest {
        val error = AppError.ValidationError.NoFileSelected
        
        viewModel.setError(error)
        
        val errorMessage = viewModel.errorMessage.first()
        assertEquals(error, errorMessage)
    }
    
    @Test
    fun `clearError clears error message`() = runTest {
        val error = AppError.ValidationError.InvalidPassword
        viewModel.setError(error)
        
        viewModel.clearError()
        
        val errorMessage = viewModel.errorMessage.first()
        assertNull("Error should be cleared", errorMessage)
    }
    
    @Test
    fun `errorMessage is initially null`() = runTest {
        val errorMessage = viewModel.errorMessage.first()
        assertNull("Error message should be null initially", errorMessage)
    }

    @Test
    fun `claimed PCV3 transfers strict request and mutable credentials exactly once`() {
        val source = "/app-private/claimed-input"
        val keyfiles = listOf(
            KeyfileInfo("/app-private/key-b", "key-b"),
            KeyfileInfo("/app-private/duplicate", "duplicate-one"),
            KeyfileInfo("/app-private/duplicate", "duplicate-two"),
            KeyfileInfo("/app-private/key-a", "key-a"),
        )

        viewModel.claimPcv3Normal("misleading.txt", source)
        viewModel.updateFormData(
            viewModel.formState.value.copy(
                pcv3Intent = viewModel.formState.value.pcv3Intent?.copy(
                    action = Pcv3ActionIntent.FORCE_AUTHENTICATED_ONLY,
                ),
            ),
        )
        assertNull(
            "generic form copies must not select a PCV3 operation action",
            viewModel.formState.value.pcv3Intent?.action,
        )
        viewModel.setPcv3Action(Pcv3ActionIntent.FORCE_WITH_UNVERIFIED_CONSENT)
        viewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.PASSWORD_AND_KEYFILES)
        viewModel.setPcv3KeyfileOrder(Pcv3KeyfileOrderIntent.SELECTED)
        viewModel.updateFormData(viewModel.formState.value.copy(keyfileFilenames = keyfiles))
        viewModel.updatePasswords(password = "owned password".toCharArray())
        val ownedPassword = viewModel.formState.value.passwordInput

        val transfer = requireNotNull(viewModel.takePcv3Operation("/app-private/output"))

        assertEquals(Pcv3FormatIntent.NORMAL, transfer.intent.format)
        assertEquals(Pcv3ActionIntent.FORCE_WITH_UNVERIFIED_CONSENT, transfer.intent.action)
        val request = transfer.request as Pcv3Request
        assertEquals("force-unverified-normal", request.mode)
        assertEquals("password-and-keyfiles", request.factorPolicy)
        assertEquals("ordered", request.keyfileOrder)
        assertEquals(source, request.source)
        assertEquals("/app-private/output", request.target)
        assertEquals(keyfiles.map(KeyfileInfo::internalPath), request.keyfiles)
        assertSame("the mutable password owner must move rather than be copied", ownedPassword, transfer.password)
        assertArrayEquals("owned password".toCharArray(), transfer.password)

        val afterTransfer = viewModel.formState.value
        assertEquals("", afterTransfer.selectedFilename)
        assertEquals(0, afterTransfer.passwordInput.size)
        assertTrue(afterTransfer.keyfileFilenames.isEmpty())
        assertFalse(afterTransfer.isPcv3Selection)
        assertFalse(afterTransfer.isEncrypt)
        assertFalse(afterTransfer.isDecrypt)
        assertFalse(afterTransfer.isFormValid)
        assertNull("the content-owned source must not transfer twice", viewModel.takePcv3Operation("/other"))

        transfer.password.fill('\u0000')
    }

    @Test
    fun passwordShortcutRequiresAnExplicitStartForTheSelectedVolume() {
        val source = "/private/normal.pcv"
        val target = "/private/output"
        viewModel.claimPcv3Normal("normal.pcv", source, normalFactorHint = Pcv3NormalFactorHint(true, 0, false))
        val selection = viewModel.formState.value.selectionGeneration

        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        viewModel.updatePasswords(password = "test password".toCharArray())
        val ownedPassword = viewModel.formState.value.passwordInput
        assertNull(viewModel.formState.value.pcv3Intent?.factorPolicy)
        assertNull(viewModel.takePcv3Operation(target))

        val transfer = requireNotNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        val request = transfer.request as Pcv3Request
        assertEquals("read-normal", request.mode)
        assertEquals("password", request.factorPolicy)
        assertEquals("none", request.keyfileOrder)
        assertEquals(source, request.source)
        assertTrue(request.keyfiles.isEmpty())
        assertSame(ownedPassword, transfer.password)
        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        transfer.password.fill('\u0000')
    }

    @Test
    fun keyfileShortcutRequiresTheExactFactorsAndPreservesOrderedSelection() {
        val source = "/private/normal.pcv"
        val target = "/private/output"
        val first = KeyfileInfo("/private/z.key", "z.key")
        val second = KeyfileInfo("/private/a.key", "a.key")
        val extra = KeyfileInfo("/private/extra.key", "extra.key")
        val hint = Pcv3NormalFactorHint(requiresPassword = false, keyfileCount = 2, keyfilesOrdered = true)
        viewModel.claimPcv3Normal("normal.pcv", source, normalFactorHint = hint)
        val selection = viewModel.formState.value.selectionGeneration

        viewModel.updateFormData(viewModel.formState.value.copy(keyfileFilenames = listOf(first)))
        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        viewModel.updateFormData(viewModel.formState.value.copy(keyfileFilenames = listOf(first, second, extra)))
        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        viewModel.updateFormData(viewModel.formState.value.copy(keyfileFilenames = listOf(first, second)))
        assertNull(viewModel.formState.value.pcv3Intent?.factorPolicy)
        assertNull(viewModel.takePcv3Operation(target))

        val pending = requireNotNull(viewModel.beginKeyfileMutation(selection))
        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        viewModel.finishKeyfileMutation(selection, pending)
        val transfer = requireNotNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        val request = transfer.request as Pcv3Request
        assertEquals("read-normal", request.mode)
        assertEquals("keyfiles", request.factorPolicy)
        assertEquals("ordered", request.keyfileOrder)
        assertEquals(listOf(first.internalPath, second.internalPath), request.keyfiles)
        assertTrue(transfer.password.isEmpty())
    }

    @Test
    fun combinedShortcutRequiresPasswordAndKeyfiles() {
        val target = "/private/output"
        val hint = Pcv3NormalFactorHint(requiresPassword = true, keyfileCount = 1, keyfilesOrdered = false)
        viewModel.claimPcv3Normal("normal.pcv", "/private/input.pcv", normalFactorHint = hint)
        val selection = viewModel.formState.value.selectionGeneration
        viewModel.updateFormData(viewModel.formState.value.copy(
            keyfileFilenames = listOf(KeyfileInfo("/private/key", "key")),
        ))
        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        viewModel.updatePasswords(password = "test password".toCharArray())

        val transfer = requireNotNull(viewModel.takePcv3Operation(target, shortcutSelection = selection))
        try {
            val request = transfer.request as Pcv3Request
            assertEquals("password-and-keyfiles", request.factorPolicy)
            assertEquals("unordered", request.keyfileOrder)
            assertEquals(listOf("/private/key"), request.keyfiles)
            assertArrayEquals("test password".toCharArray(), transfer.password)
        } finally {
            transfer.password.fill('\u0000')
        }
    }

    @Test
    fun stalePasswordShortcutCannotOpenAReplacementOrOverrideRecovery() {
        val target = "/private/output"
        val source = "/private/same-slot.pcv"
        viewModel.claimPcv3Normal("first.pcv", source, normalFactorHint = Pcv3NormalFactorHint(true, 0, false))
        val previous = viewModel.formState.value.selectionGeneration
        viewModel.claimPcv3Normal("replacement.pcv", source, normalFactorHint = Pcv3NormalFactorHint(true, 0, false))
        val current = viewModel.formState.value.selectionGeneration
        val stalePassword = "previous password".toCharArray()
        viewModel.updatePasswords(password = stalePassword, pcv3Selection = previous)
        assertTrue(stalePassword.all { it == '\u0000' })
        assertFalse(viewModel.formState.value.hasPassword)
        viewModel.updatePasswords(password = "test password".toCharArray())

        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = previous))
        viewModel.setPcv3Action(Pcv3ActionIntent.RECOVERY)
        assertNull(viewModel.takePcv3Operation(target, shortcutSelection = current))
        viewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.PASSWORD_ONLY)
        val transfer = requireNotNull(viewModel.takePcv3Operation(target))
        assertEquals("recover-normal", (transfer.request as Pcv3Request).mode)
        transfer.password.fill('\u0000')
    }

    @Test
    fun `replacement releases each app owned legacy and PCV3 source once and zeros credentials`() {
        val legacySource = "/app-private/input_file.txt"
        val pcv3Source = "/app-private/input_file.pcv"
        viewModel.updateFormData(
            TestDataBuilders.createEncryptFormData(
                selectedFilename = "plain.txt",
                copiedFilePath = legacySource,
            ),
        )

        assertEquals(listOf(legacySource), viewModel.resetFormToDefaults())
        viewModel.claimPcv3Normal("volume.bin", pcv3Source)
        viewModel.updatePasswords(
            password = "secret".toCharArray(),
            confirmPassword = "secret".toCharArray(),
        )
        val passwordOwner = viewModel.formState.value.passwordInput
        val confirmationOwner = viewModel.formState.value.confirmPasswordInput

        assertEquals(listOf(pcv3Source), viewModel.resetFormToDefaults())
        assertEquals("the same source must not be released twice", emptyList<String>(), viewModel.resetFormToDefaults())
        assertTrue(passwordOwner.all { it == '\u0000' })
        assertTrue(confirmationOwner.all { it == '\u0000' })
        assertFalse(viewModel.formState.value.isPcv3Selection)
    }

    @Test
    fun `explicit D1 moves one legacy candidate without filename inference or remembered intent`() {
        val source = "/app-private/arbitrary-name.txt"
        viewModel.updateFormData(
            TestDataBuilders.createEncryptFormData(
                selectedFilename = "arbitrary-name.txt",
                copiedFilePath = source,
                password = "",
                confirmPassword = "",
            ),
        )

        viewModel.updatePasswords(confirmPassword = "orphan confirmation".toCharArray())
        assertFalse("D1 must be chosen before either credential field is populated", viewModel.selectPcv3D1())
        viewModel.updatePasswords(confirmPassword = CharArray(0))
        assertTrue(viewModel.selectPcv3D1())
        val selected = viewModel.formState.value
        assertEquals(Pcv3FormatIntent.D1, selected.pcv3Intent?.format)
        assertNull(selected.pcv3Intent?.action)
        assertNull(selected.pcv3Intent?.factorPolicy)
        assertNull(selected.pcv3Intent?.keyfileOrder)
        assertEquals("", selected.copiedFilePath)
        assertTrue(selected.hasSelectedInput)
        assertFalse(selected.isEncrypt)
        assertFalse(selected.isDecrypt)
        assertFalse(selected.isFormValid)
        assertFalse(savedStateHandle.keys().contains("copied_file_path"))

        val recreated = MainViewModel(mockApplication, savedStateHandle).formState.value
        assertFalse("D1 intent must never survive process recreation", recreated.isPcv3Selection)
        assertEquals("", recreated.selectedFilename)
    }

    @Test
    fun `raw D1 transfer captures each selected profile without retaining it for the next source`() {
        listOf(
            Pcv3D1SuiteHintIntent.STANDARD to "standard",
            Pcv3D1SuiteHintIntent.PARANOID to "paranoid",
        ).forEach { (hint, wireHint) ->
            viewModel.updateFormData(TestDataBuilders.createEncryptFormData(
                selectedFilename = "hidden.bin", copiedFilePath = "/private/hidden",
                password = "", confirmPassword = "",
            ))
            assertTrue(viewModel.selectPcv3D1())
            viewModel.setPcv3Action(Pcv3ActionIntent.FORCE_WITH_UNVERIFIED_CONSENT)
            viewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.PASSWORD_ONLY)
            viewModel.setPcv3D1SuiteHint(hint)
            viewModel.updatePasswords(password = "owned credential".toCharArray())

            val transfer = requireNotNull(viewModel.takePcv3Operation("/private/recovered"))
            val request = transfer.request as Pcv3Request
            try {
                assertEquals(hint, transfer.intent.d1SuiteHint)
                assertEquals(wireHint, request.d1SuiteHint)
                assertEquals("force-unverified-d1", request.mode)
                assertEquals(wireHint, org.json.JSONObject(GoBridge.buildPcv3RequestJson(request)).getString("d1SuiteHint"))
                assertNull(viewModel.formState.value.pcv3Intent)
            } finally {
                transfer.password.fill('\u0000')
            }
        }
    }

    @Test
    fun `raw D1 profile choice clears on action source and sensitive reset and cannot be injected`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(
            selectedFilename = "hidden.bin", copiedFilePath = "/private/hidden",
            password = "", confirmPassword = "",
        ))
        assertTrue(viewModel.selectPcv3D1())
        viewModel.setPcv3Action(Pcv3ActionIntent.DECRYPT)
        viewModel.setPcv3D1SuiteHint(Pcv3D1SuiteHintIntent.STANDARD)
        assertNull(viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.setPcv3Action(Pcv3ActionIntent.FORCE_WITH_UNVERIFIED_CONSENT)
        viewModel.setPcv3D1SuiteHint(Pcv3D1SuiteHintIntent.PARANOID)
        assertEquals(Pcv3D1SuiteHintIntent.PARANOID, viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.updateFormData(viewModel.formState.value.copy(
            pcv3Intent = viewModel.formState.value.pcv3Intent?.copy(d1SuiteHint = Pcv3D1SuiteHintIntent.STANDARD),
        ))
        assertEquals(Pcv3D1SuiteHintIntent.PARANOID, viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.setPcv3Action(Pcv3ActionIntent.RECOVERY)
        assertNull(viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.setPcv3Action(Pcv3ActionIntent.FORCE_WITH_UNVERIFIED_CONSENT)
        assertNull(viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.setPcv3D1SuiteHint(Pcv3D1SuiteHintIntent.STANDARD)
        viewModel.clearSensitiveData(clearFiles = false)
        assertNull(viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.setPcv3D1SuiteHint(Pcv3D1SuiteHintIntent.PARANOID)
        viewModel.setPcv3D1SuiteHint(null)
        assertNull("Automatic is an absent hint", viewModel.formState.value.pcv3Intent?.d1SuiteHint)
        viewModel.setPcv3D1SuiteHint(Pcv3D1SuiteHintIntent.PARANOID)
        assertNull(MainViewModel(mockApplication, savedStateHandle).formState.value.pcv3Intent)
        viewModel.claimPcv3Normal("normal.pcv", "/private/normal")
        viewModel.setPcv3Action(Pcv3ActionIntent.FORCE_WITH_UNVERIFIED_CONSENT)
        viewModel.setPcv3D1SuiteHint(Pcv3D1SuiteHintIntent.STANDARD)
        assertNull(viewModel.formState.value.pcv3Intent?.d1SuiteHint)
    }

    @Test
    fun `refused PCV3 remains visible and releases its source for immediate cleanup only once`() {
        val source = "/app-private/invalid-claimed-input"
        val error = AppError.OperationError.PCVUnavailable(technicalMessage = "PCV3_INVALID_STRUCTURE")

        assertEquals(
            listOf(source),
            viewModel.retainRefusedPcv3("damaged.bin", source, error),
        )
        viewModel.setPcv3Action(Pcv3ActionIntent.DECRYPT)
        viewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.PASSWORD_ONLY)
        val rejectedPassword = "secret".toCharArray()
        val rejectedConfirmation = "confirmation".toCharArray()
        viewModel.updatePasswords(password = rejectedPassword, confirmPassword = rejectedConfirmation)
        viewModel.updateFormData(
            viewModel.formState.value.copy(
                keyfileFilenames = listOf(KeyfileInfo("/app-private/key", "key")),
            ),
        )

        val refused = viewModel.formState.value
        assertTrue(refused.isPcv3Selection)
        assertTrue(refused.pcvUnavailable)
        assertNull("an unavailable route must not accept action intent", refused.pcv3Intent?.action)
        assertNull("an unavailable route must not accept factor intent", refused.pcv3Intent?.factorPolicy)
        assertFalse("an unavailable route must not retain a password", refused.hasPassword)
        assertTrue("a rejected mutable password must be zeroed", rejectedPassword.all { it == '\u0000' })
        assertTrue("a rejected mutable confirmation must be zeroed", rejectedConfirmation.all { it == '\u0000' })
        assertTrue("an unavailable route must not retain keyfiles", refused.keyfileFilenames.isEmpty())
        assertFalse(refused.isFormValid)
        assertNull(viewModel.takePcv3Operation("/app-private/output"))
        assertSame(error, viewModel.errorMessage.value)
        assertNull("the refused source was already released for immediate cleanup", viewModel.clearSensitiveData(clearFiles = true))
        assertNull(viewModel.clearSensitiveData(clearFiles = true))
    }

    @Test
    fun `strict transfer preserves each factor policy and unordered duplicate descriptors`() {
        val duplicateKeyfiles = listOf(
            KeyfileInfo("/app-private/key-b", "first"),
            KeyfileInfo("/app-private/key-b", "duplicate"),
            KeyfileInfo("/app-private/key-a", "last"),
        )
        viewModel.claimPcv3Normal("claimed.bin", "/app-private/keyfile-source")
        viewModel.setPcv3Action(Pcv3ActionIntent.DECRYPT)
        viewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.KEYFILES_ONLY)
        viewModel.setPcv3KeyfileOrder(Pcv3KeyfileOrderIntent.ANY)
        viewModel.updateFormData(viewModel.formState.value.copy(keyfileFilenames = duplicateKeyfiles))

        val keyfileTransfer = requireNotNull(viewModel.takePcv3Operation("/app-private/keyfile-output"))
        val keyfileRequest = keyfileTransfer.request as Pcv3Request
        assertEquals("keyfiles", keyfileRequest.factorPolicy)
        assertEquals("unordered", keyfileRequest.keyfileOrder)
        assertEquals(duplicateKeyfiles.map(KeyfileInfo::internalPath), keyfileRequest.keyfiles)
        assertEquals(0, keyfileTransfer.password.size)

        val passwordViewModel = MainViewModel(mockApplication, SavedStateHandle())
        // A provider display name is untrusted metadata, not start authority.
        passwordViewModel.claimPcv3Normal("", "/app-private/password-source")
        passwordViewModel.setPcv3Action(Pcv3ActionIntent.DECRYPT)
        passwordViewModel.setPcv3FactorPolicy(Pcv3FactorPolicyIntent.PASSWORD_ONLY)
        passwordViewModel.updatePasswords(password = "secret".toCharArray())

        val passwordTransfer = requireNotNull(
            passwordViewModel.takePcv3Operation("/app-private/password-output"),
        )
        val passwordRequest = passwordTransfer.request as Pcv3Request
        assertEquals("password", passwordRequest.factorPolicy)
        assertEquals("none", passwordRequest.keyfileOrder)
        assertTrue(passwordRequest.keyfiles.isEmpty())
        passwordTransfer.password.fill('\u0000')
    }

    @Test
    fun `invalid creation target keeps form and credentials and reports refusal`() {
        val owner = mockk<Pcv3ProviderSelection>()
        every { owner.isReady() } returns true
        assertTrue(viewModel.adoptProviderSelection(viewModel.formState.value.copy(
            selectedFilename = "selection", copiedFilePath = "/staging/source",
        ), owner))
        viewModel.updatePasswords("owned password".toCharArray(), "owned password".toCharArray())
        val before = viewModel.formState.value
        assertNull(viewModel.takePcv3CreateOperation("/private/" + "x".repeat(4096)))
        assertSame(before, viewModel.formState.value)
        assertArrayEquals("owned password".toCharArray(), before.passwordInput)
        assertArrayEquals("owned password".toCharArray(), before.confirmPasswordInput)
        val refusal = requireNotNull(viewModel.errorMessage.value)
        assertEquals("PCV3_BRIDGE_INVALID_REQUEST", refusal.technicalMessage)
        assertEquals(R.string.pcv3_request_too_large, refusal.messageResId)
    }

    @Test
    fun `nonportable archive name keeps credentials for retry without compression`() {
        val owner = mockk<Pcv3ProviderSelection>()
        every { owner.isReady() } returns true
        every { owner.canCompress() } returns false
        assertTrue(viewModel.adoptProviderSelection(viewModel.formState.value.copy(
            selectedFilename = "a:b.txt", copiedFilePath = "/app-private/input_file.txt", compress = true,
        ), owner))
        viewModel.updatePasswords("owned password".toCharArray(), "owned password".toCharArray())
        val before = viewModel.formState.value
        assertNull(viewModel.takePcv3CreateOperation("/app-private/output.pcv"))
        assertEquals(R.string.pcv3_compress_name_unavailable, viewModel.errorMessage.value?.messageResId)
        assertSame(before, viewModel.formState.value)
        assertArrayEquals("owned password".toCharArray(), before.passwordInput)
        assertArrayEquals("owned password".toCharArray(), before.confirmPasswordInput)

        viewModel.updateFormData(before.copy(compress = false))
        val transfer = requireNotNull(viewModel.takePcv3CreateOperation("/app-private/output.pcv"))
        assertSame(owner, transfer.providerSelection)
        assertFalse((transfer.request as Pcv3WriteRequest).compress)
        transfer.password.fill('\u0000')
    }

    @Test
    fun `create transfer builds the exact write request and resets the form`() {
        val keyfiles = listOf(
            KeyfileInfo("/app-private/key-a", "first"),
            KeyfileInfo("/app-private/key-b", "second"),
        )
        val owner = mockk<Pcv3ProviderSelection>()
        every { owner.isReady() } returns true
        assertTrue(viewModel.adoptProviderSelection(
            viewModel.formState.value.copy(
                selectedFilename = "secret.txt",
                copiedFilePath = "/app-private/secret.txt",
                comments = "plaintext comment",
                reedSolomon = true,
                paranoid = true,
                keyfileFilenames = keyfiles,
                keyfileOrdered = true,
            ),
            owner,
        ))
        viewModel.updatePasswords(
            password = "owned password".toCharArray(),
            confirmPassword = "owned password".toCharArray(),
        )
        val ownedPassword = viewModel.formState.value.passwordInput
        val ownedConfirm = viewModel.formState.value.confirmPasswordInput

        val transfer = requireNotNull(viewModel.takePcv3CreateOperation("/app-private/staging"))
        assertSame(owner, transfer.providerSelection)

        assertEquals(Pcv3ActionIntent.CREATE, transfer.intent.action)
        val request = transfer.request as Pcv3WriteRequest
        assertEquals("write-normal", request.mode)
        assertEquals("password-and-keyfiles", request.factorPolicy)
        assertEquals("ordered", request.keyfileOrder)
        assertEquals("/app-private/secret.txt", request.source)
        assertEquals("/app-private/staging", request.target)
        assertEquals(keyfiles.map(KeyfileInfo::internalPath), request.keyfiles)
        assertEquals("plaintext comment", request.comment)
        assertEquals("paranoid", request.suite)
        assertTrue(request.payloadRS)
        assertEquals("secret.txt.pcv", transfer.createName)
        assertSame("the mutable password owner must move rather than be copied", ownedPassword, transfer.password)
        assertArrayEquals("owned password".toCharArray(), transfer.password)
        assertTrue("the confirm buffer is zeroed on transfer", ownedConfirm.all { it == '\u0000' })

        val afterTransfer = viewModel.formState.value
        assertFalse(afterTransfer.isPcv3Creation)
        assertEquals("", afterTransfer.selectedFilename)
        assertEquals(0, afterTransfer.passwordInput.size)
        transfer.password.fill('\u0000')
    }

    @Test
    fun `D1 transfer sends the exact edited comment for encryption by both suites`() {
        val comment = "  Комментарий\n🔒  "
        listOf(false to "standard", true to "paranoid").forEach { (paranoid, suite) ->
            val owner = mockk<Pcv3ProviderSelection>()
            every { owner.isReady() } returns true
            assertTrue(viewModel.adoptProviderSelection(
                viewModel.formState.value.copy(
                    selectedFilename = "outer.bin",
                    copiedFilePath = "/app-private/outer.bin",
                    paranoid = paranoid,
                    keyfileFilenames = listOf(KeyfileInfo("/app-private/key", "key")),
                ),
                owner,
            ))

            viewModel.updateFormData(viewModel.formState.value.copy(deniability = true))
            viewModel.updateComments(viewModel.formState.value, comment)
            val transfer = requireNotNull(viewModel.takePcv3CreateOperation("/app-private/staging"))
            assertSame(owner, transfer.providerSelection)

            assertEquals(Pcv3FormatIntent.D1, transfer.intent.format)
            val request = transfer.request as Pcv3WriteRequest
            assertEquals("write-d1", request.mode)
            assertEquals(suite, request.suite)
            val json = JSONObject(requireNotNull(GoBridge.buildPcv3WriteRequestJson(request, providerPaths = true)))
            assertEquals("write-d1", json.getString("mode"))
            assertEquals(comment, json.getString("comment"))
            assertEquals("", viewModel.formState.value.comments)
            assertEquals("keyfiles", request.factorPolicy)
            assertEquals("unordered", request.keyfileOrder)
            assertEquals("outer.bin", transfer.createName)
        }
    }

    @Test
    fun `a recreated form cannot restore D1 text into Normal mode`() {
        val root = createTempDirectory("viewmodel-d1-restore-").toFile()
        try {
            val input = File(root, "picocrypt_files/input_file.txt").apply {
                parentFile!!.mkdirs()
                writeText("owned copied input")
            }
            every { mockApplication.filesDir } returns root
            viewModel.updateFormData(TestDataBuilders.createEncryptFormData(copiedFilePath = input.path))
            viewModel.updateComments(viewModel.formState.value, "normal")
            assertEquals("normal", savedStateHandle.get<String>("comments"))
            viewModel.updateFormData(viewModel.formState.value.copy(deniability = true))
            assertEquals("normal", viewModel.formState.value.comments)
            assertNull(savedStateHandle.get<String>("comments"))
            viewModel.updateComments(viewModel.formState.value, "private")
            assertEquals("private", viewModel.formState.value.comments)
            assertNull(savedStateHandle.get<String>("comments"))
            val restored = MainViewModel(mockApplication, savedStateHandle).formState.value
            assertEquals(input.path, restored.copiedFilePath)
            assertFalse(restored.deniability)
            assertEquals("", restored.comments)
        } finally { root.deleteRecursively() }
    }

    @Test
    fun `a form update cannot turn D1 text into a plaintext comment`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(deniability = true, comments = " \n"))
        val before = viewModel.formState.value
        viewModel.updateFormData(before.copy(deniability = false))
        assertSame(before, viewModel.formState.value)
    }

    @Test
    fun `callbacks from an earlier mode cannot restore text after returning to Normal`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(comments = "old"))
        val normal = viewModel.formState.value
        viewModel.setCreationOption(normal, CreationOption.DENIABILITY, true)
        val privateForm = viewModel.formState.value
        assertTrue(privateForm.deniability)
        viewModel.updateComments(privateForm, "")
        assertNull(viewModel.setCreationOption(privateForm, CreationOption.DENIABILITY, false))
        val cleared = viewModel.formState.value
        assertFalse(cleared.deniability)
        assertEquals("", cleared.comments)
        viewModel.setCreationOption(normal, CreationOption.PARANOID, true)
        viewModel.updateComments(privateForm, "late")
        viewModel.updateComments(normal, "stale")
        assertSame(cleared, viewModel.formState.value)
        viewModel.setCreationOption(cleared, CreationOption.DENIABILITY, true)
        val reentered = viewModel.formState.value
        viewModel.setCreationOption(normal, CreationOption.PARANOID, true)
        assertSame(reentered, viewModel.formState.value)
    }

    @Test
    fun `a Paranoid click and a D1 edit before recomposition both apply`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(deniability = true))
        val beforeEdit = viewModel.formState.value
        viewModel.updateComments(beforeEdit, "new text")
        viewModel.setCreationOption(beforeEdit, CreationOption.PARANOID, true)
        assertEquals("new text", viewModel.formState.value.comments)
        assertTrue(viewModel.formState.value.paranoid)
    }

    @Test
    fun `checkboxes from one composition preserve sibling choices and the latest Normal comment`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(
            keyfiles = listOf(KeyfileInfo("/app-private/key1", "key1"), KeyfileInfo("/app-private/key2", "key2")),
        ))
        val displayed = viewModel.formState.value
        viewModel.setCreationOption(displayed, CreationOption.PARANOID, true)
        viewModel.setCreationOption(displayed, CreationOption.REED_SOLOMON, true)
        viewModel.updateComments(displayed, "new text")
        viewModel.setCreationOption(displayed, CreationOption.KEYFILE_ORDER, true)
        viewModel.setCreationOption(displayed, CreationOption.COMPRESS, true)
        viewModel.setCreationOption(displayed, CreationOption.DENIABILITY, true)
        val current = viewModel.formState.value
        assertTrue(current.paranoid)
        assertTrue(current.reedSolomon)
        assertTrue(current.keyfileOrdered)
        assertTrue(current.compress)
        assertTrue(current.deniability)
        assertEquals("new text", current.comments)
        assertNull(savedStateHandle.get<String>("comments"))
    }

    @Test
    fun `a D1 switch and independent checkbox clicks apply in either order before recomposition`() {
        for (startInD1 in listOf(false, true)) {
            for (switchFirst in listOf(true, false)) {
                viewModel.resetFormToDefaults()
                viewModel.updateFormData(TestDataBuilders.createEncryptFormData(
                    deniability = startInD1,
                    comments = if (startInD1) "" else "keep",
                    keyfiles = listOf(KeyfileInfo("/app-private/key", "key")),
                    paranoid = startInD1,
                    reedSolomon = startInD1,
                    compress = startInD1,
                    keyfileOrdered = startInD1,
                ))
                val displayed = viewModel.formState.value
                val enabled = !startInD1
                fun switchMode() = viewModel.setCreationOption(displayed, CreationOption.DENIABILITY, enabled)
                if (switchFirst) assertNull(switchMode())
                viewModel.setCreationOption(displayed, CreationOption.PARANOID, enabled)
                viewModel.setCreationOption(displayed, CreationOption.REED_SOLOMON, enabled)
                viewModel.setCreationOption(displayed, CreationOption.COMPRESS, enabled)
                viewModel.setCreationOption(displayed, CreationOption.KEYFILE_ORDER, enabled)
                if (!switchFirst) assertNull(switchMode())
                val current = viewModel.formState.value
                assertEquals(enabled, current.deniability)
                assertEquals(enabled, current.paranoid)
                assertEquals(enabled, current.reedSolomon)
                assertEquals(enabled, current.compress)
                assertEquals(enabled, current.keyfileOrdered)
                assertEquals(displayed.comments, current.comments)
                viewModel.updateComments(displayed, "stale")
                assertNull(viewModel.setCreationOption(displayed, CreationOption.DENIABILITY, startInD1))
                assertSame(current, viewModel.formState.value)
            }
        }
    }

    @Test
    fun `D1 switch checks the latest comment even when the displayed editor was empty`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(deniability = true))
        val displayed = viewModel.formState.value
        viewModel.updateComments(displayed, " \n")
        val confirm = requireNotNull(viewModel.setCreationOption(displayed, CreationOption.DENIABILITY, false))
        assertTrue(viewModel.formState.value.deniability)
        assertEquals(" \n", viewModel.formState.value.comments)
        assertTrue(confirm.matches(viewModel.formState.value))
        viewModel.clearCommentAndSwitchToNormal(confirm)
        assertFalse(viewModel.formState.value.deniability)
        assertEquals("", viewModel.formState.value.comments)
    }

    @Test
    fun `stale option clicks cannot affect a new input or a replacement keyfile list`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(
            keyfiles = listOf(KeyfileInfo("/app-private/key", "key")),
        ))
        val displayed = viewModel.formState.value
        val generation = displayed.selectionGeneration
        val mutation = requireNotNull(viewModel.beginKeyfileMutation(generation))
        assertTrue(viewModel.finishKeyfileMutation(generation, mutation, cleared = true))
        val replacement = requireNotNull(viewModel.beginKeyfileMutation(generation))
        val newKey = KeyfileInfo("/app-private/new", "new")
        assertTrue(viewModel.finishKeyfileMutation(generation, replacement, added = newKey))
        viewModel.setCreationOption(displayed, CreationOption.KEYFILE_ORDER, true)
        assertEquals(listOf(newKey), viewModel.formState.value.keyfileFilenames)
        assertFalse(viewModel.formState.value.keyfileOrdered)
        val beforeReset = viewModel.formState.value
        viewModel.setCreationOption(beforeReset, CreationOption.DENIABILITY, true)
        viewModel.setCreationOption(displayed, CreationOption.KEYFILE_ORDER, true)
        assertFalse(viewModel.formState.value.keyfileOrdered)
        viewModel.resetFormToDefaults()
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData())
        val next = viewModel.formState.value
        viewModel.setCreationOption(beforeReset, CreationOption.COMPRESS, true)
        assertSame(next, viewModel.formState.value)
    }

    @Test
    fun `discarding a D1 comment clears it before creating a Normal request`() {
        val owner = mockk<Pcv3ProviderSelection>()
        every { owner.isReady() } returns true
        assertTrue(viewModel.adoptProviderSelection(
            viewModel.formState.value.copy(
                selectedFilename = "source.bin",
                copiedFilePath = "/app-private/source.bin",
                keyfileFilenames = listOf(KeyfileInfo("/app-private/key", "key")),
            ),
            owner,
        ))
        viewModel.updateComments(viewModel.formState.value, " \n")
        viewModel.updateFormData(viewModel.formState.value.copy(deniability = true))
        val before = viewModel.formState.value
        assertTrue(before.deniability)
        assertEquals(" \n", before.comments)
        val clear = requireNotNull(viewModel.setCreationOption(before, CreationOption.DENIABILITY, false))
        viewModel.clearCommentAndSwitchToNormal(clear)
        assertFalse(viewModel.formState.value.deniability)
        assertEquals("", viewModel.formState.value.comments)
        viewModel.updateComments(before, "late")
        viewModel.setCreationOption(before, CreationOption.PARANOID, true)
        val transfer = requireNotNull(viewModel.takePcv3CreateOperation("/app-private/staging"))
        val request = transfer.request as Pcv3WriteRequest
        assertEquals("write-normal", request.mode)
        assertEquals("", request.comment)
        assertEquals("paranoid", request.suite)
    }

    @Test
    fun `a discard confirmation cannot clear newer D1 text or a new selection`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(deniability = true, comments = "first"))
        val stale = viewModel.formState.value
        val confirmFirst = requireNotNull(viewModel.setCreationOption(stale, CreationOption.DENIABILITY, false))
        viewModel.updateComments(stale, "second")
        assertFalse(confirmFirst.matches(viewModel.formState.value))
        viewModel.clearCommentAndSwitchToNormal(confirmFirst)
        val edited = viewModel.formState.value
        assertTrue(edited.deniability)
        assertEquals("second", edited.comments)
        val confirmSecond = requireNotNull(viewModel.setCreationOption(edited, CreationOption.DENIABILITY, false))
        viewModel.resetFormToDefaults()
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(deniability = true, comments = "second"))
        val newSelection = viewModel.formState.value
        assertFalse(confirmSecond.matches(newSelection))
        viewModel.clearCommentAndSwitchToNormal(confirmSecond)
        viewModel.updateComments(edited, "old edit")
        assertSame(newSelection, viewModel.formState.value)
    }

    @Test
    fun `a pending D1 clear is unique and expires when keyfile import completes`() {
        viewModel.updateFormData(TestDataBuilders.createEncryptFormData(deniability = true, comments = "private"))
        val selection = viewModel.formState.value.selectionGeneration
        val mutation = requireNotNull(viewModel.beginKeyfileMutation(selection))
        fun requestExit() = requireNotNull(
            viewModel.setCreationOption(viewModel.formState.value, CreationOption.DENIABILITY, false),
        )
        val first = requestExit()
        assertNotSame(first, requestExit())
        assertTrue(first.matches(viewModel.formState.value))
        val key = KeyfileInfo("/app-private/key", "key")
        assertTrue(viewModel.finishKeyfileMutation(selection, mutation, added = key))
        val updated = viewModel.formState.value
        assertFalse(first.matches(updated))
        viewModel.clearCommentAndSwitchToNormal(first)
        assertSame(updated, viewModel.formState.value)
        val second = requestExit()
        assertTrue(second.matches(updated))
        viewModel.clearCommentAndSwitchToNormal(second)
        assertFalse(viewModel.formState.value.deniability)
        assertEquals("", viewModel.formState.value.comments)
        assertEquals(listOf(key), viewModel.formState.value.keyfileFilenames)
    }

    @Test
    fun `D1 form diagnostics omit comment text`() {
        val form = TestDataBuilders.createEncryptFormData(deniability = true, comments = "sensitive fixture")
        assertFalse(form.toString().contains("sensitive fixture"))
    }

    @Test
    fun `create transfer refuses a credential-less form without touching state`() {
        viewModel.updateFormData(
            viewModel.formState.value.copy(
                selectedFilename = "secret.txt",
                copiedFilePath = "/app-private/secret.txt",
            ),
        )

        assertNull(viewModel.takePcv3CreateOperation("/app-private/staging"))

        val retained = viewModel.formState.value
        assertTrue(retained.isPcv3Creation)
        assertEquals("/app-private/secret.txt", retained.copiedFilePath)
    }
    @Test
    fun `a replaced form cannot adopt a receipt from its stale generation`() {
        val selected = viewModel.formState.value.copy(
            selectedFilename = "source.txt", copiedFilePath = "/private/input_file.txt",
        )
        viewModel.updateFormData(selected)
        viewModel.updatePasswords("secret".toCharArray(), "secret".toCharArray())
        val before = viewModel.formState.value
        assertNull(viewModel.takePcv3CreateOperation("/private/output"))
        assertSame(before, viewModel.formState.value)
        assertArrayEquals("secret".toCharArray(), before.passwordInput)
        viewModel.resetFormToDefaults()
        val owner = mockk<Pcv3ProviderSelection>(relaxed = true)
        every { owner.isReady() } returns true
        assertFalse(viewModel.adoptProviderSelection(selected, owner))
        assertFalse(viewModel.formState.value.hasSelectedInput)
    }

    @Test
    fun `folder creation without its first read cannot fall back to a path list`() {
        val path = "/private/tree/file"
        viewModel.updateFormData(viewModel.formState.value.copy(
            selectedFilename = "tree", copiedFilePath = "", selectionKind = SelectionKind.FOLDER,
            inputFiles = listOf(path), onlyFolders = listOf("/private/tree"),
            stagingSummary = StagingSummary(1, 0, 0, 0, 0, 0),
        ))
        viewModel.updatePasswords("secret".toCharArray(), "secret".toCharArray())
        val original = viewModel.formState.value
        assertNull(viewModel.takePcv3CreateOperation("/private/output"))
        assertSame(original, viewModel.formState.value)
        assertArrayEquals("secret".toCharArray(), original.passwordInput)
        assertArrayEquals("secret".toCharArray(), original.confirmPasswordInput)
    }

    @Test
    fun `folder creation transfers the exact staged inputs without falling back to legacy`() {
        val files = listOf("/private/tree/a", "/private/tree/b")
        val owner = mockk<Pcv3ProviderSelection>()
        every { owner.isReady() } returns true
        every { owner.canCompress() } returns true
        assertTrue(viewModel.adoptProviderSelection(viewModel.formState.value.copy(
            selectedFilename = "tree", copiedFilePath = "", selectionKind = SelectionKind.FOLDER,
            inputFiles = files, onlyFolders = listOf("/private/tree"), compress = true,
            suggestedOutputName = "tree.zip.pcv",
        ), owner))
        viewModel.updatePasswords("secret".toCharArray(), "secret".toCharArray())
        val transfer = requireNotNull(viewModel.takePcv3CreateOperation("/private/output"))
        assertSame(owner, transfer.providerSelection)
        val request = transfer.request as Pcv3WriteRequest
        assertEquals("write-normal", request.mode)
        assertEquals(files, request.inputFiles)
        assertEquals(files.first(), request.source)
        assertEquals(listOf("/private/tree"), request.onlyFolders)
        assertTrue(request.compress)
        assertEquals("tree.zip.pcv", transfer.createName)
        assertTrue(viewModel.formState.value.inputFiles.isEmpty())
        assertTrue(viewModel.formState.value.onlyFolders.isEmpty())
        assertFalse(viewModel.formState.value.isPcv3Creation)
        transfer.password.fill('\u0000')
    }

}
