package io.github.picocrypt_ng.picocrypt_ng.ui.components

import android.app.Application
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.pressKey
import androidx.lifecycle.SavedStateHandle
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.closeSoftKeyboard
import androidx.test.espresso.Espresso.onView
import androidx.test.espresso.action.ViewActions.pressBack
import androidx.test.espresso.matcher.RootMatchers.isDialog
import androidx.test.espresso.matcher.ViewMatchers.isRoot
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.github.picocrypt_ng.picocrypt_ng.CreationOption
import io.github.picocrypt_ng.picocrypt_ng.KeyfileInfo
import io.github.picocrypt_ng.picocrypt_ng.MainViewModel
import io.github.picocrypt_ng.picocrypt_ng.R
import io.github.picocrypt_ng.picocrypt_ng.testutils.TestDataBuilders
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class D1CommentsUiTest {
    @get:Rule val compose = createComposeRule()

    @Test
    fun finishingKeyfileImportDismissesTheOldClearPromptAndAllowsAFreshChoice() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val model = MainViewModel(app, SavedStateHandle()).apply {
            updateFormData(TestDataBuilders.createEncryptFormData(deniability = true, comments = "private text"))
        }
        val selection = model.formState.value.selectionGeneration
        val mutation = requireNotNull(model.beginKeyfileMutation(selection))
        val key = KeyfileInfo("/app-private/key", "key")
        compose.setContent { AdvancedCard(model) }
        compose.onNodeWithText(app.getString(R.string.advanced_settings, 1)).performClick()
        val toggle = compose.onNodeWithText(app.getString(R.string.deniability))
        val clear = compose.onNodeWithText(app.getString(R.string.comments_clear_switch))
        toggle.performClick()
        clear.assertIsDisplayed()
        val staleRequest = compose.runOnIdle {
            requireNotNull(model.setCreationOption(model.formState.value, CreationOption.DENIABILITY, false))
        }
        compose.runOnIdle { assertTrue(model.finishKeyfileMutation(selection, mutation, added = key)) }
        clear.assertDoesNotExist()
        assertTrue(model.formState.value.deniability)
        assertEquals("private text", model.formState.value.comments)
        toggle.performClick()
        // The original button has left composition. Deliver the stale form request directly.
        compose.runOnIdle { model.clearCommentAndSwitchToNormal(staleRequest) }
        assertTrue(model.formState.value.deniability)
        assertEquals("private text", model.formState.value.comments)
        clear.assertIsDisplayed().performClick()
        compose.runOnIdle {
            assertFalse(model.formState.value.deniability)
            assertEquals("", model.formState.value.comments)
            assertEquals(listOf(key), model.formState.value.keyfileFilenames)
        }
    }

    @Test
    fun anEditAndExitClickBeforeRecompositionStillRequireConfirmation() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val model = MainViewModel(app, SavedStateHandle()).apply {
            updateFormData(TestDataBuilders.createEncryptFormData(deniability = true))
        }
        compose.setContent { AdvancedCard(model) }
        compose.onNodeWithText(app.getString(R.string.advanced_settings, 1)).performClick()
        val exit = requireNotNull(compose.onNodeWithText(app.getString(R.string.deniability))
            .fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle {
            model.updateComments(model.formState.value, "new text")
            exit()
        }
        compose.onNodeWithText(app.getString(R.string.comments_stay_d1)).assertIsDisplayed().performClick()
        assertTrue(model.formState.value.deniability)
        assertEquals("new text", model.formState.value.comments)
        // StateFlow may conflate these edits back to the same displayed value.
        val exitAgain = requireNotNull(compose.onNodeWithText(app.getString(R.string.deniability))
            .fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        compose.runOnIdle {
            val editor = model.formState.value
            model.updateComments(editor, "temporary text")
            model.updateComments(editor, "new text")
            exitAgain()
        }
        compose.onNodeWithText(app.getString(R.string.comments_clear_switch)).assertIsDisplayed().performClick()
        compose.runOnIdle {
            assertFalse(model.formState.value.deniability)
            assertEquals("", model.formState.value.comments)
        }
    }

    @Test
    fun d1EditingKeepsTextUntilExplicitlyClearedForNormal() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        val model = MainViewModel(app, SavedStateHandle()).apply {
            updateFormData(TestDataBuilders.createEncryptFormData())
        }
        compose.setContent {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                CommentsCard(model)
                AdvancedCard(model)
            }
        }
        fun toggle() = compose.onNodeWithText(app.getString(R.string.deniability)).performScrollTo().performClick()
        compose.onNode(hasSetTextAction()).performTextReplacement("before D1")
        compose.onNodeWithText(app.getString(R.string.advanced_settings, 0)).performScrollTo().performClick()
        toggle()
        compose.onNodeWithText(app.getString(R.string.comments_plaintext_warning)).assertDoesNotExist()
        compose.onNodeWithText(app.getString(R.string.comments_encrypted)).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("before D1").assertIsDisplayed()
        compose.onNode(hasSetTextAction()).performTextReplacement("private text")
        // Back must target the focused dialog, not the editor's input method.
        closeSoftKeyboard()
        toggle()
        val warning = app.getString(R.string.comments_switch_warning)
        compose.onNodeWithText(warning).assertIsDisplayed()
        onView(isRoot()).inRoot(isDialog()).perform(pressBack())
        compose.waitUntil(5_000) { compose.onAllNodesWithText(warning).fetchSemanticsNodes().isEmpty() }
        compose.onNodeWithText(warning).assertDoesNotExist()
        assertTrue(model.formState.value.deniability)
        assertEquals("private text", model.formState.value.comments)
        val reopen = requireNotNull(compose.onNodeWithText(app.getString(R.string.deniability))
            .fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        toggle()
        val stay = requireNotNull(compose.onNodeWithText(app.getString(R.string.comments_stay_d1))
            .fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        val staleClear = requireNotNull(compose.onNodeWithText(app.getString(R.string.comments_clear_switch))
            .fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        // Deliver the queued click before recomposition detaches the old button.
        compose.runOnIdle {
            stay()
            reopen()
            staleClear()
        }
        compose.onNodeWithText(app.getString(R.string.comments_stay_d1)).performClick()
        assertTrue(model.formState.value.deniability)
        assertEquals("private text", model.formState.value.comments)
        compose.onNode(hasSetTextAction()).performTextReplacement(" ")
        toggle()
        compose.onNodeWithText(app.getString(R.string.comments_clear_switch)).performClick()
        compose.onNodeWithText(app.getString(R.string.comments_plaintext_warning)).performScrollTo().assertIsDisplayed()
        assertFalse(model.formState.value.deniability)
        assertEquals("", model.formState.value.comments)
        compose.onNode(hasSetTextAction()).performScrollTo().performClick().performKeyInput {
            keyDown(Key.CtrlLeft)
            pressKey(Key.Z)
            keyUp(Key.CtrlLeft)
        }
        compose.runOnIdle { assertEquals("", model.formState.value.comments) }
    }
}
