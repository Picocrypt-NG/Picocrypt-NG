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
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.pressKey
import androidx.lifecycle.SavedStateHandle
import androidx.test.core.app.ApplicationProvider
import androidx.test.espresso.Espresso.pressBack
import androidx.test.ext.junit.runners.AndroidJUnit4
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
        toggle()
        compose.onNodeWithText(app.getString(R.string.comments_switch_warning)).assertIsDisplayed()
        val staleClear = requireNotNull(compose.onNodeWithText(app.getString(R.string.comments_clear_switch))
            .fetchSemanticsNode().config[SemanticsActions.OnClick].action)
        pressBack()
        compose.onNodeWithText(app.getString(R.string.comments_switch_warning)).assertDoesNotExist()
        assertTrue(model.formState.value.deniability)
        assertEquals("private text", model.formState.value.comments)
        toggle()
        compose.runOnIdle { staleClear() }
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
