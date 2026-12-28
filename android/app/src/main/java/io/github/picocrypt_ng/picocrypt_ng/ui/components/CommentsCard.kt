package io.github.picocrypt_ng.picocrypt_ng.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import io.github.picocrypt_ng.picocrypt_ng.FormData
import io.github.picocrypt_ng.picocrypt_ng.MainViewModel
import io.github.picocrypt_ng.picocrypt_ng.R
import io.github.picocrypt_ng.picocrypt_ng.legacySecurityWarningResource

@Composable
private fun Comments(formData: FormData, onValueChange: (String) -> Unit) {
    val decryptionInfo = formData.decryptionInfo
    if (formData.isDecrypt && formData.comments.isEmpty()) {
        // Check if decryption info says comments are not readable
        if (decryptionInfo != null && !decryptionInfo.readable) {
            // Show that comments are not readable
            TextField(
                value = stringResource(R.string.comments_not_readable),
                onValueChange = { },
                label = { Text(stringResource(R.string.comments)) },
                modifier = Modifier.fillMaxWidth(),
                enabled = false,
            )
            return
        }
        return
    }
    val encrypted = formData.isPcv3Creation && formData.deniability
    var value = formData.comments
    // For decrypt, use comments from decryption info if available
    if (formData.isDecrypt && decryptionInfo != null) {
        if (decryptionInfo.readable) {
            value = decryptionInfo.comments
        } else {
            value = stringResource(R.string.comments_not_readable)
        }
    }
    val label = when {
        encrypted -> R.string.comments_encrypted
        formData.isDecrypt && decryptionInfo?.readable != false -> R.string.comments_unverified
        else -> R.string.comments
    }
    // Drop editor and undo state whenever the selection or comment visibility changes.
    key(formData.selectionGeneration, formData.commentSession) {
        TextField(
            value = value,
            onValueChange = onValueChange,
            label = { Text(stringResource(label)) },
            modifier = Modifier.fillMaxWidth(),
            enabled = formData.isEncrypt,
            keyboardOptions = if (encrypted) KeyboardOptions(keyboardType = KeyboardType.Password)
                else KeyboardOptions.Default,
        )
    }
}

@Composable
fun CommentsCard(viewModel: MainViewModel, modifier: Modifier = Modifier) {
    // Capture this editor's form for its callbacks, including delayed IME edits.
    val formData = viewModel.formState.collectAsState().value
    if (!(formData.isEncrypt || formData.isDecrypt)) {
        return
    }
    val preview = formData.decryptionInfo
    val hasVisibleComment = formData.isDecrypt && preview?.readable != false &&
        (preview?.comments ?: formData.comments).isNotEmpty()
    Card(modifier = modifier) {
        Column(
            modifier = Modifier.padding(8.dp)
        ) {
            Comments(formData) { viewModel.updateComments(formData, it) }
            if ((formData.isEncrypt && !formData.deniability) || hasVisibleComment) {
                Text(
                    text = stringResource(R.string.comments_plaintext_warning),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            if (formData.isDecrypt) {
                formData.decryptionInfo?.securityWarning?.let(::legacySecurityWarningResource)?.let { resource ->
                    Text(
                        text = stringResource(resource),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
            }
        }
    }
}
