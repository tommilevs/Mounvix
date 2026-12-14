package com.mounvix.app.ui

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.mounvix.app.ui.theme.MounvixTheme
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WebDavServerAccessHintTest {
    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    @Test
    fun serverAccessHintNeverShowsLegacyDefaultCredential() {
        val context = composeRule.activity.applicationContext
        val prefs = context.getSharedPreferences("mounvix_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        try {
            val viewModel = MounvixViewModel(context)
            composeRule.setContent {
                MounvixTheme {
                    WebDavScreen(viewModel = viewModel, onConnected = {})
                }
            }
            composeRule.waitForIdle()

            composeRule.onNodeWithText("1234567890", substring = true).assertDoesNotExist()
            composeRule.onNodeWithText("учётные данные, выданные администратором Mounvix", substring = true).assertExists()
        } finally {
            prefs.edit().clear().commit()
        }
    }
}
