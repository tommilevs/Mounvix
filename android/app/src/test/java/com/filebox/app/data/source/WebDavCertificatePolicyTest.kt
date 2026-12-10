package com.mounvix.app.data.source

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class WebDavCertificatePolicyTest {
    private val preferences = ApplicationProvider.getApplicationContext<Context>()
        .getSharedPreferences("webdav-certificate-policy-test", Context.MODE_PRIVATE)

    @Before
    fun setUp() {
        preferences.edit().clear().commit()
    }

    @After
    fun tearDown() {
        preferences.edit().clear().commit()
    }

    @Test
    fun newWebDavProfilesRejectUntrustedCertificatesByDefault() {
        assertFalse(WebDavServer(baseUrl = "https://nas.example/dav").trustAll)
    }

    @Test
    fun firstUpgradeRevokesImplicitLegacyTrustAndRepeatedMigrationPreservesExplicitChoice() {
        preferences.edit().putBoolean("webdav_trust", true).commit()

        WebDavCertificatePolicy.migrateLegacyTrustSetting(preferences)

        assertFalse(preferences.getBoolean("webdav_trust", true))
        assertTrue(preferences.getInt(WebDavCertificatePolicy.VERSION_KEY, 0) >= 1)

        preferences.edit().putBoolean("webdav_trust", true).commit()
        WebDavCertificatePolicy.migrateLegacyTrustSetting(preferences)
        assertTrue(preferences.getBoolean("webdav_trust", false))
    }

    @Test
    fun explicitSelfSignedCertificateOptInRemainsAvailable() {
        assertTrue(WebDavServer(baseUrl = "https://nas.example/dav", trustAll = true).trustAll)
    }
}
