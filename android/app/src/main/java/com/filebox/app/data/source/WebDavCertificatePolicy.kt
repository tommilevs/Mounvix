package com.mounvix.app.data.source

import android.content.SharedPreferences

/** Secure default and one-time migration for the legacy implicit trust-all WebDAV setting. */
object WebDavCertificatePolicy {
    const val VERSION_KEY = "webdav_certificate_policy_version"
    private const val CURRENT_VERSION = 1
    private const val TRUST_ALL_KEY = "webdav_trust"

    /** Converts the old checked-by-default preference to an explicit opt-in on first upgraded start. */
    fun migrateLegacyTrustSetting(preferences: SharedPreferences): Boolean {
        if (preferences.getInt(VERSION_KEY, 0) >= CURRENT_VERSION) return true
        return preferences.edit()
            .putBoolean(TRUST_ALL_KEY, false)
            .putInt(VERSION_KEY, CURRENT_VERSION)
            .commit()
    }

    /** A stored opt-in is honored only after the policy migration has been committed. */
    fun trustAll(preferences: SharedPreferences): Boolean =
        preferences.getInt(VERSION_KEY, 0) >= CURRENT_VERSION &&
            preferences.getBoolean(TRUST_ALL_KEY, false)

    /** Persists the user's deliberate per-profile certificate choice. */
    fun putChoice(editor: SharedPreferences.Editor, trustAll: Boolean): SharedPreferences.Editor =
        editor.putBoolean(TRUST_ALL_KEY, trustAll).putInt(VERSION_KEY, CURRENT_VERSION)
}
