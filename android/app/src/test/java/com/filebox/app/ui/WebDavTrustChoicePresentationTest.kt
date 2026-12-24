package com.mounvix.app.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class WebDavTrustChoicePresentationTest {
    @Test
    fun checkboxNamesBothDisabledChecksRatherThanCertificateEnrollment() {
        assertEquals("Не проверять сертификат и имя сервера", WebDavTrustChoicePresentation.label)
    }

    @Test
    fun defaultExplainsHttpsChecksAndTheEffectOfOptIn() {
        assertEquals(
            "По умолчанию HTTPS проверяет сертификат и имя сервера. При включении этой настройки подлинность HTTPS-сервера не проверяется.",
            WebDavTrustChoicePresentation.warning(false),
        )
    }

    @Test
    fun selectedBypassWarnsOfMissingIdentityAndInterceptionWithoutClaimingConnection() {
        assertEquals(
            "Выбрано отключение проверки HTTPS: подлинность сервера не будет проверяться. Возможны подмена сервера и перехват пароля и файлов.",
            WebDavTrustChoicePresentation.warning(true),
        )
    }
}
