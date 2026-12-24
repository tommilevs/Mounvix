package com.mounvix.app.ui

/** Describes the checkbox's proposed choice, not a verified TLS connection. */
internal object WebDavTrustChoicePresentation {
    const val label = "Не проверять сертификат и имя сервера"

    fun warning(trustAll: Boolean): String =
        if (trustAll) {
            "Выбрано отключение проверки HTTPS: подлинность сервера не будет проверяться. Возможны подмена сервера и перехват пароля и файлов."
        } else {
            "По умолчанию HTTPS проверяет сертификат и имя сервера. При включении этой настройки подлинность HTTPS-сервера не проверяется."
        }
}
