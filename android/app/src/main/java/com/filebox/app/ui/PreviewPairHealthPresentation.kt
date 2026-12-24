package com.mounvix.app.ui

import com.mounvix.app.data.folderpair.PreviewHealthConstraints

/** Localized bounded text from exact registration metadata only. */
internal fun previewConstraintLines(constraints: PreviewHealthConstraints): List<String> {
    val window = constraints.utcWindow
    val timeLine = if (window == null) "Временное окно UTC не задано." else {
        val days = listOf("Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс")
            .filterIndexed { index, _ -> window.daysMask and (1 shl index) != 0 }
            .joinToString(", ")
        fun clock(minute: Int) = (minute / 60).toString().padStart(2, '0') + ":" +
            (minute % 60).toString().padStart(2, '0')
        "Окно UTC: $days, с ${clock(window.startMinute)} включительно до ${clock(window.endMinuteExclusive)} не включая."
    }
    return listOf(
        if (constraints.wifiRequired) "Wi-Fi: требуется." else "Wi-Fi: не требуется этой политикой.",
        if (constraints.chargingRequired) "Зарядка: требуется." else "Зарядка: не требуется.",
        if (constraints.allowedSsidCount == 0) "Разрешённых SSID: 0 (без ограничения по имени сети)."
            else "Разрешённых SSID: ${constraints.allowedSsidCount}.",
        timeLine
    )
}
