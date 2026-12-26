package com.mucahit.minapronet

// v36: otomatik yeniden baglanma karari ve port atlama sayaci.
// Bu dosya Android'e bagimli degildir; karar kurallari bilgisayarda
// JVM ile dogrudan test edilir (bkz. v36 kontrol listesi).

object AutoReconnectPolicy {
    const val MAX_ATTEMPTS = 5

    // Deneme oncesi beklemeler (sn): 3, 6, 12, 24, 48.
    val WAITS_MS: LongArray = longArrayOf(3_000L, 6_000L, 12_000L, 24_000L, 48_000L)

    // Yeniden baglanma yalnizca su durumda denenir:
    // ana sayfadaki dugme acik, kullanici KES'e basmamis (cancel/stopping yok),
    // oturum hala ayni ve yeniden baglanilacak kayit belli.
    fun shouldReconnect(
        autoEnabled: Boolean,
        cancelRequested: Boolean,
        stopping: Boolean,
        sessionMatches: Boolean,
        hasProfile: Boolean
    ): Boolean = autoEnabled && !cancelRequested && !stopping && sessionMatches && hasProfile
}

// v42: Port atlama sayaci kesinlik kurali. "Basarili" yalnizca uc sey
// birlikteyse artar: (a) kayitta gecerli mport araligi var ve ayar
// server_ports/hop_interval ile gercekten yazilmis, (b) portun
// degistigi gozlemlenebilir kesin kanitla gorulmus, (c) o atlamadan
// sonra yapilan SOCKS generate_204 kontrolu basarili donmus.
// Bunlardan biri yoksa kontrol "basarisiz" sayilir; asla basarili
// yazilmaz. 204 tek basina kanit degildir (tek portta da gelir).
// Her yeni baglantida reset(false/true) ile sifirdan baslanir.
object HopDecisionPolicy {
    fun isSuccess(configuredRealHopping: Boolean, hopProven: Boolean, probeOk: Boolean): Boolean =
        configuredRealHopping && hopProven && probeOk

    // v50: Gercek mport araligi yoksa (tek port) atlama kontrolu
    // basarisizlik SAYILMAZ. shouldCount false ise sayac artirilmaz;
    // Gunluk satiri yine "atlama yok/tek port" sebebiyle yazilir ama
    // 204 probu yapilmaz, ok/fail degismez.
    fun shouldCount(configuredRealHopping: Boolean): Boolean = configuredRealHopping

    fun reason(configuredRealHopping: Boolean, hopProven: Boolean, probeOk: Boolean): String = when {
        !configuredRealHopping -> "atlama yok/tek port: mport araligi yok, atlama yapilmaz, sayac artirilmadi"
        !hopProven -> "atlama kaniti yok: kesin degil"
        !probeOk -> "atlama kaniti var ama 204 kontrolu basarisiz"
        else -> "kanitli atlama + 204 kontrolu basarili"
    }
}

class HopCounter {
    @Volatile var active: Boolean = false
    // v50: kayitta gercek mport araligi + toggle var mi? Yoksa
    // (tek port) ana sayfa satiri basarisizlik sayisi DEGIL,
    // "Port atlama yok (tek port)" metnini gosterir.
    @Volatile var realHopping: Boolean = false
    @Volatile var ok: Int = 0
    @Volatile var fail: Int = 0

    @Synchronized
    fun reset(newActive: Boolean, newRealHopping: Boolean = false) {
        active = newActive
        realHopping = newRealHopping
        ok = 0
        fail = 0
    }

    @Synchronized
    fun record(success: Boolean) {
        if (success) ok++ else fail++
    }

    // v50: Araliksiz (tek port) kontrol sayaci ARTIRMAZ ve false doner.
    // Gercek araliliga v42 kurali aynen uygulanir: kesin kanitsiz
    // basarili olmaz, belirsiz kontrol basarisiz sayilir.
    @Synchronized
    fun recordDecision(configuredRealHopping: Boolean, hopProven: Boolean, probeOk: Boolean): Boolean {
        if (!HopDecisionPolicy.shouldCount(configuredRealHopping)) return false
        record(HopDecisionPolicy.isSuccess(configuredRealHopping, hopProven, probeOk))
        return true
    }
}

// v41: Ana sayfa port atlama satirinin gorunurluk karari. Android'e
// bagimli degildir; JVM testiyle dogrudan dogrulanir. Satir, sayac
// aktifken baglanti kurulurken/yeniden baglanirken ve baglantida
// gorunur. KES/stopping durumunda gizlenir.
object HopVisibilityPolicy {
    fun shouldShow(
        active: Boolean,
        running: Boolean,
        busy: Boolean,
        reconnecting: Boolean,
        stopping: Boolean,
        cancelRequested: Boolean
    ): Boolean = active && !stopping && !cancelRequested && (running || busy || reconnecting)
}
