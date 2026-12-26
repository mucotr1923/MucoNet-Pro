package com.mucahit.minapronet

import android.content.Intent
import android.content.pm.PackageManager
import android.net.TrafficStats
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket

object NativeExec {
    init { System.loadLibrary("fdhelper") }
    @JvmStatic
    external fun execWithFd(fd: Int, path: String, args: Array<String>, keepFd: Int, logPath: String): Int
    @JvmStatic
    external fun pollExit(pid: Int, outStatus: IntArray): Int
}

class MinaVpnService : VpnService() {

    companion object {
        @Volatile var running = false
        @Volatile var busy = false
        @Volatile var stopping = false
        @Volatile var cancelRequested = false
        @Volatile var connectedAt = 0L
        @Volatile var statusText = "Kapalı"
        @Volatile var selectedName = ""
        @Volatile var connectedProfileId = ""
        @Volatile var session = 0
        @Volatile var downBytes = 0L
        @Volatile var upBytes = 0L
        @Volatile var downBps = 0L
        @Volatile var upBps = 0L
        @Volatile var statsReady = false
        @Volatile var statsSource = ""
        // v36: otomatik yeniden baglanma (varsayilan acik; ana sayfadaki
        // dugme "mpn_user" SharedPreferences'inde "auto_reconnect" olarak
        // kalici saklanir, servis her dususte bu ayari yeniden okur).
        @Volatile var autoReconnectEnabled = true
        @Volatile var reconnecting = false
        @Volatile var reconnectAttempt = 0
        // v36/v41: port atlama sayaci. Dugme acik hysteria2/hysteria2_obfs
        // kayitta aktiftir; gercek server_ports atlamasi ayrica mport
        // araligi varsa yapilir.
        val hopCounter = HopCounter()
        @Volatile var hopGeneration = 0
    }

    @Volatile private var tunPfd: ParcelFileDescriptor? = null
    @Volatile private var corePid = -1
    @Volatile private var bridgePid = -1
    @Volatile private var tunPid = -1
    @Volatile private var worker: Thread? = null
    @Volatile private var lastStartId = 0
    private val exitCache = mutableMapOf<Int, String>()
    @Volatile private var statsSession = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        if (intent?.action == "STOP") {
            session++
            cancelRequested = true
            stopping = true
            reconnecting = false
            running = false
            connectedAt = 0L
            statusText = "Kesiliyor..."
            val w = worker
            val sid = startId
            Thread {
                try { w?.join(20000) } catch (_: Exception) {}
                stopVpn()
                busy = false
                running = false
                connectedAt = 0L
                cancelRequested = false
                stopping = false
                statusText = "Kapalı"
                try { stopSelf(sid) } catch (_: Exception) {}
            }.apply { isDaemon = true; name = "mina-stop"; start() }
            return START_NOT_STICKY
        }
        if (running || busy || stopping) {
            statusText = when {
                running -> "Bağlandı"
                stopping -> "Kesiliyor..."
                else -> "Bağlanılıyor..."
            }
            return START_NOT_STICKY
        }
        val profileId = intent?.getStringExtra("server_id")
            ?: intent?.getStringExtra("profile")
            ?: ""
        session++
        val mySession = session
        busy = true
        reconnecting = false
        reconnectAttempt = 0
        hopCounter.reset(false)
        autoReconnectEnabled = autoReconnectPref()
        statusText = "Bağlanılıyor..."
        worker = Thread { connect(profileId, mySession); }.apply { isDaemon = true; name = "mina-connect"; start() }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        session++
        cancelRequested = true
        stopping = true
        reconnecting = false
        running = false
        connectedAt = 0L
        statusText = "Kesiliyor..."
        val w = worker
        val sid = lastStartId
        Thread {
            try { w?.join(20000) } catch (_: Exception) {}
            stopVpn()
            busy = false
            running = false
            connectedAt = 0L
            cancelRequested = false
            stopping = false
            statusText = "Kapalı"
            try { stopSelf(sid) } catch (_: Exception) {}
        }.apply { isDaemon = true; name = "mina-revoke"; start() }
    }

    override fun onDestroy() {
        session++
        cancelRequested = true
        stopping = true
        stopVpn()
        busy = false
        running = false
        connectedAt = 0L
        cancelRequested = false
        stopping = false
        statusText = "Kapalı"
        super.onDestroy()
    }

    private fun connect(profileId: String, mySession: Int, suppressStopSelf: Boolean = false): Boolean {
        var corePidLocal = -1
        var bridgePidLocal = -1
        var tunPidLocal = -1
        var localPfd: ParcelFileDescriptor? = null
        var coreLogPath = ""
        var tunLogPath = ""

        fun ensureAlive() {
            if (cancelRequested || session != mySession) throw InterruptedException("kesildi")
        }
        fun stamp(): String =
            java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
        fun logTo(path: String, msg: String) {
            try { if (path.isNotEmpty()) File(path).appendText(msg + "\n") } catch (_: Exception) {}
        }

        try {
            ensureAlive()
            val profiles = UserServers.loadAll(this)
            val profile = profiles.firstOrNull { it.id == profileId }
                ?: throw IllegalStateException("Bağlanılacak sunucu bulunamadı; uygulamadan sunucuyu seçip tekrar dene")
            val validationErrors = UserServers.validate(profile)
            if (validationErrors.isNotEmpty()) {
                throw IllegalStateException(validationErrors.first())
            }
            selectedName = profile.displayName()
            // v41: Baglanti kurulurken de ana sayfa satiri 0/0 gorunsun.
            // Sayi icat edilmez; kontrol basariyla baglantida baslar.
            hopCounter.reset(UserServers.isPortHopCounterEnabled(profile))
            val isUdpCustom = profile.methodId == "udp_custom"
            val isZivpn = profile.methodId == "zivpn"
            val isDnstt = profile.methodId == "dnstt" || profile.methodId == "paketsiz_dntt"
            // v45: SSH alanlari tam dolu DNSTT kayitta zincir kurulur:
            // dnstt-client 10808'de ic SOCKS, sing-box SSH koprusu final
            // portta (ssh_local_port, bossa 1080) dinler. Bos SSH alanlarinda
            // eski DNSTT-only yol aynen kalir.
            val useChain = isDnstt && UserServers.hasDnsttSshChain(profile)
            val finalSocksPort = if (useChain) UserServers.dnsttSshLocalPort(profile) else 10808
            val coreBin = extractBinary(when { isUdpCustom -> "udp-custom-client"; isZivpn -> "zivpn-client"; isDnstt -> "dnstt-client"; else -> "sing-box" })
            val tun2socks = extractBinary("tun2socks")
            ensureAlive()
            val cfgFile = File(cacheDir, "client.json")
            if (isZivpn) {
                cfgFile.writeText(UserServers.buildZivpnConfig(profile, 10808))
            } else if (!isUdpCustom && !isDnstt) {
                cfgFile.writeText(UserServers.buildConfig(profile, 10808))
            }
            val coreLog = File(filesDir, when { isUdpCustom -> "udp-custom.log"; isZivpn -> "zivpn.log"; isDnstt -> "dnstt.log"; else -> "sing-box.log" }).absolutePath
            val tunLog = File(filesDir, "tun2socks.log").absolutePath
            coreLogPath = coreLog
            tunLogPath = tunLog
            logTo(coreLog, "[${stamp()}] baglan basladi method=${profile.methodId}")
            sweepStaleCores(coreLog) { stamp() }

            corePidLocal = if (isUdpCustom) {
                val target = UserServers.normalizeServerInput(profile.get("server")) + ":" + profile.get("port")
                NativeExec.execWithFd(-1, coreBin, arrayOf(coreBin, target, profile.get("user"), profile.get("password"), "10808"), -1, coreLog)
            } else if (isDnstt) {
                NativeExec.execWithFd(-1, coreBin, arrayOf(coreBin) + UserServers.buildDnsttArgs(profile, 10808), -1, coreLog)
            } else if (isZivpn) {
                NativeExec.execWithFd(-1, coreBin, arrayOf(coreBin, "client", "-c", cfgFile.absolutePath, "--disable-update-check"), -1, coreLog)
            } else {
                NativeExec.execWithFd(-1, coreBin, arrayOf(coreBin, "run", "-c", cfgFile.absolutePath), -1, coreLog)
            }
            corePid = corePidLocal
            if (corePidLocal > 0) logTo(coreLog, "[${stamp()}] cekirdek pid=$corePidLocal baslatildi, socks probe bekleniyor")
            if (corePidLocal <= 0) throw IllegalStateException("cekirdek baslatilamadi (pid=$corePidLocal)")
            ensureAlive()
            // v47: DNSTT prob sureleri uzun (tunel RTT'si saniyeler surer).
            val probeConnectMs = if (isDnstt) 5000 else 3000
            val probeReadMs = if (isDnstt) 15000 else 4000
            var lastProbeDetail = ""
            if (useChain) {
                // v47 kok duzeltme: zincirde ham 10808'e HTTP/SOCKS probu
                // YAPILMAZ. SlowDNS SSH hesaplarinda tunel ucu sshd'dir; ham
                // porta SOCKS probu atmak 'S' banner'i alip her seferinde
                // resetlenen akis dongusu yapiyordu ve kopru hic baslatilamiyordu.
                // Once istemci dinliyor mu dogrula, tunel ucunu yokla,
                // kopruyu kur, SON portu probla.
                val listenOk = waitPort(10808, 10000)
                logTo(coreLog, "[${stamp()}] dnstt istemci 10808 dinleme: " + if (listenOk) "OK" else "port acilmadi (kopru denemesi yine de yapilacak)")
                val cinfoNow = pollInfo(corePidLocal)
                if (cinfoNow.startsWith("KAPANDI")) {
                    val tail = lastLines(coreLog, 4)
                    logTo(coreLog, "[${stamp()}] CEKIRDEK KAPANDI pid=$corePidLocal $cinfoNow")
                    if (tail.isNotEmpty()) logTo(coreLog, "[${stamp()}] cekirdek son satirlar: " + tail.joinToString(" | "))
                    throw IllegalStateException("cekirdek kapandi pid=$corePidLocal $cinfoNow; ayrinti cekirdek gunlugunde")
                }
                ensureAlive()
                // v48: tunel ucu karari yalnizca kanitla verilir; zaman
                // asimi SOCKS sayilmaz, kopru kanitsiz kurulmaz.
                val detect = UserServers.dnsttDetectExit(10808, 60000L) { msg ->
                    ensureAlive()
                    val ci = pollInfo(corePidLocal)
                    if (ci.startsWith("KAPANDI")) throw IllegalStateException("cekirdek tunel ucu yoklamasi sirasinda kapandi pid=$corePidLocal $ci")
                    logTo(coreLog, "[${stamp()}] $msg")
                }
                if (detect.kind == "UNKNOWN") {
                    logTo(coreLog, "[${stamp()}] dnstt tunel ucu: cevap yok (deneme=${detect.attempts}, ${detect.detail})")
                    throw IllegalStateException(UserServers.dnsttFailureReason(true, "stage=exit-detect " + detect.detail, lastLines(coreLog, 40), emptyList()))
                }
                val exitIsSsh = detect.kind == "SSH"
                logTo(coreLog, "[${stamp()}] dnstt tunel ucu: " + if (exitIsSsh) "SSH banner'i kanitla goruldu (ham SSH zinciri, deneme=${detect.attempts})" else "SOCKS selam cevabi kanitla alindi (SOCKS cikisi, deneme=${detect.attempts})")
                val bridgeBin = extractBinary("sing-box")
                val bridgeCfg = File(cacheDir, "dnstt-ssh-chain.json")
                bridgeCfg.writeText(UserServers.buildDnsttSshChainConfig(profile, 10808, finalSocksPort, useSocksDetour = !exitIsSsh))
                val bridgeLog = File(filesDir, "dnstt-ssh.log").absolutePath
                bridgePidLocal = NativeExec.execWithFd(-1, bridgeBin, arrayOf(bridgeBin, "run", "-c", bridgeCfg.absolutePath), -1, bridgeLog)
                bridgePid = bridgePidLocal
                if (bridgePidLocal <= 0) throw IllegalStateException("SSH koprusu baslatilamadi (pid=$bridgePidLocal); ayrinti dnstt-ssh gunlugunde")
                logTo(bridgeLog, "[${stamp()}] ssh koprusu pid=$bridgePidLocal baslatildi, final port=$finalSocksPort bekleniyor")
                var bridgeOk = false
                var bridgeAttempt = 0
                val bridgeDeadline = System.currentTimeMillis() + 60000
                while (System.currentTimeMillis() < bridgeDeadline) {
                    ensureAlive()
                    if (pollInfo(bridgePidLocal).startsWith("KAPANDI")) {
                        throw IllegalStateException(UserServers.dnsttFailureReason(true, lastProbeDetail, lastLines(coreLog, 40), lastLines(bridgeLog, 40)) + " (kopru pid=$bridgePidLocal ${pollInfo(bridgePidLocal)})")
                    }
                    if (pollInfo(corePidLocal).startsWith("KAPANDI")) {
                        throw IllegalStateException(UserServers.dnsttFailureReason(true, lastProbeDetail, lastLines(coreLog, 40), lastLines(bridgeLog, 40)) + " (cekirdek kopru oncesi kapandi pid=$corePidLocal ${pollInfo(corePidLocal)})")
                    }
                    bridgeAttempt++
                    logTo(bridgeLog, "[${stamp()}] final port probu deneme $bridgeAttempt gonderildi (port=$finalSocksPort)")
                    val res = probeHttpDetailed("connectivitycheck.gstatic.com", "/generate_204", probeConnectMs, probeReadMs, finalSocksPort)
                    lastProbeDetail = res.second
                    if (res.first) { bridgeOk = true; break }
                    logTo(bridgeLog, "[${stamp()}] final port probu deneme $bridgeAttempt basarisiz: ${res.second.take(180)}")
                    Thread.sleep(500)
                }
                if (!bridgeOk) {
                    throw IllegalStateException(UserServers.dnsttFailureReason(true, lastProbeDetail, lastLines(coreLog, 40), lastLines(bridgeLog, 40)))
                }
                logTo(bridgeLog, "[${stamp()}] ssh koprusu hazir: 127.0.0.1:$finalSocksPort probe OK")
                logTo(coreLog, "[${stamp()}] socks hazir (zincir): 127.0.0.1:$finalSocksPort probe OK (pid=$corePidLocal)")
            } else {
                var socksOk = false
                val socksDeadline = System.currentTimeMillis() + if (isDnstt) 60000 else 25000
                while (System.currentTimeMillis() < socksDeadline) {
                    ensureAlive()
                    val cinfo = pollInfo(corePidLocal)
                    if (cinfo.startsWith("KAPANDI")) {
                        val tail = lastLines(coreLog, 4)
                        logTo(coreLog, "[${stamp()}] CEKIRDEK KAPANDI pid=$corePidLocal $cinfo")
                        if (tail.isNotEmpty()) logTo(coreLog, "[${stamp()}] cekirdek son satirlar: " + tail.joinToString(" | "))
                        throw IllegalStateException("cekirdek kapandi pid=$corePidLocal $cinfo; ayrinti cekirdek gunlugunde")
                    }
                    val res = probeHttpDetailed("connectivitycheck.gstatic.com", "/generate_204", probeConnectMs, probeReadMs, 10808)
                    lastProbeDetail = res.second
                    if (res.first) { socksOk = true; break }
                    Thread.sleep(500)
                }
                if (!socksOk) {
                    if (isDnstt) {
                        throw IllegalStateException(UserServers.dnsttFailureReason(false, lastProbeDetail, lastLines(coreLog, 40), emptyList()))
                    }
                    throw IllegalStateException("socks probe basarisiz: cekirdek 10808'de gercek trafik veremedi (son durum pid=$corePidLocal ${pollInfo(corePidLocal)}), cekirdek gunlugune bak")
                }
                logTo(coreLog, "[${stamp()}] socks hazir: 127.0.0.1:10808 probe OK (pid=$corePidLocal)")
            }
            ensureAlive()

            val builder = Builder()
                .setSession("MinaProNet")
                .setMtu(1400)
                .addAddress("172.19.0.1", 30)
                .addAddress("fd00:9::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
            // WireGuard profillerinde kullanicinin DNS alani varsa TUN DNS'i o olur;
            // diger metotlarda ve alan bossa eski varsayilanlar korunur.
            var dnsAdded = 0
            if (profile.methodId == "zivpn_udp" || profile.methodId == "wireguard2") {
                for (entry in profile.get("dns").split(',').map { it.trim() }.filter { it.isNotEmpty() }.take(4)) {
                    if (!entry.all { it.isDigit() || it == '.' } && !entry.contains(':')) continue
                    try { builder.addDnsServer(entry); dnsAdded++ } catch (_: Exception) {}
                }
            }
            if (dnsAdded == 0) {
                builder.addDnsServer("1.1.1.1")
                builder.addDnsServer("8.8.8.8")
            }
            try { builder.addDisallowedApplication(packageName) } catch (_: PackageManager.NameNotFoundException) {}
            val pfd = builder.establish() ?: throw IllegalStateException("tun kurulamadı")
            localPfd = pfd
            tunPfd = pfd
            logTo(tunLog, "[${stamp()}] tun kuruldu fd=${pfd.fd}")
            ensureAlive()

            val tunArgs = arrayOf(tun2socks, "--device", "fd://3", "--proxy", "socks5://127.0.0.1:$finalSocksPort", "--loglevel", "info", "--mtu", "1400")
            logTo(tunLog, "[${stamp()}] tun2socks baslatiliyor fd=${pfd.fd} args=" + tunArgs.drop(1).joinToString(" "))
            tunPidLocal = NativeExec.execWithFd(pfd.fd, tun2socks, tunArgs, 3, tunLog)
            tunPid = tunPidLocal
            if (tunPidLocal > 0) logTo(tunLog, "[${stamp()}] tun2socks pid=$tunPidLocal baslatildi") else throw IllegalStateException("tun2socks baslatilamadi (pid=$tunPidLocal)")
            ensureAlive()
            var tunAlive = false
            val tunDeadline = System.currentTimeMillis() + 2500
            while (System.currentTimeMillis() < tunDeadline) {
                ensureAlive()
                if (pollInfo(tunPidLocal).startsWith("KAPANDI")) break
                tunAlive = true
                Thread.sleep(200)
            }
            if (!tunAlive || pollInfo(tunPidLocal).startsWith("KAPANDI")) {
                val tinfo = pollInfo(tunPidLocal)
                logTo(tunLog, "[${stamp()}] TUN2SOCKS KAPANDI pid=$tunPidLocal $tinfo")
                val tail = lastLines(tunLog, 3).joinToString(" | ")
                throw IllegalStateException("tun2socks kapandi pid=$tunPidLocal $tinfo; son gunluk: " + tail.ifEmpty { "(cikti yok)" })
            }
            logTo(tunLog, "[${stamp()}] tun2socks canli pid=$tunPidLocal logBoyut=${File(tunLog).length()}")
            if (pollInfo(corePidLocal).startsWith("KAPANDI")) throw IllegalStateException("cekirdek tun2socks sonrasi kapandi pid=$corePidLocal ${pollInfo(corePidLocal)}")
            if (bridgePidLocal > 0 && pollInfo(bridgePidLocal).startsWith("KAPANDI")) throw IllegalStateException("SSH koprusu tun2socks sonrasi kapandi pid=$bridgePidLocal ${pollInfo(bridgePidLocal)}")
            ensureAlive()

            statusText = "Bağlanılıyor... (sunucu test ediliyor)"
            val throughRes = probeThroughSocks(corePidLocal, tunPidLocal, finalSocksPort, bridgePidLocal, if (isDnstt) 5000 else 3000, if (isDnstt) 15000 else 4000, if (isDnstt) 60000 else 20000)
            if (!throughRes.first) {
                if (!childRunning(corePidLocal) || !childRunning(tunPidLocal) || (bridgePidLocal > 0 && !childRunning(bridgePidLocal))) {
                    throw IllegalStateException("bilesenlerden biri kapandi (cekirdek pid=$corePidLocal ${pollInfo(corePidLocal)}; tun2socks pid=$tunPidLocal ${pollInfo(tunPidLocal)}; kopru pid=$bridgePidLocal ${if (bridgePidLocal > 0) pollInfo(bridgePidLocal) else "yok"}), gunluge bak")
                }
                if (isDnstt) {
                    val bridgeTail = if (bridgePidLocal > 0) lastLines(File(filesDir, "dnstt-ssh.log").absolutePath, 40) else emptyList()
                    throw IllegalStateException(UserServers.dnsttFailureReason(useChain, throughRes.second, lastLines(coreLog, 40), bridgeTail))
                }
                throw IllegalStateException("sunucuya ulasilamadi; bilgiler yanlis olabilir, bilgileri kontrol edip tekrar dene")
            }
            ensureAlive()
            if (!childRunning(corePidLocal) || !childRunning(tunPidLocal) || (bridgePidLocal > 0 && !childRunning(bridgePidLocal))) {
                throw IllegalStateException("bilesenlerden biri kapandi (cekirdek pid=$corePidLocal ${pollInfo(corePidLocal)}; tun2socks pid=$tunPidLocal ${pollInfo(tunPidLocal)}; kopru pid=$bridgePidLocal ${if (bridgePidLocal > 0) pollInfo(bridgePidLocal) else "yok"}), gunluge bak")
            }
            running = true
            connectedAt = System.currentTimeMillis()
            connectedProfileId = profile.id
            // v36/v41/v42: sayac her yeni baglantida sifirlanir. Ana sayfa
            // satiri dugme acik hy2/hy2_obfs kayitta gorunur; sing-box
            // server_ports ile gercek atlama yalnizca mport araligi
            // varsa yapilir. v42 kesinlik kurali: "basarili" yalnizca
            // kanitli atlama + 204 birlikteyse artar (HopDecisionPolicy);
            // telefonda atlama kaniti elde edilemedigi icin basarili
            // artmaz, belirsiz her kontrol basarisiz sayilir.
            val realHoppingNow = UserServers.isRealPortHopping(profile)
            val counterEnabledNow = UserServers.isPortHopCounterEnabled(profile)
            hopCounter.reset(counterEnabledNow, realHoppingNow)
            statusText = "Bağlandı"
            startStats(mySession)
            if (counterEnabledNow) startHopCounter(mySession, coreLog, realHoppingNow)
            startWatchdog(mySession, corePidLocal, tunPidLocal, coreLog, bridgePidLocal, finalSocksPort)
            logTo(coreLog, "[${stamp()}] BAGLANDI pidCore=$corePidLocal pidTun=$tunPidLocal pidBridge=$bridgePidLocal finalPort=$finalSocksPort" + when {
                realHoppingNow -> " portHopping=true hopInterval=${UserServers.HY2_HOP_INTERVAL_SEC}s hopKanitiKesinDegil sayacBasariArtmaz"
                counterEnabledNow -> " portHopCounter=true tekPort=true atlamaYok sayacBasariArtmaz hopInterval=${UserServers.HY2_HOP_INTERVAL_SEC}s"
                else -> ""
            })
            return true
        } catch (e: InterruptedException) {
            running = false
            connectedAt = 0L
            if (session == mySession) statusText = "Kapalı"
            cleanupLocal(corePidLocal, tunPidLocal, localPfd, bridgePidLocal)
            return false
        } catch (e: Exception) {
            val msg = e.message ?: e.javaClass.simpleName
            logTo(coreLogPath, "[${stamp()}] HATA: $msg")
            if (msg.contains("tun2socks") || msg.contains("TUN")) {
                logTo(tunLogPath, "[${stamp()}] HATA: $msg")
            }
            running = false
            connectedAt = 0L
            if (cancelRequested || session != mySession) {
                if (session == mySession) statusText = "Kapalı"
            } else {
                statusText = "Hata: $msg"
            }
            cleanupLocal(corePidLocal, tunPidLocal, localPfd, bridgePidLocal)
            return false
        } finally {
            if (session == mySession && !suppressStopSelf) {
                busy = false
                if (!running) stopSelf()
            }
        }
    }

    private fun svcStamp(): String =
        java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())

    private fun appendLine(path: String, msg: String) {
        try { if (path.isNotEmpty()) File(path).appendText(msg + "\n") } catch (_: Exception) {}
    }

    // Ana sayfadaki "Otomatik yeniden baglanma" dugmesi. Ayar kalicidir;
    // hic yazilmadiysa varsayilan aciktir.
    private fun autoReconnectPref(): Boolean {
        val v = try {
            getSharedPreferences("mpn_user", MODE_PRIVATE).getBoolean("auto_reconnect", true)
        } catch (_: Exception) { autoReconnectEnabled }
        autoReconnectEnabled = v
        return v
    }

    // v36: Baglanti basarili kurulduktan sonra watchdog cekirdek/tun2socks
    // gercekten kapanirsa ayni kayitla en fazla 5 kez yeniden baglanmayi
    // dener (beklemeler: 3-6-12-24-48 sn). Kullanici KES'e basarsa
    // (cancelRequested/stopping/session degisimi) hicbir deneme yapilmaz.
    // Her deneme ve sonucu cekirdek gunlugune (Gunluk) yazilir.
    private fun startAutoReconnect(profileId: String, mySession: Int, coreLogPath: String, reason: String) {
        fun canContinue(): Boolean = AutoReconnectPolicy.shouldReconnect(
            autoReconnectPref(), cancelRequested, stopping, session == mySession, profileId.isNotEmpty()
        )
        val t = Thread {
            var attempt = 0
            var succeeded = false
            try {
                while (attempt < AutoReconnectPolicy.MAX_ATTEMPTS && canContinue()) {
                    val waitMs = AutoReconnectPolicy.WAITS_MS[attempt]
                    statusText = "Otomatik yeniden bağlanma bekleniyor (${waitMs / 1000} sn)…"
                    appendLine(coreLogPath, "[${svcStamp()}] otomatik yeniden baglanma: deneme ${attempt + 1}/${AutoReconnectPolicy.MAX_ATTEMPTS} oncesi ${waitMs / 1000} sn bekleniyor sebep=$reason (ayni kayit)")
                    var waited = 0L
                    while (waited < waitMs && canContinue()) {
                        try { Thread.sleep(250) } catch (_: Exception) {}
                        waited += 250
                    }
                    if (!canContinue()) break
                    attempt++
                    reconnectAttempt = attempt
                    statusText = "Otomatik yeniden bağlanma: deneme $attempt/${AutoReconnectPolicy.MAX_ATTEMPTS}…"
                    appendLine(coreLogPath, "[${svcStamp()}] otomatik yeniden baglanma: deneme $attempt/${AutoReconnectPolicy.MAX_ATTEMPTS} basliyor (ayni kayit)")
                    val ok = connect(profileId, mySession, true)
                    if (ok && running && session == mySession && !cancelRequested && !stopping) {
                        succeeded = true
                        reconnecting = false
                        reconnectAttempt = 0
                        busy = false
                        appendLine(coreLogPath, "[${svcStamp()}] otomatik yeniden baglanma: deneme $attempt/${AutoReconnectPolicy.MAX_ATTEMPTS} basarili, baglanti ana sayfada surduruluyor")
                        break
                    }
                    if (!canContinue()) break
                    appendLine(coreLogPath, "[${svcStamp()}] otomatik yeniden baglanma: deneme $attempt/${AutoReconnectPolicy.MAX_ATTEMPTS} basarisiz")
                    statusText = "Otomatik yeniden bağlanma başarısız (deneme $attempt/${AutoReconnectPolicy.MAX_ATTEMPTS})…"
                }
                if (!succeeded && session == mySession && !cancelRequested && !stopping && !running) {
                    reconnecting = false
                    reconnectAttempt = 0
                    busy = false
                    statusText = "Hata: bağlantı kesildi; otomatik yeniden bağlanma olmadı ($attempt deneme) — BAĞLAN ile tekrar dene"
                    appendLine(coreLogPath, "[${svcStamp()}] otomatik yeniden baglanma durdu: $attempt deneme yapildi, basarili olmadigi icin duruldu; kullanici BAGLAN ile tekrar deneyebilir")
                    try { stopSelf() } catch (_: Exception) {}
                }
            } catch (_: Exception) {
                appendLine(coreLogPath, "[${svcStamp()}] otomatik yeniden baglanma: beklenmeyen hata")
            } finally {
                reconnecting = false
                if (succeeded) reconnectAttempt = 0
            }
        }
        worker = t
        t.isDaemon = true
        t.name = "mina-reconnect"
        t.start()
    }

    // v36/v41/v42/v50: Port atlama sayaci. Gercek aralikta her hop_interval sonunda
    // SOCKS uzerinden kisa bir 204 kontrolu yapilir; sonuc HopDecisionPolicy
    // kesinlik kuraliyle sayilir: basarili yalnizca kayitta gercek atlama
    // yapisi (server_ports) + gozlemlenebilir atlama kaniti + 204 birlikteyse
    // artar. v42 kanit incelemesi (masaustu sing-box 1.14.11): port degisimi
    // sunucu gunlugunde inbound etiketiyle ve isletim sistemi soket tablosunda
    // goruldu, ama istemci cekirdek gunlugu (info/debug) ve Clash API
    // baglanti kaydinda sunucu portu/atlama bilgisi yok; telefon ayari da
    // warn seviyesinde ve Clash API'sizdir. Bu yuzden telefonda kesin
    // kanit elde edilemez, hopProven her kontrolde false kalir ve basarili
    // hic artmaz; her belirsiz kontrol basarisiz sayilir, nedeni Gunluk'e
    // yazilir. Kontrol baglantiyi kesmez; yalnizca sayar ve gunluge yazar.
    private fun startHopCounter(mySession: Int, coreLogPath: String, configuredRealHopping: Boolean) {
        val gen = synchronized(hopCounter) { ++hopGeneration }
        Thread {
            try {
                val intervalMs = UserServers.HY2_HOP_INTERVAL_SEC * 1000L
                var nextAt = System.currentTimeMillis() + intervalMs
                while (true) {
                    if (cancelRequested || stopping || session != mySession || !running || gen != hopGeneration) break
                    val now = System.currentTimeMillis()
                    if (now < nextAt) {
                        try { Thread.sleep(minOf(1000L, nextAt - now)) } catch (_: Exception) {}
                        continue
                    }
                    if (!configuredRealHopping) {
                        // v50: Tek port / aralik yok: atlama yok, sayac artmaz,
                        // 204 probu da yapilmaz. Sebep Gunlukte acik kalir.
                        appendLine(coreLogPath, "[" + svcStamp() + "] port atlama kontrolu: atlama yok/tek port sebep=" + HopDecisionPolicy.reason(false, false, false) + " toplam basarili=" + hopCounter.ok + " basarisiz=" + hopCounter.fail)
                        nextAt += intervalMs
                        val now2 = System.currentTimeMillis()
                        if (nextAt <= now2) nextAt = now2 + intervalMs
                        continue
                    }
                    val res = probeHttpDetailed("connectivitycheck.gstatic.com", "/generate_204", 3000, 4000)
                    if (cancelRequested || stopping || session != mySession || !running || gen != hopGeneration) break
                    val hopProven = false
                    val success = HopDecisionPolicy.isSuccess(configuredRealHopping, hopProven, res.first)
                    hopCounter.recordDecision(configuredRealHopping, hopProven, res.first)
                    appendLine(coreLogPath, "[" + svcStamp() + "] port atlama kontrolu: " + (if (success) "basarili" else "basarisiz") + " sebep=" + HopDecisionPolicy.reason(configuredRealHopping, hopProven, res.first) + " (" + res.second + ") toplam basarili=" + hopCounter.ok + " basarisiz=" + hopCounter.fail)
                    nextAt += intervalMs
                    val now2 = System.currentTimeMillis()
                    if (nextAt <= now2) nextAt = now2 + intervalMs
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; name = "mina-hopcounter"; start() }
    }

    private fun resetStats() {
        synchronized(this) { statsSession++ }
        downBytes = 0L
        upBytes = 0L
        downBps = 0L
        upBps = 0L
        statsReady = false
        statsSource = ""
    }

    // /proc/net/dev'de tun arabirimleri: rx = uygulamadan tunela giden baytlar (giden),
    // tx = tunelden uygulamalara donen baytlar (gelen). Alanlar: rx_bytes [1], tx_bytes [9]
    // (arayuz adindan sonraki bolmede rx_bytes ilk, tx_bytes 9. alandir; toplam liste 17 alan).
    private fun readTunCounters(): LongArray? {
        try {
            var rx = 0L
            var tx = 0L
            var found = false
            for (line in File("/proc/net/dev").readLines()) {
                val colon = line.indexOf(':')
                if (colon < 0) continue
                val iface = line.substring(0, colon).trim()
                if (!iface.startsWith("tun")) continue
                val parts = line.substring(colon + 1).trim().split(Regex("\\s+"))
                if (parts.size >= 9) {
                    val r = parts[0].toLongOrNull()
                    val x = parts[8].toLongOrNull()
                    if (r != null && x != null) { rx += r; tx += x; found = true }
                }
            }
            return if (found) longArrayOf(rx, tx) else null
        } catch (_: Exception) {
            return null
        }
    }

    private fun readDeviceTotals(): LongArray? {
        try {
            val rx = TrafficStats.getTotalRxBytes()
            val tx = TrafficStats.getTotalTxBytes()
            return if (rx < 0 || tx < 0) null else longArrayOf(rx, tx)
        } catch (_: Exception) {
            return null
        }
    }

    private fun startStats(mySession: Int) {
        resetStats()
        val token = statsSession
        Thread {
            try {
                var useTun = true
                var baseTun = readTunCounters()
                var baseDev: LongArray? = null
                if (baseTun == null) {
                    baseDev = readDeviceTotals()
                    useTun = false
                }
                if (baseTun != null || baseDev != null) {
                    var source = if (useTun) "tünel" else "cihaz"
                    var lastDown = 0L
                    var lastUp = 0L
                    var lastAt = System.currentTimeMillis()
                    statsSource = source
                    statsReady = true
                    while (true) {
                        Thread.sleep(1000)
                        if (cancelRequested || session != mySession || !running || statsSession != token) break
                        val now = System.currentTimeMillis()
                        val dt = (now - lastAt) / 1000.0
                        if (dt < 0.2) continue
                        var downTot = -1L
                        var upTot = -1L
                        if (useTun) {
                            val cur = readTunCounters()
                            if (cur == null) {
                                val dev = readDeviceTotals()
                                if (dev == null) continue
                                useTun = false
                                source = "cihaz"
                                baseDev = dev
                                lastDown = 0L
                                lastUp = 0L
                                lastAt = now
                                continue
                            }
                            val b = baseTun
                            if (b == null) { baseTun = cur; continue }
                            upTot = cur[0] - b[0]
                            downTot = cur[1] - b[1]
                            if (downTot < 0 || upTot < 0) { baseTun = cur; lastDown = 0L; lastUp = 0L; lastAt = now; continue }
                        } else {
                            val dev = readDeviceTotals()
                            val b = baseDev
                            if (dev == null || b == null) continue
                            downTot = dev[0] - b[0]
                            upTot = dev[1] - b[1]
                            if (downTot < 0 || upTot < 0) { baseDev = dev; lastDown = 0L; lastUp = 0L; lastAt = now; continue }
                        }
                        if (statsSession != token || session != mySession || !running) break
                        downBytes = downTot
                        upBytes = upTot
                        downBps = ((downTot - lastDown) / dt).toLong().coerceAtLeast(0L)
                        upBps = ((upTot - lastUp) / dt).toLong().coerceAtLeast(0L)
                        statsReady = true
                        statsSource = source
                        lastDown = downTot
                        lastUp = upTot
                        lastAt = now
                    }
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; name = "mina-stats"; start() }
    }

    // Bağlandıktan sonra çekirdek/tun2socks canlılığını izler.
    // v25 düzeltmesi (Galaxy S9'da v24'te tüm metotlarda görüldü): eski
    // watchdog, tek uç noktaya (gstatic generate_204) + UDP DNS probuna
    // bakıp 3 başarısızda çekirdek/tun2socks canlıyken bile bağlantıyı
    // kesiyordu. Kontrol ucu engellenirse/sunucu çıkışı o uca kapalıysa
    // prob hızlıca başarısız oluyor (SOCKS rep=1) ve gerçek trafik
    // çalışırken bağlantı kopuyordu. Yeni kural: KES yalnızca çekirdek
    // veya tun2socks gerçekten kapanırsa olur. HTTP/DNS probları çoklu
    // bağımsız uç noktalardan birden çok yoldan denenir; hepsi başarısız
    // olsa bile süreçler canlıyken bağlantı korunur, hata nedeni her
    // sonda günlüğe yazılır (kullanıcı KES ile kapatabilir).
    private fun startWatchdog(mySession: Int, corePidWatch: Int, tunPidWatch: Int, coreLogWatch: String, bridgePidWatch: Int = -1, socksPortWatch: Int = 10808) {
        fun wstamp(): String =
            java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
        fun wlog(msg: String) {
            try { if (coreLogWatch.isNotEmpty()) File(coreLogWatch).appendText(msg + "\n") } catch (_: Exception) {}
        }
        Thread {
            try {
                val graceEnd = System.currentTimeMillis() + 30000
                var fails = 0
                var warned = false
                while (true) {
                    val inGrace = System.currentTimeMillis() < graceEnd
                    Thread.sleep(if (inGrace) 5000 else 15000)
                    if (cancelRequested || session != mySession || !running) break
                    val coreAlive = childRunning(corePidWatch)
                    val tunAlive = childRunning(tunPidWatch)
                    val bridgeAlive = bridgePidWatch <= 0 || childRunning(bridgePidWatch)
                    if (!coreAlive || !tunAlive || !bridgeAlive) {
                        val deadProfileId = connectedProfileId
                        val deadReason = if (!coreAlive) "cekirdek kapandi" else if (!tunAlive) "tun2socks kapandi" else "ssh koprusu kapandi"
                        wlog("[${wstamp()}] watchdog: bilesen kapandi cekirdek=$coreAlive (${pollInfo(corePidWatch)}) tun2socks=$tunAlive (${pollInfo(tunPidWatch)}) kopru=$bridgeAlive (${if (bridgePidWatch > 0) pollInfo(bridgePidWatch) else "yok"}), kesiliyor")
                        try { stopVpn() } catch (_: Exception) {}
                        // v36: Kullanici KES'e basmadiysa ve dugme aciksa ayni
                        // kayitla otomatik yeniden baglanma denenir. Onceden
                        // basariyla baglanilmis kayit yoksa veya dugme
                        // kapaliysa eski davranis: dur ve hata goster.
                        if (AutoReconnectPolicy.shouldReconnect(autoReconnectPref(), cancelRequested, stopping, session == mySession, deadProfileId.isNotEmpty())) {
                            reconnecting = true
                            reconnectAttempt = 0
                            busy = true
                            statusText = "Bağlantı kesildi, otomatik yeniden bağlanılıyor…"
                            wlog("[${wstamp()}] watchdog: otomatik yeniden baglanma baslatiliyor (ayni kayit, en fazla ${AutoReconnectPolicy.MAX_ATTEMPTS} deneme)")
                            startAutoReconnect(deadProfileId, mySession, coreLogWatch, deadReason)
                        } else {
                            statusText = "Hata: bağlantı kesildi (${if (!coreAlive) "çekirdek kapandı" else if (!tunAlive) "tun2socks kapandı" else "SSH köprüsü kapandı"})"
                            running = false
                            connectedAt = 0L
                            try { stopSelf() } catch (_: Exception) {}
                        }
                        break
                    }
                    if (System.currentTimeMillis() < graceEnd) continue
                    val attempts = mutableListOf<String>()
                    var okDetail = ""
                    val httpEps = listOf(
                        Triple("gstatic204", "connectivitycheck.gstatic.com", "/generate_204"),
                        Triple("example200", "example.com", "/"),
                        Triple("msft200", "www.msftconnecttest.com", "/connecttest.txt")
                    )
                    for ((label, host, path) in httpEps) {
                        val r = probeHttpDetailed(host, path, 5000, 6000, socksPortWatch)
                        attempts += "$label=${r.second}"
                        if (r.first) { okDetail = "$label ${r.second}"; break }
                        if (cancelRequested || session != mySession || !running) break
                    }
                    if (okDetail.isEmpty() && !cancelRequested && session == mySession && running) {
                        val r = probeDnsTcpDetailed(socksPortWatch)
                        attempts += "dnsTcp=${r.second}"
                        if (r.first) okDetail = "dnsTcp ${r.second}"
                    }
                    if (okDetail.isEmpty() && !cancelRequested && session == mySession && running) {
                        val r = probeDnsUdpDetailed(socksPortWatch)
                        attempts += "dnsUdp=${r.second}"
                        if (r.first) okDetail = "dnsUdp ${r.second}"
                    }
                    if (okDetail.isNotEmpty()) {
                        if (fails > 0) wlog("[${wstamp()}] watchdog: kontrol tekrar basarili ($okDetail)")
                        fails = 0
                        warned = false
                    } else {
                        fails++
                        wlog("[${wstamp()}] watchdog: tum kontroller basarisiz ($fails) cekirdek=true tun2socks=true; baglanti korunuyor (kesme yok) | " + attempts.joinToString(" | "))
                        if (fails >= 4 && !warned) {
                            warned = true
                            wlog("[${wstamp()}] watchdog: uyari: tum kontrol uclari arka arkaya basarisiz ama cekirdek/tun2socks canli; baglanti kullanici Kes yapana kadar korunur")
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; name = "mina-watchdog"; start() }
    }

    private fun svcReadFully(inp: java.io.InputStream, buf: ByteArray): Int {
        var off = 0
        while (off < buf.size) {
            val n = try { inp.read(buf, off, buf.size - off) } catch (_: Exception) { -1 }
            if (n <= 0) break
            off += n
        }
        return off
    }

    private fun svcDnsQueryPacket(): ByteArray {
        val labels = "example.com".split(".")
        var size = 12 + 1 + 4
        for (l in labels) size += 1 + l.toByteArray(Charsets.UTF_8).size
        val pkt = ByteArray(size)
        pkt[0] = 0x12; pkt[1] = 0x34
        pkt[2] = 0x01
        pkt[5] = 1
        var pos = 12
        for (l in labels) {
            val b = l.toByteArray(Charsets.UTF_8)
            pkt[pos] = b.size.toByte(); pos++
            b.copyInto(pkt, pos); pos += b.size
        }
        pkt[pos] = 0; pos++
        pkt[pos + 1] = 1
        return pkt
    }

    // SOCKS (10808) üzerinden UDP DNS denetimi; hijack_tcp sayesinde UDP/53
    // sorgusu sing-box içinde TCP DNS'e çevrilir, yani bu kontrol DNS yolunu
    // da doğrular. Ayrıntı (aşama/sonuç) günlüğe yazılmak üzere döndürülür.
    private fun probeDnsUdpDetailed(socksPort: Int = 10808): Pair<Boolean, String> {
        var relaySocket: DatagramSocket? = null
        var tcp: Socket? = null
        var stage = "tcp-connect"
        try {
            tcp = Socket()
            try { protect(tcp) } catch (_: Exception) {}
            tcp.connect(java.net.InetSocketAddress("127.0.0.1", socksPort), 4000)
            tcp.soTimeout = 5000
            stage = "socks-greeting"
            val out = tcp.getOutputStream()
            val inp = tcp.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            val g0 = inp.read(); val g1 = inp.read()
            if (g0 != 5 || g1 != 0) return false to "stage=$stage rep=$g0/$g1"
            stage = "udp-associate"
            out.write(byteArrayOf(5, 3, 0, 1, 127, 0, 0, 1, 0, 0)); out.flush()
            val head = ByteArray(4)
            if (svcReadFully(inp, head) != 4) return false to "stage=$stage cevap yok"
            if (head[0] != 5.toByte() || head[1] != 0.toByte()) return false to "stage=$stage rep=${head[1].toInt() and 0xFF}"
            var relayIp = "127.0.0.1"
            var relayPort = 0
            when (head[3].toInt() and 0xFF) {
                1 -> {
                    val b = ByteArray(6)
                    if (svcReadFully(inp, b) != 6) return false to "stage=$stage ipv4 okunamadi"
                    relayIp = java.net.InetAddress.getByAddress(b.copyOfRange(0, 4)).hostAddress ?: "127.0.0.1"
                    relayPort = ((b[4].toInt() and 0xFF) shl 8) or (b[5].toInt() and 0xFF)
                }
                3 -> {
                    val l = inp.read()
                    if (l <= 0) return false to "stage=$stage alan adi uzunlugu gecersiz"
                    val b = ByteArray(l + 2)
                    if (svcReadFully(inp, b) != b.size) return false to "stage=$stage alan adi okunamadi"
                    relayIp = String(b, 0, l, Charsets.UTF_8)
                    relayPort = ((b[l].toInt() and 0xFF) shl 8) or (b[l + 1].toInt() and 0xFF)
                }
                else -> return false to "stage=$stage bilinmeyen atyp=${head[3].toInt() and 0xFF}"
            }
            if (relayIp.isEmpty() || relayIp == "0.0.0.0" || relayIp == "::") relayIp = "127.0.0.1"
            stage = "udp-query"
            val query = svcDnsQueryPacket()
            val pkt = ByteArray(10 + query.size)
            pkt[3] = 1; pkt[4] = 1; pkt[5] = 1; pkt[6] = 1; pkt[7] = 1
            pkt[8] = 0; pkt[9] = 53
            query.copyInto(pkt, 10)
            relaySocket = DatagramSocket()
            try { protect(relaySocket) } catch (_: Exception) {}
            relaySocket.soTimeout = 5000
            relaySocket.connect(java.net.InetAddress.getByName(relayIp), relayPort)
            relaySocket.send(DatagramPacket(pkt, pkt.size))
            val buf = ByteArray(2048)
            val resp = DatagramPacket(buf, buf.size)
            relaySocket.receive(resp)
            stage = "udp-reply"
            val data = buf.copyOfRange(resp.offset, resp.offset + resp.length)
            if (data.size < 12) return false to "stage=$stage kisa cevap boy=${data.size}"
            val off = when (data[3].toInt() and 0xFF) {
                1 -> 10
                3 -> if (data.size > 4) 5 + (data[4].toInt() and 0xFF) else 0
                4 -> 22
                else -> 0
            }
            if (data.size < off + 12) return false to "stage=$stage bozuk cevap boy=${data.size} off=$off"
            val qid = ((data[off].toInt() and 0xFF) shl 8) or (data[off + 1].toInt() and 0xFF)
            val an = ((data[off + 6].toInt() and 0xFF) shl 8) or (data[off + 7].toInt() and 0xFF)
            val ok = qid == 0x1234 && an > 0
            return ok to "stage=$stage qid_ok=${qid == 0x1234} answers=$an"
        } catch (e: Exception) {
            return false to "stage=$stage hata=${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try { relaySocket?.close() } catch (_: Exception) {}
            try { tcp?.close() } catch (_: Exception) {}
        }
    }

    // SOCKS üzerinden TCP DNS (1.1.1.1:53); sing-box route kuralı port 53'ü
    // hijack-dns ile TCP DNS'e çevirir. UDP yolu çalışmazsa yedek yol budur
    // (probeDnsViaSocks'taki yedeğin watchdog karşılığı).
    private fun probeDnsTcpDetailed(socksPort: Int = 10808): Pair<Boolean, String> {
        var stage = "tcp-connect"
        var sock: Socket? = null
        try {
            sock = Socket()
            try { protect(sock) } catch (_: Exception) {}
            sock.connect(java.net.InetSocketAddress("127.0.0.1", socksPort), 5000)
            sock.soTimeout = 6000
            stage = "socks-greeting"
            val out = sock.getOutputStream()
            val inp = sock.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            val g0 = inp.read(); val g1 = inp.read()
            if (g0 != 5 || g1 != 0) return false to "stage=$stage rep=$g0/$g1"
            stage = "socks-connect-tcpdns"
            out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 0, 53)); out.flush()
            val v = inp.read(); val rep = inp.read()
            if (v != 5 || rep != 0) return false to "stage=$stage rep=$rep"
            inp.read()
            when (inp.read()) {
                1 -> { val b = ByteArray(6); svcReadFully(inp, b) }
                3 -> { val l = inp.read(); if (l > 0) { val b = ByteArray(l + 2); svcReadFully(inp, b) } }
                4 -> { val b = ByteArray(18); svcReadFully(inp, b) }
                else -> return false to "stage=$stage bilinmeyen atyp"
            }
            repeat(2) { inp.read() }
            stage = "dns-query"
            val q = svcDnsQueryPacket()
            out.write(byteArrayOf(((q.size shr 8) and 0xFF).toByte(), (q.size and 0xFF).toByte()))
            out.write(q); out.flush()
            val lb = ByteArray(2)
            if (svcReadFully(inp, lb) != 2) return false to "stage=$stage cevap uzunlugu yok"
            val len = ((lb[0].toInt() and 0xFF) shl 8) or (lb[1].toInt() and 0xFF)
            if (len <= 0 || len > 4096) return false to "stage=$stage gecersiz uzunluk=$len"
            val resp = ByteArray(len)
            if (svcReadFully(inp, resp) != len) return false to "stage=$stage kisa cevap"
            if (resp.size < 12) return false to "stage=$stage bozuk cevap"
            val an = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
            return (an > 0) to "stage=$stage answers=$an"
        } catch (e: Exception) {
            return false to "stage=$stage hata=${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    // SOCKS üzerinden HTTP kontrolü; sonuç ve aşama bilgisi ayrıntılı
    // döndürülür (watchdog günlüğü gerçek hata nedenini göstersin diye).
    private fun probeHttpDetailed(host: String, path: String, connectMs: Int, readMs: Int, socksPort: Int = 10808): Pair<Boolean, String> {
        var stage = "tcp-connect"
        var s: Socket? = null
        try {
            s = Socket()
            try { protect(s) } catch (_: Exception) {}
            s.connect(java.net.InetSocketAddress("127.0.0.1", socksPort), connectMs)
            s.soTimeout = readMs
            stage = "socks-greeting"
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            val g0 = inp.read(); val g1 = inp.read()
            if (g0 != 5 || g1 != 0) return false to "stage=$stage rep=$g0/$g1"
            stage = "socks-connect"
            val hostBytes = host.toByteArray(Charsets.UTF_8)
            val req = ByteArray(5 + hostBytes.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hostBytes.size.toByte()
            hostBytes.copyInto(req, 5)
            req[req.size - 2] = 0; req[req.size - 1] = 80
            out.write(req); out.flush()
            val v = inp.read(); val rep = inp.read()
            if (v != 5 || rep != 0) return false to "stage=$stage rep=$rep"
            inp.read()
            when (inp.read()) {
                1 -> { repeat(4) { inp.read() } }
                3 -> { val l = inp.read(); repeat(if (l < 0) 0 else l) { inp.read() } }
                4 -> { repeat(16) { inp.read() } }
                else -> return false to "stage=$stage bilinmeyen atyp"
            }
            repeat(2) { inp.read() }
            stage = "http-request"
            val http = "GET $path HTTP/1.0\r\nHost: $host\r\nConnection: close\r\n\r\n"
            out.write(http.toByteArray(Charsets.UTF_8)); out.flush()
            stage = "http-reply"
            val buf = ByteArray(256)
            val n = inp.read(buf)
            if (n <= 0) return false to "stage=$stage bos cevap"
            val head = String(buf, 0, n, Charsets.UTF_8)
            val line = head.lineSequence().firstOrNull() ?: ""
            val code = line.split(" ").getOrNull(1) ?: "?"
            return (code == "204" || code == "200") to "stage=$stage status=$code"
        } catch (e: Exception) {
            return false to "stage=$stage hata=${e.javaClass.simpleName}: ${e.message}"
        } finally {
            try { s?.close() } catch (_: Exception) {}
        }
    }

    private fun probeOnce(socksPort: Int = 10808): Boolean =
        probeHttpDetailed("connectivitycheck.gstatic.com", "/generate_204", 3000, 4000, socksPort).first

    // v47: sureler parametrik; DNSTT'de uzun sureler + son prob detayi.
    private fun probeThroughSocks(corePid: Int, tunPid: Int, socksPort: Int = 10808, bridgePid: Int = -1, connectMs: Int = 3000, readMs: Int = 4000, deadlineMs: Long = 20000): Pair<Boolean, String> {
        val deadline = System.currentTimeMillis() + deadlineMs
        var lastDetail = ""
        while (System.currentTimeMillis() < deadline) {
            if (cancelRequested) return false to lastDetail
            if (!childRunning(corePid) || !childRunning(tunPid) || (bridgePid > 0 && !childRunning(bridgePid))) return false to lastDetail
            try {
                val res = probeHttpDetailed("connectivitycheck.gstatic.com", "/generate_204", connectMs, readMs, socksPort)
                lastDetail = res.second
                if (res.first) return true to lastDetail
            } catch (_: Exception) {}
            try { Thread.sleep(700) } catch (_: Exception) {}
        }
        return false to lastDetail
    }

    private fun cleanupLocal(core: Int, tun: Int, pfd: ParcelFileDescriptor?, bridge: Int = -1) {
        synchronized(this) {
            if (core > 0 && corePid == core) corePid = -1
            if (tun > 0 && tunPid == tun) tunPid = -1
            if (bridge > 0 && bridgePid == bridge) bridgePid = -1
            if (pfd != null && tunPfd === pfd) tunPfd = null
        }
        try { pfd?.close() } catch (_: Exception) {}
        killPids(core, tun, bridge)
    }

    @Synchronized
    fun stopVpn() {
        val t = tunPid
        val c = corePid
        val b = bridgePid
        val pfd = tunPfd
        tunPid = -1
        corePid = -1
        bridgePid = -1
        tunPfd = null
        running = false
        connectedAt = 0L
        connectedProfileId = ""
        hopCounter.reset(false)
        synchronized(hopCounter) { hopGeneration++ }
        resetStats()
        try { pfd?.close() } catch (_: Exception) {}
        killPids(t, c, b)
    }

    private fun extractBinary(name: String): String {
        val dir = File(filesDir, "bin"); if (!dir.exists()) dir.mkdirs()
        val out = File(dir, name)
        val srcSize = try { assets.openFd("bin/$name").length } catch (_: Exception) { -1L }
        if (!out.exists() || (srcSize >= 0 && out.length() != srcSize)) {
            assets.open("bin/$name").use { input -> out.outputStream().use { input.copyTo(it) } }
        }
        try { Os.chmod(out.absolutePath, 493) } catch (_: ErrnoException) { out.setExecutable(true, false) }
        return out.absolutePath
    }

    private fun waitPort(port: Int, timeoutMs: Long): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            if (cancelRequested) return false
            try { Socket("127.0.0.1", port).use { return true } } catch (_: Exception) { Thread.sleep(120) }
        }
        return false
    }

    // Gercek cikis durumu: native waitpid (WNOHANG). Halen calisiyorsa "CALISIYOR",
    // kapandiysa "KAPANDI exit=<kod>" veya "KAPANDI signal=<no>".
    // Daha once kapanmis bir pid icin ilk sonuc onbellekten doner.
    @Synchronized
    private fun pollInfo(pid: Int): String {
        if (pid <= 0) return "KAPANDI(yok)"
        exitCache[pid]?.let { return it }
        val arr = intArrayOf(0)
        val r = try { NativeExec.pollExit(pid, arr) } catch (_: Exception) { -1 }
        val info = when (r) {
            1 -> if (arr[0] >= 0) "KAPANDI exit=${arr[0]}" else "KAPANDI signal=${-arr[0]}"
            0 -> "CALISIYOR"
            else -> if (isPidAlive(pid)) "CALISIYOR" else "KAPANDI exit=bilinmiyor"
        }
        if (info.startsWith("KAPANDI")) exitCache[pid] = info
        return info
    }

    private fun childRunning(pid: Int): Boolean = pollInfo(pid).startsWith("CALIS")

    private fun lastLines(path: String, n: Int): List<String> {
        return try {
            File(path).readText().lines().filter { it.isNotBlank() }.takeLast(n)
        } catch (_: Exception) { emptyList() }
    }

    // Onceki denemeden/surumden kalan cekirdek/tun2socks surecini temizler
    // (orn. 10808'i tutan eski cekirdek yeninin baglanmasini engellerdi).
    private fun sweepStaleCores(logPath: String, stamp: () -> String) {
        fun slog(msg: String) { try { File(logPath).appendText(msg + "\n") } catch (_: Exception) {} }
        val myPid = android.os.Process.myPid()
        val needles = listOf("$filesDir/bin/udp-custom-client", "$filesDir/bin/zivpn-client", "$filesDir/bin/dnstt-client", "$filesDir/bin/sing-box", "$filesDir/bin/tun2socks")
        val found = mutableListOf<Int>()
        try {
            File("/proc").listFiles()?.forEach { d ->
                val pid = d.name.toIntOrNull() ?: return@forEach
                if (pid == myPid) return@forEach
                try {
                    val cmd = File(d, "cmdline").readText()
                    if (needles.any { cmd.contains(it) }) found.add(pid)
                } catch (_: Exception) {}
            }
        } catch (_: Exception) {}
        for (pid in found.distinct()) {
            slog("[${stamp()}] eski cekirdek temizleniyor pid=$pid")
            killPids(pid, -1)
        }
        if (found.isNotEmpty()) { try { Thread.sleep(150) } catch (_: Exception) {} }
        try {
            Socket().use { s ->
                s.connect(java.net.InetSocketAddress("127.0.0.1", 10808), 700)
                slog("[${stamp()}] UYARI: baslamadan once 10808 dinleniyor gorundu (eski cekirdek kalmis olabilir)")
            }
        } catch (_: Exception) {}
    }

    private fun isPidAlive(pid: Int): Boolean {
        if (pid <= 0) return false
        return try {
            val stat = File("/proc/$pid/stat")
            if (!stat.exists()) {
                false
            } else {
                val txt = stat.readText()
                val close = txt.lastIndexOf(')')
                if (close < 0) {
                    true
                } else {
                    val state = txt.substring(close + 1).trim().split(" ").firstOrNull() ?: ""
                    state.isNotEmpty() && state != "Z" && state != "X"
                }
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun killPids(vararg pidsIn: Int) {
        val pids = pidsIn.filter { it > 0 }.distinct()
        if (pids.isEmpty()) return
        for (pid in pids) {
            try { Os.kill(pid, OsConstants.SIGTERM) } catch (_: Exception) {}
        }
        var waited = 0
        while (waited < 900 && pids.any { childRunning(it) }) {
            try { Thread.sleep(90) } catch (_: Exception) {}
            waited += 90
        }
        for (pid in pids) {
            if (childRunning(pid)) {
                try { Os.kill(pid, OsConstants.SIGKILL) } catch (_: Exception) {}
            }
        }
        waited = 0
        while (waited < 600 && pids.any { childRunning(it) }) {
            try { Thread.sleep(90) } catch (_: Exception) {}
            waited += 90
        }
        try { Thread.sleep(80) } catch (_: Exception) {}
    }
}
