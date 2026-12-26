package com.mucahit.minapronet

import android.app.Activity
import android.app.AlertDialog
import android.content.DialogInterface
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.style.BackgroundColorSpan
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.view.Gravity
import android.view.View
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import java.io.File
import java.util.Locale
import java.util.UUID

class MainActivity : Activity() {

    private val handler = Handler(Looper.getMainLooper())

    // Ortak görünümler (metotlar ekranı)
    private lateinit var dotView: TextView
    private lateinit var statusView: TextView
    private lateinit var timeView: TextView
    private lateinit var downSpeedView: TextView
    private lateinit var upSpeedView: TextView
    private lateinit var downBytesView: TextView
    private lateinit var upBytesView: TextView
    private lateinit var statsNoteView: TextView
    private lateinit var hopView: TextView
    private lateinit var autoReconnectSwitch: Switch
    private lateinit var selectedView: TextView
    private lateinit var infoView: TextView
    private lateinit var countView: TextView
    private lateinit var listBox: LinearLayout
    private lateinit var connectBtn: Button
    private lateinit var methodsRoot: LinearLayout
    private lateinit var scrollView: ScrollView
    private lateinit var holder: FrameLayout

    private var servers: MutableList<ServerProfile> = mutableListOf()
    private var selectedMethodId: String = UserServers.METHODS.first().id
    private var selectedServerId: String = ""
    private var filterText: String = ""
    private var pendingSwitchServerId: String? = null
    private var pendingStartServerId: String? = null
    private var pendingSince: Long = 0L
    private var lastBtnState: String = ""
    private var screenTag: String = "methods"
    private var logRefreshRunnable: Runnable? = null

    private val teal = Color.rgb(20, 184, 166)
    private val tealDark = Color.rgb(13, 148, 136)
    private val orange = Color.rgb(251, 191, 36)
    private val red = Color.rgb(220, 38, 38)
    private val amber = Color.rgb(217, 119, 6)
    private val green = Color.rgb(74, 222, 128)
    private val cardBg = Color.rgb(17, 28, 46)
    private val cardBgSel = Color.rgb(22, 40, 63)
    private val cardStroke = Color.rgb(34, 49, 77)
    private val dim = Color.rgb(148, 163, 184)
    private val bgDark = Color.rgb(11, 18, 32)
    private val statBg = Color.rgb(24, 38, 60)

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

    private fun rounded(bg: Int, radiusDp: Int, stroke: Int? = null, strokeDp: Int = 1): GradientDrawable {
        val d = GradientDrawable()
        d.shape = GradientDrawable.RECTANGLE
        d.cornerRadius = dp(radiusDp).toFloat()
        d.setColor(bg)
        if (stroke != null) d.setStroke(dp(strokeDp), stroke)
        return d
    }

    private fun tv(text: String, size: Float, color: Int, bold: Boolean = false, mono: Boolean = false): TextView {
        return TextView(this).apply {
            this.text = UiText.tr(text)
            textSize = size
            setTextColor(color)
            typeface = when {
                mono -> Typeface.MONOSPACE
                bold -> Typeface.DEFAULT_BOLD
                else -> Typeface.DEFAULT
            }
        }
    }

    private fun smallBtn(text: String, bg: Int, txtColor: Int = Color.WHITE): Button {
        return Button(this).apply {
            this.text = UiText.tr(text)
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(txtColor)
            background = rounded(bg, 10, if (bg == cardBg) cardStroke else null, 1)
            minimumHeight = dp(44)
            setPadding(dp(8), 0, dp(8), 0)
        }
    }

    private fun toast(msg: String, long: Boolean = false) {
        Toast.makeText(this, UiText.tr(msg), if (long) Toast.LENGTH_LONG else Toast.LENGTH_SHORT).show()
    }

    private fun prefs() = getSharedPreferences("mpn_user", MODE_PRIVATE)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        servers = UserServers.loadAll(this)
        UserServers.ensureReadyProfiles(this, servers)
        UserServers.ensureBuiltinProfiles(this, servers)
        MinaVpnService.autoReconnectEnabled = prefs().getBoolean("auto_reconnect", true)
        UiText.lang = prefs().getString("ui_lang", "en") ?: "en"
        val savedServer = prefs().getString("sel_server", null)
        if (savedServer != null && servers.any { it.id == savedServer }) selectedServerId = savedServer
        else if (servers.any { it.id == UserServers.READY_UDP_ID }) selectedServerId = UserServers.READY_UDP_ID
        val savedMethod = prefs().getString("sel_method", null)
        val selSrv = servers.firstOrNull { it.id == selectedServerId }
        selectedMethodId = when {
            savedMethod != null && UserServers.methodById(savedMethod) != null -> savedMethod
            selSrv != null -> selSrv.methodId
            else -> UserServers.METHODS.first().id
        }

        holder = FrameLayout(this).apply { setBackgroundColor(bgDark) }
        scrollView = ScrollView(this).apply { addView(holder) }
        setContentView(scrollView)

        methodsRoot = buildMethodsScreen()
        showMethodsScreen()
        handler.post(ticker)
    }

    private val ticker = object : Runnable {
        override fun run() {
            updateStatus()
            if (!isFinishing) handler.postDelayed(this, 500)
        }
    }

    override fun onDestroy() {
        handler.removeCallbacks(ticker)
        logRefreshRunnable?.let { handler.removeCallbacks(it) }
        logRefreshRunnable = null
        super.onDestroy()
    }

    @Suppress("DEPRECATION")
    override fun onBackPressed() {
        when (screenTag) {
            "servers" -> showMethodsScreen()
            "form" -> showServersScreen(selectedMethodId)
            else -> super.onBackPressed()
        }
    }

    private fun showScreen(view: View, tag: String) {
        screenTag = tag
        holder.removeAllViews()
        holder.addView(view)
        scrollView.post { scrollView.scrollTo(0, 0) }
    }

    private fun pageRoot(): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(28))
        }
    }

    private fun statCard(title: String, valueView: TextView): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(statBg, 12, cardStroke, 1)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            addView(tv(title, 11f, dim, bold = true))
            addView(valueView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, 0) })
        }
    }

    private fun fmtBytes(v: Long): String {
        val units = listOf("B", "KB", "MB", "GB", "TB")
        var value = v.toDouble()
        var u = 0
        while (value >= 1024.0 && u < units.size - 1) { value /= 1024.0; u++ }
        return if (u == 0) "$v B" else String.format(Locale("tr", "TR"), "%.1f %s", value, units[u])
    }

    private fun fmtSpeed(v: Long): String = fmtBytes(v) + "/s"

    // ---------------- Metotlar ekranı ----------------

    private fun buildMethodsScreen(): LinearLayout {
        val root = pageRoot()

        val header = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val g = GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT, intArrayOf(Color.rgb(13, 148, 136), Color.rgb(37, 99, 235)))
            g.cornerRadius = dp(20).toFloat()
            background = g
            setPadding(dp(20), dp(18), dp(20), dp(18))
        }
        header.addView(tv("MücoNet Pro", 26f, Color.WHITE, bold = true))
        header.addView(tv("24 metot • hazır ve kendi sunucuların • kayıtlar şifreli", 13f, Color.rgb(219, 234, 254)))
        root.addView(header, LinearLayout.LayoutParams(-1, -2))
        val langBtn = smallBtn(if (UiText.lang == "tr") "Language: TR — switch to English" else "Dil: EN — Türkçeye geç", cardBg).apply {
            setOnClickListener {
                val next = if (UiText.lang == "tr") "en" else "tr"
                prefs().edit().putString("ui_lang", next).apply()
                UiText.lang = next
                recreate()
            }
        }
        root.addView(langBtn, LinearLayout.LayoutParams(-1, dp(48)).apply { setMargins(0, dp(8), 0, 0) })

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(cardBg, 20, cardStroke, 1)
            setPadding(dp(20), dp(16), dp(20), dp(16))
        }
        val statusRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        dotView = tv("●", 22f, red)
        statusView = tv("Kapalı", 19f, Color.WHITE, bold = true)
        statusRow.addView(dotView)
        statusRow.addView(statusView, LinearLayout.LayoutParams(-2, -2).apply { setMargins(dp(8), 0, 0, 0) })
        card.addView(statusRow)
        timeView = tv("00:00:00", 30f, Color.WHITE, mono = true, bold = true)
        card.addView(timeView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(4), 0, 0) })
        card.addView(tv("bağlı kalma süresi", 12f, dim))
        selectedView = tv("", 13f, dim)
        card.addView(selectedView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(10), 0, 0) })
        infoView = tv("", 12f, dim)
        card.addView(infoView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(4), 0, 0) })
        downSpeedView = tv("0 B/s", 17f, Color.WHITE, mono = true, bold = true)
        upSpeedView = tv("0 B/s", 17f, Color.WHITE, mono = true, bold = true)
        downBytesView = tv("0 B", 15f, Color.WHITE, mono = true, bold = true)
        upBytesView = tv("0 B", 15f, Color.WHITE, mono = true, bold = true)
        val speedRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        speedRow.addView(statCard("↓ İNDİRME HIZI", downSpeedView), LinearLayout.LayoutParams(0, -2, 1f).apply { setMargins(0, 0, dp(6), 0) })
        speedRow.addView(statCard("↑ YÜKLEME HIZI", upSpeedView), LinearLayout.LayoutParams(0, -2, 1f).apply { setMargins(dp(6), 0, 0, 0) })
        card.addView(speedRow, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(14), 0, 0) })
        val dataRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        dataRow.addView(statCard("GELEN VERİ", downBytesView), LinearLayout.LayoutParams(0, -2, 1f).apply { setMargins(0, 0, dp(6), 0) })
        dataRow.addView(statCard("GİDEN VERİ", upBytesView), LinearLayout.LayoutParams(0, -2, 1f).apply { setMargins(dp(6), 0, 0, 0) })
        card.addView(dataRow, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(8), 0, 0) })
        statsNoteView = tv("Bağlanınca canlı trafik burada gösterilir", 11f, dim)
        card.addView(statsNoteView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(8), 0, 0) })
        // v36/v41: Port atlama sayaci dugme acik hy2/hy2_obfs baglantida
        // ana sayfada gorunur; 5 sn'de bir kontroller ticker ile canli yenilenir (v49).
        hopView = tv("", 13f, teal, bold = true)
        hopView.visibility = View.GONE
        card.addView(hopView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(6), 0, 0) })
        // v36: Otomatik yeniden baglanma dugmesi (kalici, varsayilan acik).
        autoReconnectSwitch = Switch(this).apply {
            text = UiText.tr("Otomatik yeniden bağlanma")
            setTextColor(Color.WHITE)
            textSize = 15f
            isChecked = prefs().getBoolean("auto_reconnect", true)
            contentDescription = UiText.tr("Bağlantı kendiliğinden kesilirse aynı sunucuyla en fazla 5 kez yeniden bağlanmayı dene; KES her zaman durdurur")
            setOnCheckedChangeListener { _, checked ->
                prefs().edit().putBoolean("auto_reconnect", checked).apply()
                MinaVpnService.autoReconnectEnabled = checked
            }
        }
        card.addView(autoReconnectSwitch, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(8), 0, 0) })
        card.addView(tv("Açıkken bağlantı kendiliğinden düşerse aynı kayıtla en fazla 5 kez (3-6-12-24-48 sn beklemeyle) yeniden bağlanma denenir; KES her zaman durdurur", 11f, dim), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, 0) })
        root.addView(card, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(14), 0, 0) })

        connectBtn = Button(this).apply {
            text = UiText.tr("▶  BAĞLAN")
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = rounded(teal, 16)
            minimumHeight = dp(62)
            setOnClickListener { onConnectClicked() }
        }
        connectBtn.contentDescription = UiText.tr("Seçili sunucuya bağlan veya bağlantıyı kes")
        root.addView(connectBtn, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(14), 0, 0) })

        val logBtn = smallBtn("Günlük", cardBg).apply {
            setOnClickListener { showLogs() }
        }
        val clearLogBtn = smallBtn("Temizle", cardBg).apply {
            setOnClickListener { confirmClearLogs() }
        }
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        btnRow.addView(logBtn, LinearLayout.LayoutParams(0, dp(48), 1f).apply { setMargins(0, dp(10), dp(6), 0) })
        btnRow.addView(clearLogBtn, LinearLayout.LayoutParams(0, dp(48), 1f).apply { setMargins(dp(6), dp(10), 0, 0) })
        root.addView(btnRow)

        // v27: bağlantı linki yapıştırma geri eklendi (v15-17'de kaldırılmıştı).
        // parseLink daha once yalnizca Guncele adaylarinda kullaniliyordu;
        // artik kullanici link/WireGuard .conf yapıştırıp formu dolu açabilir.
        val pasteBtn = smallBtn("Bağlantı linki yapıştır (vless, vmess, trojan, ss, hy2, wireguard)", cardBg).apply {
            setOnClickListener { showPasteLinkDialog() }
        }
        root.addView(pasteBtn, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(8), 0, 0) })

        val searchBox = EditText(this).apply {
            hint = UiText.tr("Metot ara (örn. udp, reality, ws)...")
            setHintTextColor(dim)
            setTextColor(Color.WHITE)
            textSize = 15f
            isSingleLine = true
            background = rounded(cardBg, 12, cardStroke, 1)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            contentDescription = UiText.tr("Bağlantı metodu ara")
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
                override fun afterTextChanged(s: Editable?) {
                    filterText = s?.toString() ?: ""
                    rebuildMethodList()
                }
            })
        }
        root.addView(searchBox, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(18), 0, 0) })

        val headRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        headRow.addView(tv("BAĞLANTI METODU SEÇ", 14f, teal, bold = true), LinearLayout.LayoutParams(0, -2, 1f))
        countView = tv("", 12f, dim)
        headRow.addView(countView)
        root.addView(headRow, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(16), 0, dp(8)) })

        listBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(listBox)

        val note = tv(
            "Sunucunu eklemek için bir metoda dokun, sonra \"Sunucu ekle\" ile bilgilerini gir. " +
                "Yerleşik sunucular bu sürüm yapılmadan önce bilgisayarda gerçek trafik ve tünel testiyle doğrulandı; uygulama içinde tarama yapılmaz, seçip bağlanabilirsin. " +
                "Hazır kayıtlar (UDPUDPCUSTOM1, UDPZIVPN1) asla silinmez; 31 Aralık 2026'da bitiyorlar. " +
                "Bağlantı linkini (vless, vmess, trojan, ss, hysteria2, wireguard vb.) ana ekrandaki \"Bağlantı linki yapıştır\" düğmesinden doldurabilirsin. " +
                "Sorun olursa Günlük ekranının görüntüsünü gönder.",
            13f, dim
        ).apply { visibility = View.GONE }
        val infoBtn = smallBtn("Bilgi", cardBg).apply {
            contentDescription = UiText.tr("Bilgi metnini göster veya gizle")
            setOnClickListener {
                note.visibility = if (note.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            }
        }
        root.addView(infoBtn, LinearLayout.LayoutParams(-1, dp(48)).apply { setMargins(0, dp(18), 0, 0) })
        root.addView(note, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(12), 0, 0) })

        return root
    }

    private fun showMethodsScreen() {
        showScreen(methodsRoot, "methods")
        rebuildMethodList()
        updateStatus()
    }

    private fun serversOf(methodId: String): List<ServerProfile> = servers.filter { it.methodId == methodId }
    private fun selectedServer(): ServerProfile? = servers.firstOrNull { it.id == selectedServerId }

    private fun selectMethod(id: String) {
        selectedMethodId = id
        prefs().edit().putString("sel_method", id).apply()
    }

    private fun selectServer(id: String) {
        selectedServerId = id
        val srv = servers.firstOrNull { it.id == id }
        val ed = prefs().edit()
        if (srv != null) {
            ed.putString("sel_server", srv.id)
            ed.putString("sel_method", srv.methodId)
            selectedMethodId = srv.methodId
        } else {
            ed.remove("sel_server")
        }
        ed.apply()
    }

    private fun rebuildMethodList() {
        if (!::listBox.isInitialized) return
        listBox.removeAllViews()
        val q = filterText.trim().lowercase(Locale.ROOT)
        val shown = UserServers.METHODS.filter { m ->
            q.isEmpty() ||
                m.name.lowercase(Locale.ROOT).contains(q) ||
                m.desc.lowercase(Locale.ROOT).contains(q) ||
                m.id.lowercase(Locale.ROOT).contains(q)
        }
        for (m in shown) {
            val isSelMethod = m.id == selectedMethodId
            val count = serversOf(m.id).size
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                background = rounded(if (isSelMethod) cardBgSel else cardBg, 14, if (isSelMethod) teal else cardStroke, if (isSelMethod) 2 else 1)
                setPadding(dp(14), dp(12), dp(14), dp(12))
                minimumHeight = dp(64)
                setOnClickListener {
                    selectMethod(m.id)
                    showServersScreen(m.id)
                }
            }
            val initials = m.name.filter { it.isLetterOrDigit() }.take(2).uppercase(Locale.ROOT).ifEmpty { "M" }
            val avatarBg = if (m.isNew) GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(orange) }
                else GradientDrawable().apply { shape = GradientDrawable.OVAL; setColor(tealDark) }
            val avatar = TextView(this).apply {
                text = initials; textSize = 13f; typeface = Typeface.DEFAULT_BOLD
                setTextColor(if (m.isNew) Color.BLACK else Color.WHITE)
                gravity = Gravity.CENTER
                background = avatarBg
            }
            row.addView(avatar, LinearLayout.LayoutParams(dp(42), dp(42)).apply { setMargins(0, 0, dp(12), 0) })

            val left = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
            val nameRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            nameRow.addView(tv(m.name, 16f, Color.WHITE, bold = true))
            if (m.isNew) {
                val chip = tv(if (m.id == "paketsiz_dntt") "DENEYSEL" else "YENİ", 10f, Color.BLACK, bold = true).apply {
                    background = rounded(orange, 8)
                    setPadding(dp(7), dp(2), dp(7), dp(2))
                    gravity = Gravity.CENTER
                }
                nameRow.addView(chip, LinearLayout.LayoutParams(-2, -2).apply { setMargins(dp(8), 0, 0, 0) })
            }
            left.addView(nameRow)
            left.addView(tv(m.desc, 12f, if (m.isNew) orange else dim))
            row.addView(left, LinearLayout.LayoutParams(0, -2, 1f))

            val right = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; gravity = Gravity.END }
            right.addView(tv(if (count > 0) "$count sunucu" else "sunucu yok", 11f, if (count > 0) green else dim, mono = true).apply { gravity = Gravity.END })
            right.addView(tv("›", 20f, dim).apply { gravity = Gravity.END })
            row.addView(right, LinearLayout.LayoutParams(-2, -2))
            listBox.addView(row, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, 0, 0, dp(10)) })
            row.contentDescription = UiText.tr(m.name + ", " + m.desc + ". Sunucularını görmek için dokun.")
        }
        if (shown.isEmpty()) {
            listBox.addView(tv("Aramanla eşleşen metot yok.", 14f, dim))
        }
        if (::countView.isInitialized) countView.text = UiText.tr("${shown.size} / ${UserServers.METHODS.size} metot")
        if (::infoView.isInitialized) {
            infoView.text = UiText.tr("Kayıtlı sunucu: ${servers.size} • bilgiler telefonda şifreli saklanır")
        }
    }

    // Her metot için doğrulanmış hesap/sunucu oluşturma sayfası (udpcustom.online).
    // Sayfası olmayan metotlarda uydurma link verilmez; boş döner.
    private fun accountCreateUrl(methodId: String): String = when (methodId) {
        "udp_custom" -> "https://udpcustom.online/free-premium-udp-custom-server-account/"
        "zivpn" -> "https://udpcustom.online/create-zivpn-udp-accont/"
        "zivpn_udp" -> "https://udpcustom.online/create-zivpn-server-account/"
        "udp_tuic" -> "https://udpcustom.online/udp-request/createudprequest/"
        "hysteria2", "hysteria1", "hysteria2_obfs" -> "https://udpcustom.online/udp-hysteria-server/"
        "wireguard2" -> "https://udpcustom.online/create-wireguard-server/"
        "ssh" -> "https://udpcustom.online/create-your-own-ssh-ssl-account/"
        "bhttp_v2", "http_proxy" -> "https://udpcustom.online/how-to-create-proxy-server-step-by-step-guide/"
        "vless_tcp", "vmess", "vmess_ws" -> "https://udpcustom.online/how-to-create-v2ray-vmess-or-vless-account/"
        "vless_ws", "vless_grpc", "vless_httpupgrade" -> "https://sshocean.com/vless/france/fr1"
        "trojan", "trojan_ws" -> "https://udpcustom.online/how-to-create-trojan-server/"
        "shadowsocks" -> "https://udpcustom.online/shadowsocks-server-config/"
        "anytls" -> "https://nodesradar.com/protocol/anytls/"
        "vless_reality" -> "https://www.vpnjantit.com/free-xray-vless-reality"
        "socks5" -> "https://udpcustom.online/get-free-socks5-proxy/"
        "dnstt", "paketsiz_dntt" -> "https://udpcustom.online/create-slowdns-server/"
        else -> ""
    }

    private fun openAccountPage(m: MethodDef) {
        val url = accountCreateUrl(m.id)
        if (url.isNotEmpty()) {
            try {
                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
            } catch (e: Exception) {
                toast("Sayfa açılamadı: $url", true)
            }
        } else {
            AlertDialog.Builder(this)
                .setTitle(UiText.tr("Hesap aç / sunucu oluştur"))
                .setMessage(UiText.tr("Bu metot (${m.name}) için hazır hesap oluşturma sayfası yok.\n\nBu metotla bağlanmak için kendi sunucu bilgilerini (adres, port ve metot bilgileri) \"Sunucu ekle\" ile girmen gerekir. Bilgilerin yoksa sunucuyu aldığın yerden alıp buraya yaz."))
                .setPositiveButton(UiText.tr("Tamam"), null)
                .show()
        }
    }

    // ---------------- Sunucular ekranı ----------------

    private fun showServersScreen(methodId: String) {
        val m = UserServers.methodById(methodId) ?: return
        selectMethod(methodId)
        val root = pageRoot()

        val back = tv("‹ Metotlar", 16f, teal, bold = true).apply {
            setOnClickListener { showMethodsScreen() }
            setPadding(0, dp(6), dp(16), dp(10))
            contentDescription = UiText.tr("Metot listesine dön")
        }
        root.addView(back)
        root.addView(tv(m.name, 24f, Color.WHITE, bold = true))
        root.addView(tv(m.desc, 13f, dim), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, 0) })

        val stateLine = tv("", 13f, orange, bold = true)
        val connectedHere = serversOf(methodId).any { it.id == MinaVpnService.connectedProfileId } &&
            (MinaVpnService.running || MinaVpnService.busy)
        if (connectedHere) {
            stateLine.text = UiText.tr("Durum: " + MinaVpnService.statusText + " — " + MinaVpnService.selectedName)
            root.addView(stateLine, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(10), 0, 0) })
        }

        val addBtn = smallBtn("＋ Sunucu ekle", teal).apply {
            setOnClickListener { showFormScreen(m, null) }
        }
        root.addView(addBtn, LinearLayout.LayoutParams(-1, dp(48)).apply { setMargins(0, dp(14), 0, 0) })

        // Hesap Aç düğmesi her metot ekranında her zaman görünür.
        val accountBtn = smallBtn("Hesap Aç / Sunucu Oluştur", tealDark).apply {
            setOnClickListener { openAccountPage(m) }
        }
        root.addView(accountBtn, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(8), 0, 0) })

        val list = serversOf(methodId)
        if (list.isEmpty()) {
            root.addView(
                tv("Bu metoda henüz sunucu eklenmedi.\n\"Sunucu ekle\" ile bilgilerini gir.", 14f, dim),
                LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(22), 0, 0) }
            )
        }
        for (p in list) {
            root.addView(serverCard(m, p), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(12), 0, 0) })
        }
        showScreen(root, "servers")
    }

    private fun serverCard(m: MethodDef, p: ServerProfile): View {
        val isSel = p.id == selectedServerId
        val isActive = p.id == MinaVpnService.connectedProfileId && (MinaVpnService.running || MinaVpnService.busy)
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(if (isSel) cardBgSel else cardBg, 14, if (isSel) teal else cardStroke, if (isSel) 2 else 1)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setOnClickListener {
                selectServer(p.id)
                showServersScreen(m.id)
            }
        }
        val titleRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        titleRow.addView(tv(p.displayName(), 16f, Color.WHITE, bold = true), LinearLayout.LayoutParams(0, -2, 1f))
        if (UserServers.isBuiltin(p)) {
            titleRow.addView(tv("YERLEŞİK ", 11f, orange, bold = true))
        }
        if (isActive) {
            val chip = tv("● " + MinaVpnService.statusText.replace("...", ""), 11f, green, bold = true)
            titleRow.addView(chip)
        } else if (isSel) {
            titleRow.addView(tv("● Seçili", 11f, green, bold = true))
        }
        card.addView(titleRow)
        card.addView(tv(p.hostPort(), 12f, dim, mono = true), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, 0) })
        val rowBtns = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val connectB = smallBtn(if (isActive) "Kes" else "Bağlan", if (isActive) red else teal).apply {
            setOnClickListener { onServerConnectClicked(m, p) }
        }
        val editB = smallBtn("Düzenle", cardBg).apply {
            setOnClickListener { showFormScreen(m, p) }
        }
        val delB = smallBtn("Sil", cardBg, Color.rgb(248, 113, 113)).apply {
            setOnClickListener {
                AlertDialog.Builder(this@MainActivity)
                    .setTitle(UiText.tr("Sunucu silinsin mi?"))
                    .setMessage(UiText.tr(p.displayName() + " (" + p.hostPort() + ") kaldırılacak."))
                    .setPositiveButton(UiText.tr("Sil")) { _, _ ->
                        if (MinaVpnService.connectedProfileId == p.id && (MinaVpnService.running || MinaVpnService.busy)) {
                            pendingSwitchServerId = null
                            sendStop()
                        }
                        servers.removeAll { it.id == p.id }
                        UserServers.saveAll(this@MainActivity, servers)
                        if (selectedServerId == p.id) selectServer("")
                        toast("Sunucu silindi")
                        showServersScreen(m.id)
                    }
                    .setNegativeButton(UiText.tr("Vazgeç"), null)
                    .show()
            }
        }
        rowBtns.addView(connectB, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(0, dp(10), dp(5), 0) })
        rowBtns.addView(editB, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(dp(2), dp(10), dp(2), 0) })
        rowBtns.addView(delB, LinearLayout.LayoutParams(0, dp(44), 1f).apply { setMargins(dp(5), dp(10), 0, 0) })
        card.addView(rowBtns)
        return card
    }

    private fun onServerConnectClicked(m: MethodDef, p: ServerProfile) {
        if (p.id == MinaVpnService.connectedProfileId && (MinaVpnService.running || MinaVpnService.busy)) {
            pendingSwitchServerId = null
            sendStop()
            showServersScreen(m.id)
            return
        }
        val errs = UserServers.validate(p)
        if (errs.isNotEmpty()) {
            // v33: Hata, ana sayfa panelinin üzerinde gösterilir; "Düzenle" formu açar.
            showMethodsScreen()
            showErrors("Bağlanılamadı", errs, "Düzenle") { showFormScreen(m, p) }
            return
        }
        selectServer(p.id)
        if (MinaVpnService.running || MinaVpnService.busy) {
            val activeName = MinaVpnService.selectedName.ifEmpty { "mevcut bağlantı" }
            AlertDialog.Builder(this)
                .setTitle(UiText.tr("Bağlantı değiştirilsin mi?"))
                .setMessage(UiText.tr("$activeName ile bağlantı ${if (MinaVpnService.running) "kurulu" else "kuruluyor"}. ${p.displayName()} sunucusuna geçmek için önce bağlantı kesilecek, sonra yeni sunucuyla bağlanılacak."))
                .setPositiveButton(UiText.tr("Geç ve bağlan")) { _, _ ->
                    pendingSwitchServerId = p.id
                    pendingSince = System.currentTimeMillis()
                    // v33: Kesme ve yeni bağlantı denemesi ana sayfada sürer.
                    showMethodsScreen()
                    sendStop()
                }
                .setNegativeButton(UiText.tr("Vazgeç"), null)
                .show()
            return
        }
        if (MinaVpnService.stopping || MinaVpnService.cancelRequested) {
            pendingSwitchServerId = p.id
            pendingSince = System.currentTimeMillis()
            // v33: Bekleyen bağlantı denemesi ana sayfada sürer.
            showMethodsScreen()
            toast("Kesilmesi bekleniyor, sonra bağlanılacak")
            return
        }
        // v33: Bağlan denemesi ana sayfada sürer; durum, süre, hızlar, Günlük ve KES orada görülür.
        // Sistem VPN izin penceresi çıkarsa akış aynı kalır, dönüş yine ana sayfadır.
        showMethodsScreen()
        startVpnFlow(p.id)
    }

    // ---------------- Ekle / düzenle ekranı ----------------

    private fun formField(
        parent: LinearLayout,
        label: String,
        input: View
    ) {
        parent.addView(tv(label, 12f, dim, bold = true), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(14), 0, dp(4)) })
        parent.addView(input, LinearLayout.LayoutParams(-1, -2))
    }

    private fun textInput(hint: String, value: String, password: Boolean = false, number: Boolean = false): EditText {
        return EditText(this).apply {
            this.hint = UiText.tr(hint)
            setHintTextColor(dim)
            setTextColor(Color.WHITE)
            textSize = 15f
            isSingleLine = true
            setText(value)
            background = rounded(cardBg, 12, cardStroke, 1)
            setPadding(dp(14), dp(12), dp(14), dp(12))
            inputType = when {
                number -> InputType.TYPE_CLASS_NUMBER
                password -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                else -> InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            }
        }
    }

    // v27: Ana ekrandan bağlantı linki / WireGuard .conf yapıştırma.
    // Link şeması metodu kendi belirler; form dolu açılır, kayıt kullanıcı
    // Kaydet'e basınca olur. QR tarama yoktur (kamera kütüphanesi eklenmedi).
    private fun showPasteLinkDialog() {
        val input = EditText(this).apply {
            hint = UiText.tr("örn. vless://... ya da [Interface]...[Peer] WireGuard ayarı")
            setHintTextColor(dim)
            setTextColor(Color.WHITE)
            textSize = 14f
            minLines = 4
            background = rounded(cardBg, 12, cardStroke, 1)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        AlertDialog.Builder(this)
            .setTitle(UiText.tr("Bağlantı linki yapıştır"))
            .setView(input)
            .setPositiveButton(UiText.tr("Formu doldur")) { _, _ ->
                val text = input.text.toString()
                try {
                    val parsed = UserServers.parseLink(text, "")
                    val m = UserServers.methodById(parsed.methodId)
                    if (m == null) {
                        showErrors("Link okunamadı", listOf("Bilinmeyen metot: " + parsed.methodId))
                    } else {
                        toast("Link dolduruldu: " + m.name + " — Kaydet'e basmayı unutma")
                        showFormScreen(m, parsed)
                    }
                } catch (e: Exception) {
                    showErrors("Link okunamadı", listOf(e.message ?: "Bağlantı metni çözümlenemedi"))
                }
            }
            .setNegativeButton(UiText.tr("Vazgeç"), null)
            .show()
        // Turkish chars fix for comment above handled below via direct string (kept ascii in comment only)
    }

    private fun showFormScreen(m: MethodDef, existing: ServerProfile?) {
        val root = pageRoot()
        val back = tv("‹ Vazgeç", 16f, teal, bold = true).apply {
            setOnClickListener { showServersScreen(m.id) }
            setPadding(0, dp(6), dp(16), dp(10))
        }
        root.addView(back)
        root.addView(tv(if (existing != null && servers.any { it.id == existing.id }) "Sunucuyu düzenle" else "Sunucu ekle", 24f, Color.WHITE, bold = true))
        root.addView(tv(m.name, 13f, dim), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, 0) })
        val methodNote = when (m.id) {
            "udp_custom" -> "Not: Bu gerçek UDP Custom protokolüdür; yerleşik istemci kullanır. Sunucu, port (genelde 36712), kullanıcı adı ve şifreyi gir. Udpcustom.online hesapları bu biçimde çalışır."
            "zivpn_udp" -> "Not: Bu, ziVPN uygulamasının özel protokolü değildir; standart WireGuard sunucuları içindir. ziVPN sunucuları ziVPN uygulamasıyla çalışır."
            "zivpn" -> "Not: Bu gerçek ZIVPN UDP protokolüdür; yerleşik istemci kullanır. Sunucu, port (genelde 5667) ve şifreyi gir. SNI boş bırakılırsa \"zivpn\" kullanılır. Udpcustom.online ZIVPN hesapları bu biçimde çalışır. Port alanını hesap sayfasından girin."
            "dnstt" -> "Not: Bu gerçek DNSTT istemcisidir; yerleşik istemci kullanır. Name Server ve Pub Key'i gir; DNS/çözücü UDP için 8.8.8.8:53 olarak hazır gelir, istersen değiştirebilirsin. SSH Host/Port/Username/Password alanlarını hepsini eksiksiz doldurursan bağlantı DNSTT üzerinden SSH zinciriyle kurulur; boş bırakırsan DNSTT tek başına çalışır. v47: uygulama tünel ucunun SSH mı SOCKS mu olduğunu otomatik ayırır; bağlanamazsa sebebin Türkçe hali ekrana ve Günlük'e yazılır. Local Port boşsa 1080 kullanılır. Kişisel alanlar boş başlar, bilgiler bu telefonda şifreli saklanır ve hazır kayıt gömülü değildir."
            "paketsiz_dntt" -> "Not: DENEYSEL paketsiz deneme metodu; ayrı bir protokol değildir, yerleşik DNSTT istemcisini kullanır. Veri paketin yokken operatör DNS sorgularına izin verirse tünel domainin üzerinden bağlanmayı dener; izin vermezse çalışmaz. Bedava internet garantisi yoktur. Name Server, Pub Key ve çözücüyü gir; istersen SSH zinciri alanlarını DNSTT gibi doldurabilirsin. Bilgiler bu telefonda şifreli saklanır."
            "udp_tuic" -> "Not: Bu TUIC protokolüdür; SocksIP uygulamasının \"UDP Request\" modu değildir."
            else -> ""
        }
        if (methodNote.isNotEmpty()) {
            root.addView(tv(methodNote, 12f, orange), LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(6), 0, 0) })
        }
        // Birincil buton: bu metodun sunucularının oluşturulduğu sayfa (udpcustom.online).
        // İkincil buton: oluşturulan sunucunun çalıştığı uygulama (Play Store).
        val createUrl = accountCreateUrl(m.id)
        val createLink = if (createUrl.isNotEmpty()) "Hesap Aç / Sunucu Oluştur" to createUrl else "" to ""
        if (createLink.second.isNotEmpty()) {
            val createBtn = smallBtn(createLink.first, teal).apply {
                setOnClickListener {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(createLink.second)))
                    } catch (e: Exception) {
                        toast("Sayfa açılamadı: " + createLink.second, true)
                    }
                }
            }
            root.addView(createBtn, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(8), 0, dp(2)) })
        }
        val storeLink = when (m.id) {
            "udp_custom" -> "HTTP Custom uygulamasını Play Store'da aç" to "https://play.google.com/store/apps/details?id=xyz.easypro.httpcustom"
            "zivpn_udp", "zivpn" -> "ZIVPN Tunnel uygulamasını Play Store'da aç" to "https://play.google.com/store/apps/details?id=com.zi.zivpn"
            "udp_tuic" -> "SocksIP Tunnel uygulamasını Play Store'da aç" to "https://play.google.com/store/apps/details?id=com.newtoolsworks.sockstunnel"
            else -> "" to ""
        }
        if (storeLink.second.isNotEmpty()) {
            val storeBtn = smallBtn(storeLink.first, tealDark).apply {
                setOnClickListener {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(storeLink.second)))
                    } catch (e: Exception) {
                        toast("Sayfa açılamadı: " + storeLink.second, true)
                    }
                }
            }
            root.addView(storeBtn, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, dp(4)) })
        }

        fun cur(key: String, def: String): String = existing?.fields?.get(key) ?: def

        val nameInput = textInput("örn. Almanya sunucum (boş bırakılabilir)", existing?.name ?: "")
        formField(root, "SUNUCU ADI", nameInput)
        val serverInput = textInput("örn. sunucu.com veya 1.2.3.4", cur("server", ""))
        val portInput = textInput("örn. 443", cur("port", when (m.id) { "udp_custom" -> "36712"; "zivpn" -> "5667"; else -> "" }), number = true)
        if (m.id != "dnstt" && m.id != "paketsiz_dntt") {
            formField(root, "SUNUCU ADRESİ *", serverInput)
            formField(root, "PORT *", portInput)
        }

        val inputs = mutableMapOf<String, View>()
        val specs = mutableMapOf<String, FieldSpec>()
        for (spec in m.fields) {
            specs[spec.key] = spec
            val value = cur(spec.key, spec.def)
            when (spec.type) {
                FType.TEXT -> {
                    val e = textInput(spec.hint, value)
                    inputs[spec.key] = e
                    formField(root, UiText.tr(spec.label).uppercase(Locale.ROOT) + if (spec.required) " *" else "", e)
                }
                FType.PASSWORD -> {
                    val e = textInput(spec.hint, value, password = true)
                    inputs[spec.key] = e
                    formField(root, UiText.tr(spec.label).uppercase(Locale.ROOT) + if (spec.required) " *" else "", e)
                }
                FType.BOOL -> {
                    val cb = CheckBox(this).apply {
                        text = UiText.tr(spec.label)
                        setTextColor(Color.WHITE)
                        textSize = 15f
                        isChecked = value == "true"
                        setPadding(0, dp(8), 0, dp(8))
                    }
                    inputs[spec.key] = cb
                    root.addView(cb, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(10), 0, 0) })
                }
                FType.CHOICE -> {
                    val sp = Spinner(this).apply {
                        adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_item, spec.choices)
                            .apply { setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
                        setSelection(spec.choices.indexOf(value).coerceAtLeast(0))
                        background = rounded(cardBg, 12, cardStroke, 1)
                        setPadding(dp(10), dp(6), dp(10), dp(6))
                    }
                    inputs[spec.key] = sp
                    formField(root, UiText.tr(spec.label).uppercase(Locale.ROOT), sp)
                }
            }
        }

        fun collect(): ServerProfile {
            val f = mutableMapOf<String, String>()
            f["server"] = serverInput.text.toString()
            f["port"] = portInput.text.toString()
            for ((k, spec) in specs) {
                val v = inputs[k]
                f[k] = when (v) {
                    is EditText -> if (spec.type == FType.PASSWORD) v.text.toString() else v.text.toString().trim()
                    is CheckBox -> if (v.isChecked) "true" else "false"
                    is Spinner -> (v.selectedItem as? String) ?: spec.def
                    else -> ""
                }
            }
            // Hysteria2 port aralığı formda alan değildir; linkten gelen aralık
            // (mport) kayıt düzenlenirken korunur. Yalnızca bu iki metot için.
            if ((m.id == "hysteria2" || m.id == "hysteria2_obfs") && existing != null) {
                val pr = existing.fields["port_range"]
                if (!pr.isNullOrEmpty()) f["port_range"] = pr
            }
            val id = existing?.id ?: UUID.randomUUID().toString()
            return ServerProfile(id, m.id, nameInput.text.toString().trim(), f, existing?.lastTest ?: "")
        }

        val saveBtn = Button(this).apply {
            text = "Kaydet"
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = rounded(teal, 14)
            minimumHeight = dp(54)
        }
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        btnRow.addView(saveBtn, LinearLayout.LayoutParams(0, dp(54), 1f).apply { setMargins(0, dp(20), 0, 0) })
        root.addView(btnRow)

        saveBtn.setOnClickListener {
            val p = collect()
            val errs = UserServers.validate(p)
            if (errs.isNotEmpty()) {
                showErrors("Eksik veya hatalı alanlar", errs)
                return@setOnClickListener
            }
            if (existing == null) {
                servers.add(p)
                selectServer(p.id)
            } else {
                val idx = servers.indexOfFirst { it.id == p.id }
                if (idx >= 0) servers[idx] = p else servers.add(p)
                selectServer(p.id)
            }
            UserServers.saveAll(this, servers)
            toast("Sunucu kaydedildi: " + p.displayName())
            showServersScreen(m.id)
        }
        showScreen(root, "form")
    }

    private fun showErrors(title: String, errs: List<String>, posText: String = "Tamam", onPos: (() -> Unit)? = null) {
        val b = AlertDialog.Builder(this)
            .setTitle(UiText.tr(title))
            .setMessage(UiText.tr(errs.joinToString("\n")))
        if (onPos != null) {
            b.setPositiveButton(UiText.tr(posText)) { _, _ -> onPos() }
            b.setNegativeButton(UiText.tr("Vazgeç"), null)
        } else {
            b.setPositiveButton(UiText.tr("Tamam"), null)
        }
        b.show()
    }

    // ---------------- Durum / bağlantı ----------------

    private fun updateStatus() {
        if (!::statusView.isInitialized) return
        val sel = selectedServer()
        val selMethod = sel?.let { UserServers.methodById(it.methodId) }
        val st = MinaVpnService.statusText
        statusView.text = UiText.tr(st)
        val stateColor = when {
            MinaVpnService.running -> green
            MinaVpnService.busy || MinaVpnService.stopping || MinaVpnService.cancelRequested -> orange
            st.startsWith("Hata") -> Color.rgb(248, 113, 113)
            else -> Color.rgb(248, 113, 113)
        }
        statusView.setTextColor(stateColor)
        dotView.setTextColor(stateColor)
        timeView.text = if (MinaVpnService.running && MinaVpnService.connectedAt > 0) {
            val s = (System.currentTimeMillis() - MinaVpnService.connectedAt) / 1000
            "%02d:%02d:%02d".format(s / 3600, (s % 3600) / 60, s % 60)
        } else "00:00:00"
        if (::downSpeedView.isInitialized) {
            val isRun = MinaVpnService.running
            downSpeedView.text = fmtSpeed(if (isRun) MinaVpnService.downBps else 0L)
            upSpeedView.text = fmtSpeed(if (isRun) MinaVpnService.upBps else 0L)
            downBytesView.text = fmtBytes(if (isRun) MinaVpnService.downBytes else 0L)
            upBytesView.text = fmtBytes(if (isRun) MinaVpnService.upBytes else 0L)
            statsNoteView.text = UiText.tr(when {
                isRun && MinaVpnService.statsReady && MinaVpnService.statsSource == "tünel" -> "canlı hızlar tünel trafiğinden ölçülür"
                isRun && MinaVpnService.statsReady -> "canlı hızlar cihaz toplam trafiğinden ölçülür"
                isRun -> "trafik sayacı okunamadı; hız bu cihazda gösterilemiyor"
                MinaVpnService.busy -> "bağlanılıyor; hız, bağlantı kurulunca dolar"
                else -> "bağlanınca hız ve veri sayaçları burada dolar"
            })
        }
        if (::hopView.isInitialized) {
            val hc = MinaVpnService.hopCounter
            if (HopVisibilityPolicy.shouldShow(
                    hc.active,
                    MinaVpnService.running,
                    MinaVpnService.busy,
                    MinaVpnService.reconnecting,
                    MinaVpnService.stopping,
                    MinaVpnService.cancelRequested
                )
            ) {
                hopView.visibility = View.VISIBLE
                hopView.text = UiText.tr(if (hc.realHopping) "Port atlama: ${hc.ok} başarılı, ${hc.fail} başarısız" else "Port atlama yok (tek port)")
            } else {
                hopView.visibility = View.GONE
            }
        }
        val selDesc = if (sel != null) {
            sel.displayName() + " • " + (selMethod?.name ?: sel.methodId) + " • " + sel.hostPort()
        } else {
            "henüz sunucu seçilmedi (bir metot açıp sunucu ekle)"
        }
        selectedView.text = UiText.tr(when {
            MinaVpnService.running -> "Bağlı: " + MinaVpnService.selectedName.ifEmpty { "-" } + "\nSeçili: " + selDesc
            MinaVpnService.busy -> "Bağlanılıyor: " + MinaVpnService.selectedName.ifEmpty { "-" } + "\nSeçili: " + selDesc
            else -> "Seçili: " + selDesc
        })

        val btnState = when {
            MinaVpnService.stopping || MinaVpnService.cancelRequested -> "stopping"
            MinaVpnService.reconnecting -> "reconnecting"
            MinaVpnService.running -> "running"
            MinaVpnService.busy -> "busy"
            else -> "idle"
        }
        if (btnState != lastBtnState) {
            lastBtnState = btnState
            connectBtn.text = UiText.tr(when (btnState) {
                "running" -> "■  KES"
                "reconnecting" -> "YENİDEN BAĞLANILIYOR…  (kesmek için bas)"
                "busy" -> "BAĞLANILIYOR…  (kesmek için bas)"
                "stopping" -> "KESİLİYOR…"
                else -> "▶  BAĞLAN"
            })
            connectBtn.background = rounded(
                when (btnState) {
                    "running", "stopping" -> red
                    "busy", "reconnecting" -> amber
                    else -> teal
                }, 16
            )
        }

        val pending = pendingSwitchServerId
        if (pending != null) {
            val idle = !MinaVpnService.running && !MinaVpnService.busy &&
                !MinaVpnService.stopping && !MinaVpnService.cancelRequested
            if (idle) {
                pendingSwitchServerId = null
                if (pending == selectedServerId) startVpnFlow(pending)
            } else if (System.currentTimeMillis() - pendingSince > 8000L) {
                pendingSwitchServerId = null
                toast("Bağlantı kesilemedi; KES düğmesiyle tekrar dene")
            }
        }
    }

    private fun sendStop() {
        MinaVpnService.statusText = "Kesiliyor..."
        try {
            // STOP, servisin onStartCommand'ine gider. Eski hata: action eklenmiş
            // niyetle stopService() çağrılıyordu; o niyet çalışan servisle
            // eşleşmediği için kesme hiç gerçekleşmiyordu.
            startService(Intent(this, MinaVpnService::class.java).setAction("STOP"))
        } catch (_: Exception) {
            try { stopService(Intent(this, MinaVpnService::class.java)) } catch (_: Exception) {}
            toast("Bağlantı kesme gönderilemedi, tekrar dene")
        }
        updateStatus()
    }

    private fun onConnectClicked() {
        if (MinaVpnService.running || MinaVpnService.busy || MinaVpnService.stopping || MinaVpnService.cancelRequested) {
            pendingSwitchServerId = null
            sendStop()
            return
        }
        val sel = selectedServer() ?: run {
            toast("Önce bir metot açıp sunucu ekle ve seç", true)
            showServersScreen(selectedMethodId)
            return
        }
        val errs = UserServers.validate(sel)
        if (errs.isNotEmpty()) {
            val m = UserServers.methodById(sel.methodId)
            showErrors("Bağlanılamadı", errs, "Düzenle") {
                if (m != null) showFormScreen(m, sel)
            }
            return
        }
        startVpnFlow(sel.id)
    }

    private fun startVpnFlow(serverId: String) {
        val vpnIntent = VpnService.prepare(this)
        if (vpnIntent != null) {
            pendingStartServerId = serverId
            startActivityForResult(vpnIntent, 7)
        } else {
            startVpn(serverId)
        }
    }

    private fun startVpn(serverId: String) {
        val i = Intent(this, MinaVpnService::class.java).putExtra("server_id", serverId)
        startService(i)
        updateStatus()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 7) {
            if (resultCode == RESULT_OK) {
                val target = pendingStartServerId ?: selectedServerId
                pendingStartServerId = null
                if (target.isNotEmpty()) startVpn(target)
            } else {
                pendingStartServerId = null
                // v33: İzin reddi ana sayfa durum panelinde hata olarak kalır.
                MinaVpnService.statusText = "Hata: VPN izni verilmedi"
                updateStatus()
                toast("VPN izni verilmedi")
            }
        }
    }

    // ---------------- Günlük ----------------

    private fun logFileNames(): List<String> = listOf("sing-box.log", "test-sing-box.log", "udp-custom.log", "test-udp-custom.log", "zivpn.log", "test-zivpn.log", "dnstt.log", "test-dnstt.log", "dnstt-ssh.log", "tun2socks.log")

    // Günlük sadece bağlı/o anki metodun kayıtlarını gösterir.
    // Öncelik: bağlı sunucu > bağlanılıyor ise o sunucu > seçili sunucu > seçili metot ekranı.
    // tun2socks.log ortak tünel günlüğüdür; eski metot kayıtlarıyla karışmasın diye
    // sadece o an bağlı/bağlanılıyor iken gösterilir.
    private fun logTargetMethod(): Triple<String, String, Boolean> {
        val connId = MinaVpnService.connectedProfileId
        if (connId.isNotEmpty()) {
            val conn = servers.firstOrNull { it.id == connId }
            if (conn != null) return Triple(conn.methodId, "bağlı metot", MinaVpnService.running || MinaVpnService.busy)
        }
        if (MinaVpnService.busy && MinaVpnService.selectedName.isNotEmpty()) {
            val connecting = servers.firstOrNull { it.displayName() == MinaVpnService.selectedName }
            if (connecting != null) return Triple(connecting.methodId, "bağlanılan metot", true)
        }
        val sel = selectedServer()
        if (sel != null) return Triple(sel.methodId, "seçili sunucu", false)
        return Triple(selectedMethodId, "seçili metot ekranı", false)
    }

    private fun logFileNamesForMethod(methodId: String, includeTun: Boolean): List<String> {
        val names = when (methodId) {
            "udp_custom" -> listOf("udp-custom.log", "test-udp-custom.log")
            "zivpn" -> listOf("zivpn.log", "test-zivpn.log")
            "dnstt", "paketsiz_dntt" -> listOf("dnstt.log", "test-dnstt.log", "dnstt-ssh.log")
            else -> listOf("sing-box.log", "test-sing-box.log")
        }
        return if (includeTun) names + "tun2socks.log" else names
    }

    private fun clearLogFiles(): Int {
        var cleared = 0
        for (name in logFileNames()) {
            val f = File(filesDir, name)
            try {
                if (!f.exists()) continue
                // Dosyayi silme: calisan cekirdekler (sing-box/tun2socks/udp-custom/
                // zivpn/dnstt) baslangicta O_APPEND ile acip stdout/stderr'e dup2'ladiklari
                // taniticiyi tutar. Silmek (unlink) ayni yolu koparir; cekirdek silinmis
                // inode'a yazmaya devam eder ve Gunluk'e yeni satir gelmez (v20 hatasi).
                // Yerinde bosaltmak ayni inode'u korur: O_APPEND yazicilar yeni EOF'a yazar,
                // baglantiyi kesmeden yeni loglar gelmeye devam eder.
                java.io.RandomAccessFile(f, "rw").use { it.setLength(0L) }
                cleared++
                val stamp = java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())
                try { f.appendText("[$stamp] Günlük temizlendi\n") } catch (_: Exception) {}
            } catch (_: Exception) {
            }
        }
        return cleared
    }

    private fun confirmClearLogs() {
        AlertDialog.Builder(this)
            .setTitle(UiText.tr("Günlük"))
            .setMessage(UiText.tr("Günlüğü temizlemek istiyor musun? Bu işlem geri alınamaz; ayarların ve sunucuların etkilenmez."))
            .setPositiveButton(UiText.tr("Temizle")) { _, _ ->
                val n = clearLogFiles()
                toast(if (n > 0) "Günlük temizlendi ($n dosya)" else "Günlük zaten boştu")
            }
            .setNegativeButton(UiText.tr("Vazgeç"), null)
            .show()
    }

    // Dosyanın tamamını değil sadece son kısmını oku; bağlandıktan sonra
    // büyüyen günlüklerde canlı yenileme telefona yük olmasın.
    private fun readTailText(f: File, maxChars: Int = 12000): String {
        val len = f.length()
        if (len <= 0L) return ""
        return try {
            java.io.RandomAccessFile(f, "r").use { raf ->
                val keepBytes = 65536L
                val start = if (len > keepBytes) len - keepBytes else 0L
                raf.seek(start)
                val bytes = ByteArray((len - start).toInt())
                raf.readFully(bytes)
                var body = String(bytes, Charsets.UTF_8)
                if (start > 0L) {
                    val nl = body.indexOf('\n')
                    if (nl >= 0) body = body.substring(nl + 1)
                }
                body.takeLast(maxChars)
            }
        } catch (_: Exception) {
            try { f.readText().takeLast(maxChars) } catch (_: Exception) { "" }
        }
    }

    private fun buildLogText(): String {
        val sel = selectedServer()
        val (targetMethodId, targetReason, includeTun) = logTargetMethod()
        val shownFiles = logFileNamesForMethod(targetMethodId, includeTun)
        val targetMethodName = UserServers.methodById(targetMethodId)?.name ?: targetMethodId
        val sb = StringBuilder()
        sb.append("Durum: ").append(MinaVpnService.statusText)
            .append("\nSeçili sunucu: ").append(sel?.displayName() ?: "-")
            .append("\nSeçili metot: ").append(sel?.let { UserServers.methodById(it.methodId)?.name } ?: selectedMethodId)
            .append("\nBağlı sunucu kimliği: ").append(MinaVpnService.connectedProfileId.ifEmpty { "-" })
            .append("\nBağlı sunucu adı: ").append(MinaVpnService.selectedName.ifEmpty { "-" })
            .append("\nGösterilen metot: ").append(targetMethodName).append(" (").append(targetReason).append(")")
            .append("\nGösterilen günlük dosyaları: ").append(shownFiles.joinToString(", "))
            .append("\nCanlı yenileme: açık — yeni satırlar kendiliğinden gelir, en güncel kayıtlar altta görünür")
            .append("\n\n")
        for (name in shownFiles) {
            val f = File(filesDir, name)
            sb.append("===== ").append(name).append(" =====\n")
            if (!f.exists()) {
                sb.append("(yok)\n")
            } else {
                var body = readTailText(f)
                if (name.contains("sing-box")) {
                    val lines = body.lines()
                    val kept = lines.filter { !it.contains("packages.xml") && !it.contains("initialize package manager") }
                    if (kept.size != lines.size) {
                        sb.append("(Not: 'packages.xml permission denied' uyarıları Android'de zararsızdır, her başlatmada çıkar.)\n")
                    }
                    body = kept.joinToString("\n")
                }
                if (name == "dnstt.log" || name == "test-dnstt.log") {
                    // v47: prob akislarinin reset satirlari saniyede bir tekrarlayip
                    // gercek sebebi gomuyordu; ekranda ilk ornek kalir, sayisi yazilir.
                    val dLines = body.lines()
                    val resetTotal = dLines.count { it.contains("connection reset by peer") }
                    if (resetTotal > 1) {
                        val keptD = mutableListOf<String>()
                        var seenReset = false
                        for (ln in dLines) {
                            if (ln.contains("connection reset by peer")) {
                                if (!seenReset) {
                                    keptD.add(ln)
                                    keptD.add("(Not: DNSTT akış reset satırından toplam " + resetTotal + " adet vardı; tekrarlar ekranda tekilleştirildi, ham hali dosyada durur.)")
                                    seenReset = true
                                }
                            } else {
                                keptD.add(ln)
                            }
                        }
                        body = keptD.joinToString("\n")
                    }
                }
                sb.append(if (body.isBlank()) "(boş)\n" else body + "\n")
            }
            sb.append("\n")
        }
        return sb.toString()
    }

    // v32: Günlük penceresi uygulamanın koyu/teal modern stiline uyduruldu.
    // İşlev aynen korunur: canlı yenileme (bağlıyken yeni satırlar kendiliğinden
    // gelir), Temizle içeriği boşaltıp "Günlük temizlendi" izi bırakır ve yeni
    // loglar sürer, Kapat pencereyi kapatır, günlük yalnızca bağlı/o anki
    // metodun logunu gösterir. Sahte düğme/özellik yok.

    // sing-box ham satırını okunaklı tek satıra çevirir:
    // time="2026-12-24T22:56:22Z" level=info msg="[TCP] ..." ->
    // 22:56:22 [INFO] [TCP] ...
    // Bilgi kaybı yok: saat, düzey ve ileti aynen taşınır; uymayan satır ham kalır.
    private fun compactLogLine(line: String): String {
        val tIdx = line.indexOf("time=\"")
        val lIdx = line.indexOf("level=")
        val mIdx = line.indexOf("msg=\"")
        if (tIdx < 0 || lIdx < 0 || mIdx < 0) return line
        val tStart = tIdx + 6
        val tEnd = line.indexOf('"', tStart)
        val lStart = lIdx + 6
        var lEnd = lStart
        while (lEnd < line.length && line[lEnd] != ' ' && line[lEnd] != '"') lEnd++
        val mStart = mIdx + 5
        if (tEnd < 0 || lEnd <= lStart || mStart >= line.length) return line
        val rawTime = line.substring(tStart, tEnd)
        val tPos = rawTime.indexOf('T')
        val clock = if (tPos >= 0 && rawTime.length >= tPos + 9) rawTime.substring(tPos + 1, tPos + 9) else rawTime
        val level = line.substring(lStart, lEnd).trim('"', ' ')
        var msg = line.substring(mStart)
        if (msg.endsWith("\"")) msg = msg.dropLast(1)
        if (level.isEmpty() || msg.isEmpty()) return line
        return clock + " [" + level.uppercase(Locale.US) + "] " + msg
    }

    private fun logLevelColor(level: String): Int = when (level.lowercase(Locale.US)) {
        "error", "fatal", "panic" -> Color.rgb(248, 113, 113)
        "warn", "warning" -> Color.rgb(251, 191, 36)
        "info" -> Color.rgb(94, 234, 212)
        else -> dim
    }

    private fun styledLogText(plain: String): SpannableStringBuilder {
        val out = SpannableStringBuilder()
        val logLabelPrefixes = listOf(
            "Durum:", "Seçili sunucu:", "Seçili metot:", "Bağlı sunucu kimliği:",
            "Bağlı sunucu adı:", "Gösterilen metot:", "Gösterilen günlük dosyaları:", "Canlı yenileme:",
            "Status:", "Selected server:", "Selected method:", "Connected server id:",
            "Connected server name:", "Shown method:", "Shown log files:", "Live refresh:"
        )
        val levelNames = listOf("INFO", "WARN", "WARNING", "ERROR", "FATAL", "PANIC", "DEBUG", "TRACE")
        val tcpColor = Color.rgb(96, 165, 250)
        val udpColor = Color.rgb(167, 139, 250)
        val lines = plain.split("\n")
        for ((idx, rawLine) in lines.withIndex()) {
            val line = UiText.tr(compactLogLine(rawLine))
            val start = out.length
            out.append(line)
            val end = out.length
            fun span(s: Int, e: Int, what: Any) {
                if (s >= start && e > s && e <= end) {
                    out.setSpan(what, s, e, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
            when {
                line.startsWith("=====") -> {
                    span(start, end, ForegroundColorSpan(teal))
                    span(start, end, StyleSpan(Typeface.BOLD))
                    span(start, end, BackgroundColorSpan(statBg))
                }
                line.contains("Günlük temizlendi") || line.contains("Log cleared") -> {
                    span(start, end, ForegroundColorSpan(green))
                    span(start, end, StyleSpan(Typeface.BOLD))
                }
                line == "(boş)" || line == "(yok)" || line == "(empty)" || line == "(none)" -> span(start, end, ForegroundColorSpan(dim))
                line.startsWith("(Not:") || line.startsWith("(Note:") -> span(start, end, ForegroundColorSpan(orange))
                else -> {
                    val label = logLabelPrefixes.firstOrNull { line.startsWith(it) }
                    if (label != null) {
                        span(start, start + label.length, ForegroundColorSpan(teal))
                        span(start, start + label.length, StyleSpan(Typeface.BOLD))
                    }
                    if (line.length > 8 && line[2] == ':' && line[5] == ':') {
                        span(start, start + 8, ForegroundColorSpan(dim))
                    }
                    var from = 0
                    while (from < line.length) {
                        val tcpAt = line.indexOf("[TCP]", from)
                        val udpAt = line.indexOf("[UDP]", from)
                        val next = when {
                            tcpAt < 0 && udpAt < 0 -> -1
                            udpAt < 0 || (tcpAt >= 0 && tcpAt < udpAt) -> tcpAt
                            else -> udpAt
                        }
                        if (next < 0) break
                        val isTcp = line.startsWith("[TCP]", next)
                        span(start + next, start + next + 5, ForegroundColorSpan(if (isTcp) tcpColor else udpColor))
                        span(start + next, start + next + 5, StyleSpan(Typeface.BOLD))
                        from = next + 5
                    }
                    val bracket = line.indexOf('[')
                    val bracketEnd = if (bracket >= 0) line.indexOf(']', bracket) else -1
                    var levelDone = false
                    if (bracket >= 0 && bracketEnd > bracket + 1) {
                        val token = line.substring(bracket + 1, bracketEnd)
                        if (token in levelNames) {
                            span(start + bracket, start + bracketEnd + 1, ForegroundColorSpan(logLevelColor(token)))
                            span(start + bracket, start + bracketEnd + 1, StyleSpan(Typeface.BOLD))
                            levelDone = true
                        }
                    }
                    if (!levelDone) {
                        val lvIdx = line.indexOf("level=")
                        if (lvIdx >= 0) {
                            var lvEnd = lvIdx + 6
                            while (lvEnd < line.length && line[lvEnd] != ' ' && line[lvEnd] != '"') lvEnd++
                            if (lvEnd > lvIdx + 6) {
                                span(start + lvIdx, start + lvEnd, ForegroundColorSpan(logLevelColor(line.substring(lvIdx + 6, lvEnd))))
                                span(start + lvIdx, start + lvEnd, StyleSpan(Typeface.BOLD))
                            }
                        }
                    }
                }
            }
            if (idx < lines.size - 1) out.append("\n")
        }
        return out
    }

    private fun showLogs() {
        logRefreshRunnable?.let { handler.removeCallbacks(it) }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = rounded(cardBg, 20, cardStroke, 1)
        }
        val header = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val g = GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT, intArrayOf(tealDark, Color.rgb(37, 99, 235)))
            val r = dp(20).toFloat()
            g.cornerRadii = floatArrayOf(r, r, r, r, 0f, 0f, 0f, 0f)
            background = g
            setPadding(dp(20), dp(14), dp(20), dp(14))
        }
        header.addView(tv("Günlük", 20f, Color.WHITE, bold = true))
        val subtitleView = tv("", 12f, Color.rgb(219, 234, 254))
        header.addView(subtitleView, LinearLayout.LayoutParams(-1, -2).apply { setMargins(0, dp(2), 0, 0) })
        root.addView(header, LinearLayout.LayoutParams(-1, -2))

        fun refreshSubtitle() {
            val (targetMethodId, targetReason, _) = logTargetMethod()
            val targetMethodName = UserServers.methodById(targetMethodId)?.name ?: targetMethodId
            subtitleView.text = UiText.tr(targetMethodName + " • " + targetReason + " • canlı yenileme açık")
        }
        refreshSubtitle()

        var lastPlain = buildLogText()
        val tvx = TextView(this).apply {
            text = styledLogText(lastPlain)
            textSize = 11.5f
            setTextColor(Color.rgb(226, 232, 240))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        val logScroll = ScrollView(this).apply {
            background = rounded(Color.rgb(10, 17, 30), 12, cardStroke, 1)
            addView(tvx)
        }
        root.addView(logScroll, LinearLayout.LayoutParams(-1, 0, 1f).apply { setMargins(dp(14), dp(12), dp(14), 0) })

        val clearBtn = smallBtn("Temizle", cardBg)
        val closeBtn = Button(this).apply {
            text = UiText.tr("Kapat")
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = rounded(teal, 10)
            minimumHeight = dp(44)
            setPadding(dp(8), 0, dp(8), 0)
        }
        val btnRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        btnRow.addView(clearBtn, LinearLayout.LayoutParams(0, dp(48), 1f).apply { setMargins(0, dp(12), dp(6), dp(16)) })
        btnRow.addView(closeBtn, LinearLayout.LayoutParams(0, dp(48), 1f).apply { setMargins(dp(6), dp(12), 0, dp(16)) })
        root.addView(btnRow, LinearLayout.LayoutParams(-1, -2))

        val dialog = AlertDialog.Builder(this).setView(root).create()
        dialog.show()
        dialog.window?.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(Color.TRANSPARENT))
        val dm = resources.displayMetrics
        dialog.window?.setLayout((dm.widthPixels * 0.94).toInt(), (dm.heightPixels * 0.82).toInt())
        logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
        closeBtn.setOnClickListener { dialog.dismiss() }

        // Canlı yenileme: Günlük açık kaldıkça her saniye dosyaları yeniden oku.
        // Bağlantı sırasında yazılan yeni satırlar, ekranı kapatıp açmaya gerek
        // kalmadan kendiliğinden görünsün. Kullanıcı yukarı kaydırıp eski
        // satırları okuyorsa onu aşağı çekme; en alttayken en altı izle.
        var stickToBottom = true
        logScroll.setOnScrollChangeListener { _, _, scrollY, _, _ ->
            val maxScroll = maxOf(0, tvx.height - logScroll.height)
            stickToBottom = maxScroll == 0 || scrollY >= maxScroll - dp(120)
        }
        val refresh = object : Runnable {
            override fun run() {
                if (isFinishing || isDestroyed || !dialog.isShowing) return
                try {
                    val newText = buildLogText()
                    if (newText != lastPlain) {
                        lastPlain = newText
                        tvx.text = styledLogText(newText)
                        refreshSubtitle()
                        if (stickToBottom) {
                            logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
                        }
                    }
                } catch (_: Exception) {
                }
                if (dialog.isShowing) handler.postDelayed(this, 1000L)
            }
        }
        logRefreshRunnable = refresh
        handler.postDelayed(refresh, 1000L)
        dialog.setOnDismissListener {
            handler.removeCallbacks(refresh)
            if (logRefreshRunnable === refresh) logRefreshRunnable = null
        }
        clearBtn.setOnClickListener {
            val n = clearLogFiles()
            lastPlain = buildLogText()
            tvx.text = styledLogText(lastPlain)
            refreshSubtitle()
            logScroll.post { logScroll.fullScroll(View.FOCUS_DOWN) }
            toast(if (n > 0) "Günlük temizlendi ($n dosya)" else "Günlük zaten boştu")
        }
    }
}
