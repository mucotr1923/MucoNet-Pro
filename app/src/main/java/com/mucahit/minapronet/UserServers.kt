package com.mucahit.minapronet

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLDecoder
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest

enum class FType { TEXT, PASSWORD, BOOL, CHOICE }

data class FieldSpec(
    val key: String,
    val label: String,
    val type: FType = FType.TEXT,
    val required: Boolean = false,
    val hint: String = "",
    val def: String = "",
    val choices: List<String> = emptyList()
)

data class MethodDef(
    val id: String,
    val name: String,
    val desc: String,
    val isNew: Boolean = false,
    val fields: List<FieldSpec>
)

data class ServerProfile(
    val id: String,
    val methodId: String,
    var name: String,
    val fields: MutableMap<String, String>,
    var lastTest: String = ""
) {
    fun get(k: String, def: String = ""): String = fields[k]?.trim() ?: def
    fun gb(k: String, def: Boolean): Boolean {
        val v = fields[k]
        return if (v.isNullOrEmpty()) def else v == "true"
    }
    fun hostPort(): String = get("server") + ":" + get("port")
    fun displayName(): String = name.trim().ifEmpty { if (methodId == "dnstt" || methodId == "paketsiz_dntt") get("domain") else hostPort() }

    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("id", id); o.put("method", methodId); o.put("name", name)
        o.put("lastTest", lastTest)
        val f = JSONObject()
        for ((k, v) in fields) f.put(k, v)
        o.put("fields", f)
        return o
    }

    companion object {
        fun fromJson(o: JSONObject): ServerProfile {
            val f = mutableMapOf<String, String>()
            val fo = o.optJSONObject("fields")
            if (fo != null) {
                val keys = fo.keys()
                while (keys.hasNext()) { val k = keys.next(); f[k] = fo.optString(k, "") }
            }
            return ServerProfile(
                id = o.optString("id", UUID.randomUUID().toString()),
                methodId = o.optString("method", ""),
                name = o.optString("name", ""),
                fields = f,
                lastTest = o.optString("lastTest", "")
            )
        }
    }
}

object UserServers {

    private val SS_METHODS = listOf(
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
        "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"
    )
    private val VMESS_SECURITY = listOf("auto", "none", "aes-128-gcm", "chacha20-poly1305", "zero")

    // Hysteria2 port atlama: kullanıcı aralık/süre girmez.
    // Aralık yalnızca bağlantı linkindeki mport parametresinden gelir;
    // kayıtlı geçerli aralık yoksa uydurma varsayılan aralık KULLANILMAZ,
    // tek server_port ile bağlanılır (sıradan sunucular böyle çalışır).
    // v50: kullanıcı isteğiyle atlama aralığı 10 saniye (telefonda 5 sn
    // olmadı). Bilgisayar kanıtı ve atlama anı takılma uyarısı v50
    // kontrol listesinde açık yazıyor; tek port davranış aynı.
    const val HY2_HOP_INTERVAL_SEC = 10

    private fun hy2StoredRange(p: ServerProfile): String? {
        val raw = p.get("port_range").replace(':', '-').trim()
        if (raw.isEmpty()) return null
        val pp = raw.split("-").map { it.toIntOrNull() ?: -1 }
        return if (pp.size == 2 && pp.all { it in 1..65535 } && pp[0] < pp[1]) "${pp[0]}:${pp[1]}" else null
    }

    // v36: Gercek port atlama yalnizca hysteria2/hysteria2_obfs + formdaki
    // "Port atlama" dugmesi acik + gecerli mport araligi (server_ports)
    // varken aktiftir. Aralik yoksa buildConfig tek server_port yazar.
    fun isRealPortHopping(p: ServerProfile): Boolean {
        if (p.methodId != "hysteria2" && p.methodId != "hysteria2_obfs") return false
        if (!p.gb("port_hopping", false)) return false
        return hy2StoredRange(p) != null
    }

    // v41/v42: Ana sayfa sayaci satirinin gorunurluk kosulu. Kullanici
    // dugmeyi acmissa metot hysteria2/hysteria2_obfs olmak kosuluyla
    // sayac satiri aktiflesir; mport araligi yoksa baglanti tek portla
    // kurulur (v35 koruma aynen). v42'de sayac "basarili" artisi artik
    // 204'e gore degil, HopDecisionPolicy kesinlik kuralina gore olur.
    // Bu fonksiyon buildConfig'in server_ports yazma kararini degistirmez.
    fun isPortHopCounterEnabled(p: ServerProfile): Boolean {
        if (p.methodId != "hysteria2" && p.methodId != "hysteria2_obfs") return false
        return p.gb("port_hopping", false)
    }

    private fun pw(key: String, label: String, req: Boolean = true, hint: String = "") =
        FieldSpec(key, label, FType.PASSWORD, req, hint)
    private fun tx(key: String, label: String, req: Boolean = false, hint: String = "", def: String = "") =
        FieldSpec(key, label, FType.TEXT, req, hint, def)
    private fun bl(key: String, label: String, def: Boolean) =
        FieldSpec(key, label, FType.BOOL, false, "", if (def) "true" else "false")
    private fun ch(key: String, label: String, choices: List<String>, def: String) =
        FieldSpec(key, label, FType.CHOICE, false, "", def, choices)
    private fun sniField(req: Boolean = false, def: String = "") =
        tx("sni", "SNI (sunucu adı)", req, "örn. sunucu.com; boşsa adres kullanılır", def)
    private fun insecureField() = bl("insecure", "Sertifikayı doğrulama (kendi imzalı sunucularda aç)", true)
    private fun wgFields(localDef: String) = listOf(
        pw("private_key", "Özel anahtar (private key)"),
        tx("peer_public_key", "Sunucu public key", true, "44 karakter, = ile biter"),
        pw("preshared_key", "Ön paylaşılan anahtar (PresharedKey, varsa)", false),
        tx("reserved", "Reserved (varsa)", false, "örn. 255,156,187 — üç sayı, virgülle"),
        tx("local_address", "Arayüz adresi (Address)", false, "örn. 10.0.0.2/24 veya 10.0.0.2/32, fd00::2/128 (virgülle birden çok)", localDef),
        tx("dns", "DNS sunucuları (varsa)", false, "örn. 1.1.1.1, 1.0.0.1 (virgülle birden çok)"),
        tx("allowed_ips", "AllowedIPs (izin verilen ağlar, varsa)", false, "örn. 0.0.0.0/0, ::/0 (virgülle birden çok)", "0.0.0.0/0, ::/0"),
        tx("persistent_keepalive", "PersistentKeepalive (saniye, varsa)", false, "örn. 25")
    )
    // DNSTT ve Paketsiz Deneysel ayni alanlari kullanir; ikisi de yerlesik
    // dnstt-client ile calisir (v46: paketsiz ayri bir protokol degildir).
    private fun dnsttFields() = listOf(
        tx("domain", "Name Server (Tünel domaini)", true, "örn. t.sunucu.com"),
        tx("pubkey", "Pub Key (Public key hex)", true, "64 hex karakter"),
        ch("resolver_type", "Çözücü türü", listOf("udp", "doh", "dot"), "udp"),
        tx("resolver", "DNS / Çözücü (resolver)", true, "UDP: 8.8.8.8:53 · DoH: https://dns.google/dns-query · DoT: dns.google:853", "8.8.8.8:53"),
        tx("ssh_host", "SSH Host", false, "örn. sunucu.com veya IP adresi"),
        tx("ssh_port", "SSH Port", false, "örn. 443"),
        tx("ssh_username", "Username (SSH kullanıcı adı)", false, "kendi kullanıcı adını gir"),
        pw("ssh_password", "Password (SSH şifresi)", false, "kendi şifreni gir"),
        tx("ssh_local_port", "Local Port", false, "örn. 1080")
    )

    val METHODS: List<MethodDef> = listOf(

        MethodDef("hysteria2", "Hysteria2 UDP", "QUIC üzerine hızlı", fields = listOf(
            pw("password", "Şifre"),
            sniField(), insecureField(),
            bl("port_hopping", "Port atlama", false)
        )),
        MethodDef("hysteria1", "Hysteria1 UDP", "QUIC (eski sürüm)", fields = listOf(
            pw("password", "Kimlik (auth_str)"),
            sniField(), insecureField()
        )),
        MethodDef("bhttp_v2", "BHTTP V2", "HTTPS proxy karşılığı (sing-box http)", fields = listOf(
            tx("username", "Kullanıcı adı (varsa)"),
            pw("password", "Şifre (varsa)", false),
            sniField(), insecureField()
        )),
        MethodDef("udp_custom", "UDP Custom", "HTTP Custom UDP Custom protokolü (yerleşik istemci)", fields = listOf(
            tx("user", "Kullanıcı adı", true),
            pw("password", "Şifre")
        )),
        MethodDef("zivpn_udp", "ZIVPN UDP Karşılığı", "WireGuard karşılığı (ziVPN uygulaması değil)", fields = wgFields("10.9.0.2/24")),
        MethodDef("zivpn", "ZIVPN UDP", "ZIVPN UDP protokolü (yerleşik istemci)", fields = listOf(
            pw("password", "Şifre"),
            sniField(), insecureField(),
            tx("port_range", "Port aralığı (linkten varsa)", false, "örn. 6000-9500; tek port Port alanına yazılır"),
            tx("expiry", "Bitiş tarihi (linkten varsa)", false, "örn. 2026-12-31"),
            tx("speedup", "Yükleme hız sınırı (linkten varsa)", false, "örn. 50 (mbps)"),
            tx("speeddown", "İndirme hız sınırı (linkten varsa)", false, "örn. 50 (mbps)")
        )),
        MethodDef("dnstt", "DNSTT DNS Tüneli", "DNS üzerinden DNSTT tüneli (yerleşik istemci)", isNew = true, fields = dnsttFields()),
        MethodDef("paketsiz_dntt", "Paketsiz Deneysel (DNSTT)", "Veri paketi yokken DNS üzerinden bağlanmayı dener; yerleşik DNSTT istemcisiyle çalışır, garanti yok", isNew = true, fields = dnsttFields()),
        MethodDef("udp_tuic", "TUIC UDP", "QUIC üzerine TUIC (SocksIP \"UDP Request\" değil)", fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            pw("password", "Şifre (varsa)", false),
            sniField(), insecureField()
        )),
        MethodDef("vless_tcp", "VLESS TCP", "VLESS + TLS", fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            bl("tls", "TLS kullan", true),
            sniField(), insecureField()
        )),
        MethodDef("vless_ws", "VLESS WebSocket", "WS taşıması", fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            tx("path", "Path", false, "örn. /ws", "/ws"),
            tx("host", "Host başlığı (varsa)"),
            bl("tls", "TLS kullan", false),
            sniField(), insecureField()
        )),
        MethodDef("vmess", "VMess", "klasik VMess", fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            ch("security", "Güvenlik", VMESS_SECURITY, "auto")
        )),
        MethodDef("shadowsocks", "Shadowsocks 2022", "TCP/UDP", fields = listOf(
            ch("ss_method", "Metot", SS_METHODS, "2022-blake3-aes-128-gcm"),
            pw("ss_password", "Şifre")
        )),
        MethodDef("trojan", "Trojan", "TLS'li Trojan", fields = listOf(
            pw("password", "Şifre"),
            sniField(), insecureField()
        )),
        MethodDef("anytls", "AnyTLS", "TLS'li AnyTLS", fields = listOf(
            pw("password", "Şifre"),
            sniField(), insecureField()
        )),
        MethodDef("vless_reality", "VLESS Reality", "Reality gizleme", fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            sniField(true, "www.microsoft.com"),
            tx("public_key", "Reality public key", true, "43 karakter"),
            tx("short_id", "Short ID", true, "hex, en fazla 16 karakter")
        )),
        MethodDef("socks5", "SOCKS5", "kimlik bilgilerinizle", fields = listOf(
            tx("username", "Kullanıcı adı (varsa)"),
            pw("password", "Şifre (varsa)", false)
        )),
        MethodDef("http_proxy", "HTTP Proxy", "kimlik bilgilerinizle", fields = listOf(
            tx("username", "Kullanıcı adı (varsa)"),
            pw("password", "Şifre (varsa)", false)
        )),
        MethodDef("ssh", "SSH Tüneli", "SSH üzerinden", fields = listOf(
            tx("user", "Kullanıcı adı", true),
            pw("password", "Şifre")
        )),
        MethodDef("vless_grpc", "VLESS gRPC", "gRPC taşıma", isNew = true, fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            tx("service_name", "Service name", true, "örn. MinaGRPC", "MinaGRPC"),
            bl("tls", "TLS kullan", true),
            sniField(), insecureField()
        )),
        MethodDef("vless_httpupgrade", "VLESS HTTPUpgrade", "HTTPUpgrade taşıma", isNew = true, fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            tx("path", "Path", false, "örn. /hu", "/hu"),
            tx("host", "Host başlığı (varsa)"),
            bl("tls", "TLS kullan", true),
            sniField(), insecureField()
        )),
        MethodDef("vmess_ws", "VMess WebSocket", "WS + TLS", isNew = true, fields = listOf(
            tx("uuid", "UUID", true, "8-4-4-4-12 biçiminde"),
            ch("security", "Güvenlik", VMESS_SECURITY, "auto"),
            tx("path", "Path", false, "örn. /vmws", "/vmws"),
            tx("host", "Host başlığı (varsa)"),
            bl("tls", "TLS kullan", true),
            sniField(), insecureField()
        )),
        MethodDef("trojan_ws", "Trojan WebSocket", "WS + TLS", isNew = true, fields = listOf(
            pw("password", "Şifre"),
            tx("path", "Path", false, "örn. /tjws", "/tjws"),
            tx("host", "Host başlığı (varsa)"),
            sniField(), insecureField()
        )),
        MethodDef("hysteria2_obfs", "Hysteria2 Obfs UDP", "Salamander gizleme", isNew = true, fields = listOf(
            pw("password", "Şifre"),
            pw("obfs_password", "Obfs (Salamander) şifresi"),
            sniField(), insecureField(),
            bl("port_hopping", "Port atlama", false)
        )),
        MethodDef("wireguard2", "WireGuard 2 UDP", "İkinci WireGuard sunucusu", isNew = true, fields = wgFields("10.10.0.2/24")),
    )

    fun methodById(id: String): MethodDef? = METHODS.firstOrNull { it.id == id }

    fun normalizeServerInput(raw: String): String {
        var s = raw.trim()
        if (s.startsWith("http://") || s.startsWith("https://")) {
            try { s = URL(s).host ?: s } catch (_: Exception) {}
        } else if (s.contains("/")) {
            s = s.substringBefore("/")
        }
        return s.trim()
    }

    // ---------- Şifreli kayıt (AndroidKeyStore + AES-GCM) ----------

    private const val PREFS = "mpn_user"
    private const val STORE_KEY = "profiles_enc"
    const val READY_UDP_ID = "ready_udpudpcustom1_ssh_v6"
    const val READY_ZIVPN_ID = "ready_udpzivpn1_zivpn_v10"
    private const val KEY_ALIAS = "minapronet_profiles_v3"

    private fun secretKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore")
        ks.load(null)
        (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    private const val STORE_BACKUP_KEY = "profiles_enc_backup_v26"

    private fun decodeProfiles(enc: String?): MutableList<ServerProfile>? {
        try {
            if (enc.isNullOrEmpty()) return null
            val raw = Base64.decode(enc, Base64.NO_WRAP)
            if (raw.size <= 12) return null
            val iv = raw.copyOfRange(0, 12)
            val ct = raw.copyOfRange(12, raw.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
            val plain = String(cipher.doFinal(ct), Charsets.UTF_8)
            val arr = JSONObject(plain).optJSONArray("servers") ?: return null
            val out = mutableListOf<ServerProfile>()
            for (i in 0 until arr.length()) out.add(ServerProfile.fromJson(arr.getJSONObject(i)))
            return out
        } catch (_: Exception) {
            return null
        }
    }

    fun loadAll(ctx: Context): MutableList<ServerProfile> {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        // v26: ana kayit okunamazsa bir onceki saglam kopyaya donulur;
        // bos listeyle devam edip ustune yazmak kayitlari kalici silmesin.
        decodeProfiles(prefs.getString(STORE_KEY, null))?.let { return it }
        decodeProfiles(prefs.getString(STORE_BACKUP_KEY, null))?.let { return it }
        return mutableListOf()
    }

    fun saveAll(ctx: Context, list: List<ServerProfile>) {
        val arr = JSONArray()
        for (p in list) arr.put(p.toJson())
        val plain = JSONObject().put("v", 1).put("servers", arr).toString()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val data = cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val current = prefs.getString(STORE_KEY, null)
        val encoded = Base64.encodeToString(data, Base64.NO_WRAP)
        val editor = prefs.edit()
        // Uzerine yazmadan once mevcut kaydi yedege al (v26 donus kopyasi).
        if (!current.isNullOrEmpty() && current != encoded) editor.putString(STORE_BACKUP_KEY, current)
        editor.putString(STORE_KEY, encoded).apply()
    }

    // Public-source note: the two ready records below are DISABLED placeholders.
    // Enter real values only on your own device build; never commit real
    // usernames, passwords or server addresses here.
    fun ensureReadyProfiles(ctx: Context, list: MutableList<ServerProfile>) {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var changed = false
        if (!prefs.getBoolean("seeded_ready_udpudpcustom1_v7", false) || list.none { it.id == READY_UDP_ID }) {
            val oldIdx = list.indexOfFirst { it.id == READY_UDP_ID }
            if (oldIdx >= 0) list.removeAt(oldIdx)
            list.add(0, ServerProfile(
                id = READY_UDP_ID,
                methodId = "udp_custom",
                name = "UDPUDPCUSTOM1",
                fields = mutableMapOf(
                    "server" to "example.com",
                    "port" to "36712",
                    "user" to "YOUR_USERNAME",
                    "password" to "YOUR_PASSWORD"
                )
            ))
            changed = true
        }
        if (!prefs.getBoolean("seeded_ready_udpzivpn1_v10", false) || list.none { it.id == READY_ZIVPN_ID }) {
            val oldIdx = list.indexOfFirst { it.id == READY_ZIVPN_ID }
            if (oldIdx >= 0) list.removeAt(oldIdx)
            list.add(0, ServerProfile(
                id = READY_ZIVPN_ID,
                methodId = "zivpn",
                name = "UDPZIVPN1",
                fields = mutableMapOf(
                    "server" to "example.com",
                    "port" to "5667",
                    "password" to "YOUR_PASSWORD",
                    "sni" to "zivpn",
                    "insecure" to "true"
                )
            ))
            changed = true
        }
        if (changed) {
            saveAll(ctx, list)
            prefs.edit().putBoolean("seeded_ready_udpudpcustom1_v7", true)
                .putBoolean("seeded_ready_udpudpcustom1_v6", true)
                .putBoolean("seeded_ready_udpzivpn1_v10", true).apply()
        }
    }


    // ---------- Yerleşik (hazır gelen) sunucular ----------
    // v28: Uygulamaya tarama (Güncelle) eklenmedi. Aşağıdaki yerleşik
    // sunucular sürüm yapılmadan önce bilgisayarda gerçek trafikle
    // doğrulandı: SOCKS üzerinden 204 + example 200 + DNS (1.1.1.1:53,
    // TCP) ve sing-box + tun2socks tüneliyle (hijack_tcp) gerçek sayfa
    // açma. Kullanıcı seçip bağlanır.
    // İlk v28 açılışında eski sürümlerin yerleşiklerinden v28 listesinde
    // olmayanlar kaldırılır; eksik yerleşikler her açılışta geri eklenir.
    // Kullanıcının kendi sunucuları ve iki hazır kayıt dokunulmaz.

    fun isBuiltin(p: ServerProfile): Boolean = p.fields["builtin"] == "true"

    fun isReadyRecord(p: ServerProfile): Boolean =
        p.id == READY_UDP_ID || p.id == READY_ZIVPN_ID

    fun builtinFingerprint(p: ServerProfile): String {
        if (p.methodId == "dnstt" || p.methodId == "paketsiz_dntt") {
            return "dnstt|" + p.get("domain").lowercase() + "|" + p.get("pubkey").lowercase()
        }
        val credKeys = listOf("uuid", "password", "ss_password", "private_key", "peer_public_key", "public_key", "user", "username")
        val cred = credKeys.firstOrNull { p.get(it).isNotEmpty() }?.let { p.get(it) } ?: ""
        return p.methodId + "|" + normalizeServerInput(p.get("server")).lowercase() + "|" + p.get("port") + "|" + cred
    }

    fun fpHashOf(fp: String): String {
        val d = MessageDigest.getInstance("SHA-256").digest(fp.toByteArray(Charsets.UTF_8))
        return d.joinToString("") { "%02x".format(it) }
    }

    fun fpHash(p: ServerProfile): String = fpHashOf(builtinFingerprint(p))

    private val EMBEDDED_BUILTIN_V28: List<ServerProfile> = listOf(
        ServerProfile("v28_vless_ws_f0273921", "vless_ws", "Yerleşik VLESS WebSocket 104.21.0.1:443", mutableMapOf("server" to "104.21.0.1", "port" to "443", "host" to "jp3.yohototo.top", "insecure" to "true", "path" to "/tyxyws", "sni" to "jp3.yohototo.top", "tls" to "true", "uuid" to "4e4f1f70-5e56-4a76-bb9d-db087f4690c4", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_ws_a8fb6d87", "vless_ws", "Yerleşik VLESS WebSocket 172.64.229.129:2052", mutableMapOf("server" to "172.64.229.129", "port" to "2052", "host" to "eu02.123450908.xyz", "insecure" to "true", "path" to "/rain1226", "sni" to "", "tls" to "false", "uuid" to "5744e593-1cc8-48fa-b8ca-57cd494fe35b", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_ws_baa7046e", "vless_ws", "Yerleşik VLESS WebSocket 104.16.0.1:2052", mutableMapOf("server" to "104.16.0.1", "port" to "2052", "host" to "eu02.123450908.xyz", "insecure" to "true", "path" to "/rain1226", "sni" to "", "tls" to "false", "uuid" to "5744e593-1cc8-48fa-b8ca-57cd494fe35b", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_ws_49a1c26a", "vless_ws", "Yerleşik VLESS WebSocket 104.17.139.169:443", mutableMapOf("server" to "104.17.139.169", "port" to "443", "host" to "xx.jimobenpao.com", "insecure" to "true", "path" to "/", "sni" to "xx.jimobenpao.com", "tls" to "true", "uuid" to "54a84681-99f5-4cff-b42a-832746b0877d", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_ws_0d5c5995", "vless_ws", "Yerleşik VLESS WebSocket 104.18.47.36:443", mutableMapOf("server" to "104.18.47.36", "port" to "443", "host" to "xx.jimobenpao.com", "insecure" to "false", "path" to "/", "sni" to "xx.jimobenpao.com", "tls" to "true", "uuid" to "54a84681-99f5-4cff-b42a-832746b0877d", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_trojan_ws_a8689d60", "trojan_ws", "Yerleşik Trojan WebSocket 104.21.13.111:443", mutableMapOf("server" to "104.21.13.111", "port" to "443", "host" to "", "insecure" to "false", "password" to "SvCfTrojanbcdd0a945ddc", "path" to "/trojan-cf", "sni" to "proxy.csctvawtfagent.com", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_trojan_ws_fc42ca44", "trojan_ws", "Yerleşik Trojan WebSocket 172.67.155.224:443", mutableMapOf("server" to "172.67.155.224", "port" to "443", "host" to "proxy.csctvawtfagent.com", "insecure" to "true", "password" to "SvCfTrojanbcdd0a945ddc", "path" to "/trojan-cf", "sni" to "proxy.csctvawtfagent.com", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_httpupgrade_93db6f8c", "vless_httpupgrade", "Yerleşik VLESS HTTPUpgrade 2.27.243.120:443", mutableMapOf("server" to "2.27.243.120", "port" to "443", "host" to "", "insecure" to "false", "path" to "/", "sni" to "germanyhetz.onlineblog.ir", "tls" to "true", "uuid" to "05b8bddf-ff28-4504-b12a-33df21f52319", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_tcp_5db3c034", "vless_tcp", "Yerleşik VLESS TCP 159.195.207.238:49313", mutableMapOf("server" to "159.195.207.238", "port" to "49313", "insecure" to "true", "sni" to "", "tls" to "false", "uuid" to "855c7aaa-e7d6-463e-971e-d36032744428", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_tcp_502b06df", "vless_tcp", "Yerleşik VLESS TCP 57.129.131.200:4443", mutableMapOf("server" to "57.129.131.200", "port" to "4443", "insecure" to "true", "sni" to "", "tls" to "false", "uuid" to "d300b913-0df9-47f9-a3eb-fec6bb879872", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_tcp_db12bc75", "vless_tcp", "Yerleşik VLESS TCP 216.106.187.170:443", mutableMapOf("server" to "216.106.187.170", "port" to "443", "insecure" to "true", "sni" to "kuruish.org", "tls" to "true", "uuid" to "03fcc618-b93d-6796-6aed-8a38c975d581", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_udp_tuic_cbe2d98e", "udp_tuic", "Yerleşik TUIC 198.247.70.193:33556", mutableMapOf("server" to "198.247.70.193", "port" to "33556", "congestion_control" to "bbr", "insecure" to "true", "password" to "alvin9999.com", "sni" to "quick2.634570.xyz", "uuid" to "4aa8b639-21ab-45df-acf3-1b9f9a605e35", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_udp_tuic_c96278ee", "udp_tuic", "Yerleşik TUIC 179.254.94.184:8444", mutableMapOf("server" to "179.254.94.184", "port" to "8444", "congestion_control" to "bbr", "insecure" to "true", "password" to "bcbc51ba0a32e30cfd675ebfe9116db2", "sni" to "www.bing.com", "uuid" to "c6898f49-359a-4211-b2f2-dad8af91ecf8", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_udp_tuic_5fec6886", "udp_tuic", "Yerleşik TUIC 198.247.124.153:33556", mutableMapOf("server" to "198.247.124.153", "port" to "33556", "congestion_control" to "cubic", "insecure" to "true", "password" to "alvin9999.com", "sni" to "quick2.634570.xyz", "uuid" to "4aa8b639-21ab-45df-acf3-1b9f9a605e35", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_grpc_fcff5cfc", "vless_grpc", "Yerleşik VLESS gRPC 179.69.116.216:2083", mutableMapOf("server" to "179.69.116.216", "port" to "2083", "insecure" to "true", "service_name" to "service-b8141146c0a9", "tls" to "false", "uuid" to "f49f19c4-2c6c-42c7-8e28-89110daf3198", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_grpc_e8c119f3", "vless_grpc", "Yerleşik VLESS gRPC 189.31.10.196:2083", mutableMapOf("server" to "189.31.10.196", "port" to "2083", "insecure" to "true", "service_name" to "service-b8141146c0a9", "tls" to "false", "uuid" to "f49f19c4-2c6c-42c7-8e28-89110daf3198", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_grpc_c84bb559", "vless_grpc", "Yerleşik VLESS gRPC 160.21.150.180:2083", mutableMapOf("server" to "160.21.150.180", "port" to "2083", "insecure" to "true", "service_name" to "service-26a089e89452", "sni" to "", "tls" to "false", "uuid" to "e3a869b9-b2cd-4070-a209-0e7ada53de9c", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_grpc_2a3e03a1", "vless_grpc", "Yerleşik VLESS gRPC 187.55.20.211:2083", mutableMapOf("server" to "187.55.20.211", "port" to "2083", "insecure" to "true", "service_name" to "service-a109ab3baa4b", "sni" to "", "tls" to "false", "uuid" to "730eb8ee-703a-4796-9794-fab68c82381e", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_grpc_689d0e70", "vless_grpc", "Yerleşik VLESS gRPC 189.73.45.217:2083", mutableMapOf("server" to "189.73.45.217", "port" to "2083", "insecure" to "true", "service_name" to "service-a109ab3baa4b", "sni" to "", "tls" to "false", "uuid" to "730eb8ee-703a-4796-9794-fab68c82381e", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_http_proxy_5a924837", "http_proxy", "Yerleşik HTTP Proxy 102.244.78.61:8083", mutableMapOf("server" to "102.244.78.61", "port" to "8083", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_http_proxy_02910d86", "http_proxy", "Yerleşik HTTP Proxy 121.241.64.115:8080", mutableMapOf("server" to "121.241.64.115", "port" to "8080", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_http_proxy_738493ba", "http_proxy", "Yerleşik HTTP Proxy 65.109.189.103:443", mutableMapOf("server" to "65.109.189.103", "port" to "443", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_ws_b66651b3", "vmess_ws", "Yerleşik VMess WebSocket 104.24.0.1:443", mutableMapOf("server" to "104.24.0.1", "port" to "443", "host" to "vmess.lbw666.dpdns.org", "insecure" to "true", "path" to "/ws", "security" to "auto", "sni" to "vmess.lbw666.dpdns.org", "tls" to "true", "uuid" to "0cf6d970-3f1d-4aae-a989-92a8f76ae3db", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_ws_09e49303", "vmess_ws", "Yerleşik VMess WebSocket 172.66.203.67:443", mutableMapOf("server" to "172.66.203.67", "port" to "443", "host" to "", "insecure" to "true", "path" to "/ws", "security" to "auto", "sni" to "vmess.lbw666.dpdns.org", "tls" to "true", "uuid" to "0cf6d970-3f1d-4aae-a989-92a8f76ae3db", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_ws_036221e5", "vmess_ws", "Yerleşik VMess WebSocket 172.64.229.21:443", mutableMapOf("server" to "172.64.229.21", "port" to "443", "host" to "", "insecure" to "true", "path" to "/ws", "security" to "auto", "sni" to "vmess.lbw666.dpdns.org", "tls" to "true", "uuid" to "0cf6d970-3f1d-4aae-a989-92a8f76ae3db", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_ws_2bb26319", "vmess_ws", "Yerleşik VMess WebSocket 104.21.0.1:80", mutableMapOf("server" to "104.21.0.1", "port" to "80", "host" to "vmess.lbw666.dpdns.org", "insecure" to "true", "path" to "/ws", "security" to "auto", "sni" to "", "tls" to "false", "uuid" to "0cf6d970-3f1d-4aae-a989-92a8f76ae3db", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_obfs_6c757681", "hysteria2_obfs", "Yerleşik Hysteria2 Obfs 159.13.55.48:20000", mutableMapOf("server" to "159.13.55.48", "port" to "20000", "insecure" to "true", "obfs_password" to "b42d90fa667942aebc734d60", "password" to "b42d90fa667942aebc734d60", "sni" to "hy2-au2.whuiy.xyz", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_obfs_06b4b3af", "hysteria2_obfs", "Yerleşik Hysteria2 Obfs 66.42.62.253:443", mutableMapOf("server" to "66.42.62.253", "port" to "443", "insecure" to "true", "obfs_password" to "DjFbPdJgVUbY3WtH3TgAn6T5Mkxqw6OY", "password" to "lcukeQcjj91y5esgo4RzHjczY4Dv4UJy", "sni" to "www.cloudflare.com", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_obfs_9cf14399", "hysteria2_obfs", "Yerleşik Hysteria2 Obfs 152.32.254.68:5010", mutableMapOf("server" to "152.32.254.68", "port" to "5010", "insecure" to "true", "obfs_password" to "7M4RXPFcQyQEGbkxBPfXo4bilMhCW2U9", "password" to "eBTe6Ax2pUts8oMEWoYVDfnSlHfkLffQ", "sni" to "127.0.0.1", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_obfs_a3a79520", "hysteria2_obfs", "Yerleşik Hysteria2 Obfs 193.122.106.29:20000", mutableMapOf("server" to "193.122.106.29", "port" to "20000", "insecure" to "true", "obfs_password" to "C0DD7bgChaltqnh/T2az6ijM", "password" to "C0DD7bgChaltqnh/T2az6ijM", "sni" to "hy2-kr.whuiy.xyz", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_reality_2b75b8db", "vless_reality", "Yerleşik VLESS Reality 5.161.16.83:443", mutableMapOf("server" to "5.161.16.83", "port" to "443", "insecure" to "true", "public_key" to "LnZaCOjY8aYSxSHKUiXzZ7gOZPbl4QqDFsJ9KELcQC4", "short_id" to "bec997b2f7", "sni" to "www.oracle.com", "uuid" to "d2147855-9cea-445e-9e04-16e29f5cdbdb", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_reality_946f8ade", "vless_reality", "Yerleşik VLESS Reality 199.195.254.136:27393", mutableMapOf("server" to "199.195.254.136", "port" to "27393", "insecure" to "true", "public_key" to "QNCSQOamj8nmYHLUNfsQ9ZhwexU5eGUW3TiNGzCxl3w", "short_id" to "a827c5c49e9bcf48", "sni" to "www.apple.com", "uuid" to "a3d18bab-1760-4002-8d81-41cb3b9fa77a", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_reality_267969a0", "vless_reality", "Yerleşik VLESS Reality 15.204.73.189:443", mutableMapOf("server" to "15.204.73.189", "port" to "443", "insecure" to "true", "public_key" to "_dEVhyu4A7XiGfGIjw_OmIHQSGQOC1RkjqFGI1yinRc", "short_id" to "c9", "sni" to "hive.codes", "uuid" to "a061d5a3-c962-4d05-978d-b3e14d667165", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vless_reality_fadb0192", "vless_reality", "Yerleşik VLESS Reality 15.204.73.189:80", mutableMapOf("server" to "15.204.73.189", "port" to "80", "insecure" to "true", "public_key" to "eNKogugQcLeYNThGzdlaD07Gc1aYyxnOUBRCAy6kaxs", "short_id" to "badc3dc14ab0", "sni" to "journalofbigdata.springeropen.com", "uuid" to "46eb36a9-1ac0-4127-9c62-671c55e6f3da", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_trojan_af0f20ec", "trojan", "Yerleşik Trojan 107.174.218.92:8443", mutableMapOf("server" to "107.174.218.92", "port" to "8443", "insecure" to "true", "password" to "dHv013vydkcElOjBP24jhj", "sni" to "107.174.218.92", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_trojan_f3d2c195", "trojan", "Yerleşik Trojan 217.217.222.230:20003", mutableMapOf("server" to "217.217.222.230", "port" to "20003", "insecure" to "true", "password" to "ca71cf46-cebd-42f1-8c1f-42f60dac6246", "sni" to "hk.catxstar.com", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_839a789b", "vmess", "Yerleşik VMess 38.244.32.211:31377", mutableMapOf("server" to "38.244.32.211", "port" to "31377", "security" to "auto", "sni" to "", "uuid" to "fdb9b176-6c0b-4a30-8302-f8960ae508a7", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_bbb76f7f", "vmess", "Yerleşik VMess 84.17.41.2:18000", mutableMapOf("server" to "84.17.41.2", "port" to "18000", "security" to "auto", "sni" to "down-cdn.dingtalk.com", "uuid" to "f8c8dc3d-0d37-46b0-8b34-a7232882fcfe", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_2d35695b", "vmess", "Yerleşik VMess 149.88.23.202:18000", mutableMapOf("server" to "149.88.23.202", "port" to "18000", "security" to "auto", "sni" to "149.88.23.202", "uuid" to "f8c8dc3d-0d37-46b0-8b34-a7232882fcfe", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_vmess_ea39dbca", "vmess", "Yerleşik VMess 134.195.196.211:18000", mutableMapOf("server" to "134.195.196.211", "port" to "18000", "security" to "auto", "sni" to "guanwang.awsno.com", "uuid" to "f8c8dc3d-0d37-46b0-8b34-a7232882fcfe", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_33a5eccb", "hysteria2", "Yerleşik Hysteria2 129.153.220.80:443", mutableMapOf("server" to "129.153.220.80", "port" to "443", "insecure" to "true", "password" to "a1af96a453698e684a4837a5112cb1b2", "sni" to "129.153.220.80", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_492c8bab", "hysteria2", "Yerleşik Hysteria2 146.103.102.187:443", mutableMapOf("server" to "146.103.102.187", "port" to "443", "insecure" to "true", "password" to "9acefc01-f649-42f8-a09e-9d62414f140b", "sni" to "docs.blog-forme.ru", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_612acc7b", "hysteria2", "Yerleşik Hysteria2 91.211.27.231:42848", mutableMapOf("server" to "91.211.27.231", "port" to "42848", "insecure" to "false", "password" to "04920673-035c-410d-94e4-5b1469d3fb6f", "sni" to "171.22.183.158", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_hysteria2_3a875ad5", "hysteria2", "Yerleşik Hysteria2 140.238.213.114:50160", mutableMapOf("server" to "140.238.213.114", "port" to "50160", "insecure" to "true", "password" to "84a506ca5aca505696a454d828420b3f", "sni" to "www.bing.com", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_shadowsocks_ec751b95", "shadowsocks", "Yerleşik Shadowsocks 169.197.141.193:19999", mutableMapOf("server" to "169.197.141.193", "port" to "19999", "ss_method" to "aes-256-gcm", "ss_password" to "ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_shadowsocks_a121dc9a", "shadowsocks", "Yerleşik Shadowsocks 67.220.73.247:443", mutableMapOf("server" to "67.220.73.247", "port" to "443", "ss_method" to "chacha20-ietf-poly1305", "ss_password" to "DGjtV63aPW3E", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_shadowsocks_39bb64d0", "shadowsocks", "Yerleşik Shadowsocks 139.64.164.118:19999", mutableMapOf("server" to "139.64.164.118", "port" to "19999", "ss_method" to "aes-256-gcm", "ss_password" to "ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_shadowsocks_e3c18ec3", "shadowsocks", "Yerleşik Shadowsocks 15.204.106.185:19999", mutableMapOf("server" to "15.204.106.185", "port" to "19999", "ss_method" to "aes-256-gcm", "ss_password" to "ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_wireguard2_cf98e3ba", "wireguard2", "Yerleşik WireGuard 8.34.70.230:864", mutableMapOf("server" to "8.34.70.230", "port" to "864", "dns" to "1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 2606:4700:4700::1111", "local_address" to "172.16.0.2/32, 2606:4700:110:87dc:43e1:d06a:5b6c:a601/128", "peer_public_key" to "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "private_key" to "kHeYJ5CakzTU3F/hfcOcC6l5zw1ZRNl2WCzo0fZr5ng=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_wireguard2_feeb62cb", "wireguard2", "Yerleşik WireGuard 8.6.112.80:1014", mutableMapOf("server" to "8.6.112.80", "port" to "1014", "dns" to "1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 2606:4700:4700::1111", "local_address" to "172.16.0.2/32, 2606:4700:110:899f:1e79:c497:52d5:2192/128", "peer_public_key" to "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "private_key" to "oANVI6A/muwLMA0LNDm+GYD/dT8f8X3+lVVG6aamRF4=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_wireguard2_8e12e45b", "wireguard2", "Yerleşik WireGuard 188.114.97.220:880", mutableMapOf("server" to "188.114.97.220", "port" to "880", "dns" to "1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 2606:4700:4700::1111", "local_address" to "172.16.0.2/32, 2606:4700:110:845a:b189:5a19:9caf:ba57/128", "peer_public_key" to "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "preshared_key" to "", "private_key" to "+NRk3W2ROPo7bcYWVyrlOUfs0OCshw9pco9gyyNBNGg=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
        ServerProfile("v28_wireguard2_fe4e642e", "wireguard2", "Yerleşik WireGuard 188.114.96.60:939", mutableMapOf("server" to "188.114.96.60", "port" to "939", "dns" to "1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 2606:4700:4700::1111", "local_address" to "172.16.0.2/32, 2606:4700:110:8a91:ca66:c74:41cb:e5f5/128", "peer_public_key" to "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "preshared_key" to "", "private_key" to "+HV83BM2P8siuUsJUUcPeEIlg36dGqYiZ1zefPoJcFk=", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v28"),
    )
    // v31: AnyTLS metoduna radarhub listesinden gelip aynı SOCKS+TUN
    // ölçütüyle bilgisayarda doğrulanan yerleşikler. Yalnızca TUN zincirini
    // de geçen adaylar gömüldü; SOCKS'ta geçip TUN'da kalanlar eklenmedi.
    private val EMBEDDED_BUILTIN_V31: List<ServerProfile> = listOf(
        ServerProfile("v31_anytls_120d15fe", "anytls", "Yerle\u015fik AnyTLS 72.249.200.68:8443", mutableMapOf("server" to "72.249.200.68", "port" to "8443", "insecure" to "true", "password" to "afacef5b14b6e315f63a996d", "sni" to "72.249.200.68", "builtin" to "true"), "OK bilgisayar SOCKS+TUN testi v31"),
    )

    // v43: Kullanıcının gönderdiği iki WireGuard ayarı (WireGuard 2 UDP).
    // Teslim anında bilgisayarda masaüstü sing-box ile SOCKS üzerinden
    // generate_204 = 204 + example.com = 200 ile doğrulandı. Galaxy S9
    // testi ayrıca kullanıcıda.
    private val EMBEDDED_BUILTIN_V43: List<ServerProfile> = listOf(
        ServerProfile("v43_wireguard2_4ac4a7cc", "wireguard2", "Yerleşik WireGuard VPNBook 1", mutableMapOf("server" to "51.75.145.220", "port" to "443", "dns" to "1.1.1.1, 8.8.8.8", "local_address" to "10.104.5.218/32", "peer_public_key" to "fiaaxr+r00sgq9RByIekr7HrNh4UJbH1JU7Q1vc6gkc=", "allowed_ips" to "0.0.0.0/0, ::/0", "persistent_keepalive" to "25", "private_key" to "WMY+5nJC40bXoJHxWLHPOVYmbijqyyRieiwpRQeTT30=", "builtin" to "true"), "v43 bilgisayarda SOCKS 204+200"),
        ServerProfile("v43_wireguard2_4f86d228", "wireguard2", "Yerleşik WireGuard VPNBook 2", mutableMapOf("server" to "147.135.15.16", "port" to "443", "dns" to "1.1.1.1, 8.8.8.8", "local_address" to "10.104.10.85/32", "peer_public_key" to "YLaLJahXZ6NuASXQLPl0eUPVAypirpaLuuO7tZa2bmo=", "allowed_ips" to "0.0.0.0/0, ::/0", "persistent_keepalive" to "25", "private_key" to "YG6HEB3iywe9zx6Hxc6J+Kq2UjUCrAqWhCj/nstuG1o=", "builtin" to "true"), "v43 bilgisayarda SOCKS 204+200"),
    )

    // v40: WireTUN UDP metodu ve v38 yerleşik sunucuları kaldırıldı
    // (Galaxy S9'da çalışmadığı iki sürümde de görüldü; bkz. wtfix_v40 göçü).

    private val EMBEDDED_BUILTIN_ALL: List<ServerProfile> =
        EMBEDDED_BUILTIN_V28 + EMBEDDED_BUILTIN_V31 + EMBEDDED_BUILTIN_V43

    fun embeddedBuiltinCount(): Int = EMBEDDED_BUILTIN_ALL.size

    fun ensureBuiltinProfiles(ctx: Context, list: MutableList<ServerProfile>) {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        var changed = false
        // v28 ilk açılışı (bir kez): eski sürümlerden kalan yerleşiklerden
        // v28 listesinde olmayanlar kaldırılır. Kullanıcının kendi
        // sunucuları ve iki hazır kayıt dokunulmaz.
        if (!prefs.getBoolean("seeded_builtin_v28", false)) {
            val validIds = EMBEDDED_BUILTIN_ALL.map { it.id }.toSet()
            val before = list.size
            list.removeAll { isBuiltin(it) && !isReadyRecord(it) && it.id !in validIds }
            if (list.size != before) changed = true
            prefs.edit().putBoolean("seeded_builtin_v28", true).apply()
        }
        // v40 (bir kez): WireTUN UDP metodu kaldırıldı. Telefondaki yerleşik
        // WireTUN kayıtları silinir; kullanıcının kendi WireTUN kayıtları
        // aynı alanlarla WireGuard 2 UDP'ye taşınır (bilgileri kaybolmaz).
        // Hazır kayıtlar ve diğer yerleşikler dokunulmaz.
        if (!prefs.getBoolean("wtfix_v40", false)) {
            val beforeWt = list.size
            list.removeAll { isBuiltin(it) && it.methodId == "wiretun" }
            if (list.size != beforeWt) changed = true
            for (i in list.indices) {
                val prof = list[i]
                if (prof.methodId == "wiretun" && !isBuiltin(prof) && !isReadyRecord(prof)) {
                    list[i] = prof.copy(methodId = "wireguard2", fields = prof.fields.toMutableMap())
                    changed = true
                }
            }
            prefs.edit().putBoolean("wtfix_v40", true).apply()
        }
        // v43 (bir kez): Teslim anında bilgisayarda gerçek trafikle yeniden
        // kanıtlanamayan yerleşikler gömülü listeden çıkarıldı. Telefondaki
        // eski yerleşik kayıtlardan yeni listede olmayanlar bir kez silinir;
        // çalışan yerleşikler, kullanıcının kendi sunucuları ve iki hazır
        // kayıt dokunulmaz.
        if (!prefs.getBoolean("builtins_v43_pruned", false)) {
            val validIds43 = EMBEDDED_BUILTIN_ALL.map { it.id }.toSet()
            val before43 = list.size
            list.removeAll { isBuiltin(it) && !isReadyRecord(it) && it.id !in validIds43 }
            if (list.size != before43) changed = true
            prefs.edit().putBoolean("builtins_v43_pruned", true).apply()
        }
        // Eksik gömülü yerleşikler her açılışta geri eklenir.
        for (bp in EMBEDDED_BUILTIN_ALL) {
            if (list.none { it.id == bp.id }) {
                list.add(ServerProfile(bp.id, bp.methodId, bp.name, bp.fields.toMutableMap(), bp.lastTest))
                changed = true
            }
        }
        if (changed) saveAll(ctx, list)
    }

    // ---------- Doğrulama ----------

    private val UUID_RE = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val WG_KEY_RE = Regex("^[A-Za-z0-9+/]{43}=$")
    private val REALITY_RE = Regex("^[A-Za-z0-9_-]{43}$")
    private val SHORTID_RE = Regex("^[0-9a-fA-F]{1,16}$")
    private val LOCAL_ADDR_RE = Regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}$")
    private val HEX64_RE = Regex("^[0-9a-fA-F]{64}$")

    private fun splitCommaList(v: String): List<String> =
        v.split(',').map { it.trim() }.filter { it.isNotEmpty() }

    private fun isIpv4(s: String): Boolean {
        val parts = s.split('.')
        return parts.size == 4 && parts.all { it.length in 1..3 && it.all { c -> c.isDigit() } && (it.toIntOrNull() ?: -1) in 0..255 }
    }

    private fun isIpv6(s: String): Boolean =
        s.contains(':') && s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }

    private fun isCidr(s: String): Boolean {
        val slash = s.lastIndexOf('/')
        if (slash <= 0) return false
        val ip = s.substring(0, slash)
        val prefix = s.substring(slash + 1).toIntOrNull() ?: return false
        return if (ip.contains(':')) isIpv6(ip) && prefix in 0..128 else isIpv4(ip) && prefix in 0..32
    }

    private fun isDnsEntry(s: String): Boolean =
        isIpv4(s) || isIpv6(s) || (s.contains('.') && s.all { it.isLetterOrDigit() || it == '.' || it == '-' })

    private fun normBoolParam(vararg vals: String?): String {
        for (v in vals) {
            val t = v?.trim()?.lowercase() ?: continue
            if (t.isEmpty()) continue
            return if (t == "1" || t == "true" || t == "yes") "true" else "false"
        }
        return ""
    }

    private fun insecureParam(params: Map<String, String>, def: String = "true"): String {
        val n = normBoolParam(params["allowInsecure"], params["insecure"], params["allowinsecure"])
        return n.ifEmpty { def }
    }

    fun validate(p: ServerProfile): List<String> {
        val m = methodById(p.methodId) ?: return listOf("Bilinmeyen metot: ${p.methodId}")
        val errs = mutableListOf<String>()
        if (p.methodId != "dnstt" && p.methodId != "paketsiz_dntt") {
            val serverRaw = p.get("server")
            val server = normalizeServerInput(serverRaw)
            if (server.isEmpty()) {
                errs += "Sunucu adresi boş olamaz"
            } else if (serverRaw.contains(' ')) {
                errs += "Sunucu adresinde boşluk olamaz: '$serverRaw'"
            }
            val portStr = p.get("port")
            val port = portStr.toIntOrNull()
            if (port == null) {
                errs += "Port sayı olmalı: '$portStr'"
            } else if (port !in 1..65535) {
                errs += "Port 1-65535 arasında olmalı: $port"
            }
        }
        if (p.methodId == "udp_custom" && p.get("user").isEmpty() && p.get("stls_password").isNotEmpty()) {
            errs += "Bu eski kayıt farklı biçimdedir; UDP Custom için kullanıcı adı ve şifreyi yeniden gir"
        }
        if (p.methodId == "dnstt" || p.methodId == "paketsiz_dntt") {
            // SSH alanları boş başlar; kullanıcı kendi bilgisini kendisi girer.
            // Bir kısmı doldurulduysa eksik kalanı Türkçe söyleyip kaydı/bağlantıyı engelle.
            val sshKeys = listOf(
                "ssh_host" to "SSH Host",
                "ssh_port" to "SSH Port",
                "ssh_username" to "Username (SSH kullanıcı adı)",
                "ssh_password" to "Password (SSH şifresi)"
            )
            if (sshKeys.any { p.get(it.first).isNotEmpty() }) {
                for ((key, label) in sshKeys) {
                    if (p.get(key).isEmpty()) errs += "$label boş olamaz (SSH alanlarının hepsini gir ya da hepsini boş bırak)"
                }
            }
            if (p.get("ssh_host").contains(' ')) errs += "SSH Host içinde boşluk olamaz: '${p.get("ssh_host")}'"
            if (p.get("ssh_username").contains(' ')) errs += "SSH kullanıcı adında boşluk olamaz: '${p.get("ssh_username")}'"
            val sshPortStr = p.get("ssh_port")
            if (sshPortStr.isNotEmpty()) {
                val sshPort = sshPortStr.toIntOrNull()
                if (sshPort == null) errs += "SSH Port sayı olmalı: '$sshPortStr'"
                else if (sshPort !in 1..65535) errs += "SSH Port 1-65535 arasında olmalı: $sshPort"
            }
            val localPortStr = p.get("ssh_local_port")
            if (localPortStr.isNotEmpty()) {
                val localPort = localPortStr.toIntOrNull()
                if (localPort == null) errs += "Local Port sayı olmalı: '$localPortStr'"
                else if (localPort !in 1..65535) errs += "Local Port 1-65535 arasında olmalı: $localPort"
            }
        }
        for (spec in m.fields) {
            val v = p.get(spec.key)
            if (spec.required && spec.type != FType.BOOL && v.isEmpty()) {
                errs += "${spec.label} boş olamaz"
                continue
            }
            if (v.isEmpty()) continue
            when (spec.key) {
                "uuid" -> if (!UUID_RE.matches(v)) errs += "UUID biçimi yanlış: 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' olmalı"
                "path" -> if (!v.startsWith("/")) errs += "Path '/' ile başlamalı: '$v'"
                "peer_public_key", "private_key", "preshared_key" ->
                    if (!WG_KEY_RE.matches(v)) errs += "${spec.label}: WireGuard anahtarı 44 karakter base64 olmalı (= ile biter)"
                "public_key" -> if (!REALITY_RE.matches(v)) errs += "Reality public key 43 karakter olmalı"
                "short_id" -> if (!SHORTID_RE.matches(v)) errs += "Short ID hex olmalı, en fazla 16 karakter: '$v'"
                "port_hopping" -> {
                    if (v == "true" && (p.methodId == "hysteria2" || p.methodId == "hysteria2_obfs")) {
                        val raw = p.get("port_range").replace(':', '-').trim()
                        if (raw.isNotEmpty()) {
                            val pp = raw.split("-").map { it.toIntOrNull() ?: -1 }
                            if (pp.size != 2 || pp.any { it !in 1..65535 } || pp[0] >= pp[1]) {
                                errs += "Port aralığı bozuk: '$raw' (1-65535 arası, küçükten büyüğe olmalı)"
                            }
                        }
                    }
                }
                "port_range" -> {
                    if (!Regex("^\\d{1,5}(-\\d{1,5})?$").matches(v)) {
                        errs += "Port aralığı '6000-9500' biçiminde olmalı (tek port için Port alanını kullanın): '$v'"
                    } else {
                        val pp = v.split("-").map { it.toIntOrNull() ?: -1 }
                        if (pp.any { it !in 1..65535 } || (pp.size == 2 && pp[0] > pp[1])) errs += "Port aralığı 1-65535 arasında ve küçükten büyüğe olmalı: '$v'"
                    }
                }
                "pubkey" -> if (!HEX64_RE.matches(v)) errs += "Public key 64 hex karakter olmalı"
                "domain" -> if (v.contains(' ') || v.startsWith(".") || v.endsWith(".")) errs += "Tünel domaini biçimi yanlış: '$v'"
                "resolver" -> {
                    val rt = p.get("resolver_type", "udp")
                    if ((rt == "udp" || rt == "dot") && !v.contains(':')) errs += "Çözücü 'host:port' biçiminde olmalı (örn. 8.8.8.8:53)"
                    if (rt == "doh" && !(v.startsWith("https://") || v.startsWith("http://"))) errs += "DoH çözücüsü https:// ile başlamalı"
                }
                "local_address" -> {
                    val bad = splitCommaList(v).filter { !isCidr(it) }
                    if (bad.isNotEmpty()) errs += "Arayüz adresi 'a.b.c.d/24' biçiminde olmalı (virgülle birden çok adres, IPv6 adresi de olur): hatalı: " + bad.joinToString(", ")
                }
                "dns" -> {
                    val bad = splitCommaList(v).filter { !isDnsEntry(it) }
                    if (bad.isNotEmpty()) errs += "DNS sunucusu IP veya adres olmalı (örn. 1.1.1.1, virgülle birden çok): hatalı: " + bad.joinToString(", ")
                }
                "allowed_ips" -> {
                    val bad = splitCommaList(v).filter { !isCidr(it) && !isIpv4(it) && !isIpv6(it) }
                    if (bad.isNotEmpty()) errs += "AllowedIPs 'a.b.c.d/0' biçiminde olmalı (virgülle birden çok): hatalı: " + bad.joinToString(", ")
                }
                "persistent_keepalive" -> {
                    val n = v.toIntOrNull()
                    if (n == null || n !in 0..65535) errs += "PersistentKeepalive saniye olmalı (örn. 25): '$v'"
                }
                "reserved" -> {
                    val pp = splitCommaList(v)
                    val nums = pp.map { it.toIntOrNull() }
                    if (pp.size != 3 || nums.any { it == null || it !in 0..255 }) errs += "Reserved üç sayı olmalı (0-255 arası, virgülle): '$v' (örn. 255,156,187)"
                }
                "ss_method" -> if (v !in SS_METHODS) errs += "Desteklenmeyen Shadowsocks metodu: '$v' (desteklenenler: " + SS_METHODS.joinToString(", ") + ")"
                "security" -> if (v !in VMESS_SECURITY) errs += "Desteklenmeyen VMess güvenliği: '$v'"
                "ss_password" -> {
                    val meth = p.get("ss_method", "2022-blake3-aes-128-gcm")
                    if (meth.startsWith("2022")) {
                        val need = if (meth.contains("256")) 32 else 16
                        val decoded = decodeBase64Loose(v)
                        if (decoded == null) {
                            errs += "2022 şifresi base64 olmalı"
                        } else if (decoded.size != need) {
                            errs += "2022 şifresi bu metot için $need baytlık anahtar olmalı (base64 uzunluğu yanlış)"
                        }
                    }
                }
            }
        }
        return errs
    }

    private fun decodeBase64Loose(s: String): ByteArray? {
        // SIP002/VMess linklerinde base64url ve padding'siz bicim yaygindir;
        // URL-safe alfabe standart alfabeye cevrilir, eksik padding tamamlanir.
        var t = s.filter { !it.isWhitespace() }.replace("-", "+").replace("_", "/")
        val rem = t.length % 4
        if (rem == 1) return null
        if (rem != 0) t += "=".repeat(4 - rem)
        return try { Base64.decode(t, Base64.DEFAULT) } catch (_: Exception) { null }
    }

    // Yalnizca %XX cozer; '+' karakterini bosluga cevirmez. Base64 anahtarlarda
    // '+' gercek karakter oldugu icin WireGuard linklerinde URLDecoder yerine bu kullanilir.
    private fun pctDec(s: String): String {
        return try { android.net.Uri.decode(s) } catch (_: Exception) { s }
    }

    // ---------- sing-box istemci ayarı üretimi ----------

    fun buildConfig(p: ServerProfile, socksPort: Int): String {
        fun g(k: String, def: String = "") = p.get(k, def)
        fun gb(k: String, def: Boolean) = p.gb(k, def)
        val server = normalizeServerInput(g("server"))
        val port = g("port").toIntOrNull() ?: 0

        fun tlsBlock(): JSONObject {
            val t = JSONObject().put("enabled", true)
                .put("insecure", gb("insecure", true))
            val sni = g("sni")
            if (sni.isNotEmpty()) t.put("server_name", sni)
            return t
        }
        fun wsTransport(pathKey: String, defPath: String): JSONObject {
            val tr = JSONObject().put("type", "ws").put("path", g(pathKey, defPath))
            val host = g("host")
            if (host.isNotEmpty()) tr.put("headers", JSONObject().put("Host", host))
            return tr
        }
        fun baseOut(type: String): JSONObject =
            JSONObject().put("type", type).put("tag", "out")
                .put("server", server).put("server_port", port)

        val outs = JSONArray()
        var endpoint: JSONObject? = null
        var finalTag = "out"

        when (p.methodId) {
            "hysteria2", "hysteria2_obfs" -> {
                val o = baseOut("hysteria2")
                val storedRange = if (isRealPortHopping(p)) hy2StoredRange(p) else null
                if (storedRange != null) {
                    // Yalnızca linkten (mport) gelen gerçek aralık varsa atlama yapılır;
                    // aralık yoksa yukarıdaki tek server_port aynen kalır.
                    o.remove("server_port")
                    o.put("server_ports", JSONArray().put(storedRange))
                    o.put("hop_interval", HY2_HOP_INTERVAL_SEC.toString() + "s")
                }
                if (g("password").isNotEmpty()) o.put("password", g("password"))
                o.put("up_mbps", 50).put("down_mbps", 50)
                if (p.methodId == "hysteria2_obfs") {
                    o.put("obfs", JSONObject().put("type", "salamander").put("password", g("obfs_password")))
                }
                val t = tlsBlock(); t.put("alpn", JSONArray().put("h3")); o.put("tls", t)
                outs.put(o)
            }
            "hysteria1" -> {
                val o = baseOut("hysteria")
                o.put("auth_str", g("password"))
                o.put("up_mbps", 50).put("down_mbps", 50)
                o.put("tls", tlsBlock())
                outs.put(o)
            }
            "bhttp_v2" -> {
                val o = baseOut("http")
                if (g("username").isNotEmpty()) o.put("username", g("username"))
                if (g("password").isNotEmpty()) o.put("password", g("password"))
                o.put("tls", tlsBlock())
                outs.put(o)
            }
            "udp_custom" -> {
                // UDP Custom sing-box ile çalışmaz; yerleşik udp-custom-client
                // SOCKS istemcisi kullanılır (MinaVpnService / testProfile).
                throw IllegalStateException("UDP Custom yerleşik istemciyle çalışır; sing-box ayarı kullanılmaz")
            }
            "zivpn" -> {
                // ZIVPN de sing-box ile çalışmaz; yerleşik zivpn-client SOCKS
                // istemcisi kullanılır (MinaVpnService / testProfile).
                throw IllegalStateException("ZIVPN yerleşik istemciyle çalışır; sing-box ayarı kullanılmaz")
            }
            "dnstt", "paketsiz_dntt" -> {
                // DNSTT ve Paketsiz Deneysel de sing-box ile çalışmaz; aynı yerleşik dnstt-client kullanılır
                // (MinaVpnService / testProfile, buildDnsttArgs).
                throw IllegalStateException("DNSTT yerleşik istemciyle çalışır; sing-box ayarı kullanılmaz")
            }
            "zivpn_udp", "wireguard2" -> {
                finalTag = when (p.methodId) { "zivpn_udp" -> "wg-out"; else -> "wg2-out" }
                val localDef = when (p.methodId) { "zivpn_udp" -> "10.9.0.2/24"; else -> "10.10.0.2/24" }
                val peer = JSONObject().put("address", server).put("port", port)
                    .put("public_key", g("peer_public_key"))
                val allowedArr = JSONArray()
                val allowedList = splitCommaList(g("allowed_ips"))
                (if (allowedList.isEmpty()) listOf("0.0.0.0/0", "::/0") else allowedList).forEach { allowedArr.put(it) }
                peer.put("allowed_ips", allowedArr)
                if (g("preshared_key").isNotEmpty()) peer.put("pre_shared_key", g("preshared_key"))
                val keepAlive = g("persistent_keepalive").toIntOrNull()
                if (keepAlive != null && keepAlive > 0) peer.put("persistent_keepalive_interval", keepAlive)
                // v39: Bazı WireGuard sunucuları (özellikle kamu WARP
                // listelerindeki kayıtlar) el sıkışmasında reserved baytlarını
                // ister; kaynak linkteki reserved alana yazılır, yoksa yazılmaz.
                val reservedList = splitCommaList(g("reserved"))
                val reservedNums = reservedList.mapNotNull { it.toIntOrNull() }
                if (reservedList.size == 3 && reservedNums.size == 3 && reservedNums.all { it in 0..255 }) {
                    val resArr = JSONArray()
                    reservedNums.forEach { resArr.put(it) }
                    peer.put("reserved", resArr)
                }
                // DNS alani sing-box wireguard endpoint'ine yazilmaz (bilinmeyen alan);
                // telefonda TUN ara yuzunde MinaVpnService tarafindan kullanilir.
                val addrArr = JSONArray()
                val addrList = splitCommaList(g("local_address", localDef))
                (if (addrList.isEmpty()) listOf(localDef) else addrList).forEach { addrArr.put(it) }
                endpoint = JSONObject().put("type", "wireguard").put("tag", finalTag)
                    .put("address", addrArr)
                    .put("peers", JSONArray().put(peer))
                    .put("private_key", g("private_key"))
            }
            "udp_tuic" -> {
                val o = baseOut("tuic")
                o.put("uuid", g("uuid"))
                if (g("password").isNotEmpty()) o.put("password", g("password"))
                o.put("congestion_control", "bbr")
                val t = tlsBlock(); t.put("alpn", JSONArray().put("h3")); o.put("tls", t)
                outs.put(o)
            }
            "vless_tcp" -> {
                val o = baseOut("vless").put("uuid", g("uuid"))
                if (gb("tls", true)) o.put("tls", tlsBlock())
                outs.put(o)
            }
            "vless_ws" -> {
                val o = baseOut("vless").put("uuid", g("uuid"))
                o.put("transport", wsTransport("path", "/ws"))
                if (gb("tls", false)) o.put("tls", tlsBlock())
                outs.put(o)
            }
            "vless_grpc" -> {
                val o = baseOut("vless").put("uuid", g("uuid"))
                if (gb("tls", true)) {
                    val t = tlsBlock(); t.put("alpn", JSONArray().put("h2")); o.put("tls", t)
                }
                o.put("transport", JSONObject().put("type", "grpc").put("service_name", g("service_name", "MinaGRPC")))
                outs.put(o)
            }
            "vless_httpupgrade" -> {
                val o = baseOut("vless").put("uuid", g("uuid"))
                if (gb("tls", true)) o.put("tls", tlsBlock())
                val tr = JSONObject().put("type", "httpupgrade").put("path", g("path", "/hu"))
                val host = g("host")
                if (host.isNotEmpty()) tr.put("headers", JSONObject().put("Host", host))
                o.put("transport", tr)
                outs.put(o)
            }
            "vless_reality" -> {
                val o = baseOut("vless").put("uuid", g("uuid"))
                val t = JSONObject().put("enabled", true)
                    .put("server_name", g("sni", "www.microsoft.com"))
                    .put("utls", JSONObject().put("enabled", true).put("fingerprint", "chrome"))
                    .put("reality", JSONObject().put("enabled", true)
                        .put("public_key", g("public_key")).put("short_id", g("short_id")))
                o.put("tls", t)
                outs.put(o)
            }
            "vmess", "vmess_ws" -> {
                val o = baseOut("vmess").put("uuid", g("uuid"))
                    .put("security", g("security", "auto"))
                if (p.methodId == "vmess_ws") {
                    o.put("transport", wsTransport("path", "/vmws"))
                    if (gb("tls", true)) o.put("tls", tlsBlock())
                }
                outs.put(o)
            }
            "trojan", "trojan_ws" -> {
                val o = baseOut("trojan").put("password", g("password"))
                o.put("tls", tlsBlock())
                if (p.methodId == "trojan_ws") o.put("transport", wsTransport("path", "/tjws"))
                outs.put(o)
            }
            "shadowsocks" -> {
                val o = baseOut("shadowsocks")
                    .put("method", g("ss_method", "2022-blake3-aes-128-gcm"))
                    .put("password", g("ss_password"))
                outs.put(o)
            }
            "anytls" -> {
                val o = baseOut("anytls").put("password", g("password"))
                o.put("tls", tlsBlock())
                outs.put(o)
            }
            "socks5" -> {
                val o = baseOut("socks").put("version", "5")
                if (g("username").isNotEmpty()) o.put("username", g("username"))
                if (g("password").isNotEmpty()) o.put("password", g("password"))
                outs.put(o)
            }
            "http_proxy" -> {
                val o = baseOut("http")
                if (g("username").isNotEmpty()) o.put("username", g("username"))
                if (g("password").isNotEmpty()) o.put("password", g("password"))
                outs.put(o)
            }
            "ssh" -> {
                val o = baseOut("ssh").put("user", g("user")).put("password", g("password"))
                outs.put(o)
            }
            else -> throw IllegalArgumentException("Bilinmeyen metot: ${p.methodId}")
        }

        val cfg = JSONObject()
        cfg.put("log", JSONObject().put("level", "warn").put("timestamp", true))
        cfg.put("inbounds", JSONArray().put(
            JSONObject().put("type", "socks").put("tag", "socks-in")
                .put("listen", "127.0.0.1").put("listen_port", socksPort)
        ))
        if (endpoint != null) cfg.put("endpoints", JSONArray().put(endpoint))
        if (outs.length() > 0) cfg.put("outbounds", outs)
        // v23: DNS hijack. TUN'dan gelen UDP/53 sorguları tun2socks üzerinden
        // SOCKS'e ulaşır; hijack-dns bunları alır ve final çıkış üzerinden
        // TCP DNS (1.1.1.1) ile çözer. Sunucu UDP DNS vermese bile isim
        // çözümleme çalışır ("bağlandı ama internet yok" kök nedeni buydu).
        cfg.put("dns", JSONObject()
            .put("servers", JSONArray().put(JSONObject()
                .put("type", "tcp").put("tag", "tcpdns-out")
                .put("server", "1.1.1.1").put("detour", finalTag)))
            .put("final", "tcpdns-out"))
        val rules = JSONArray()
        rules.put(JSONObject().put("port", 53).put("action", "hijack-dns"))
        if (endpoint != null) {
            rules.put(JSONObject().put("inbound", "socks-in").put("outbound", finalTag))
        }
        val route = JSONObject().put("final", finalTag).put("rules", rules)
        cfg.put("route", route)
        return cfg.toString(2)
    }


    // ZIVPN UDP yerleşik istemci ayarı (Hysteria2 tabanlı ZIVPN protokolü).
    // Bilgisayar kanıtı: yerel zivpn sunucusu ve hazır hesabın gerçek sunucusu
    // (port 5667) ile SOCKS üzerinden generate_204 = 204 alındı.
    fun buildZivpnConfig(p: ServerProfile, socksPort: Int): String {
        val server = normalizeServerInput(p.get("server")) + ":" + p.get("port")
        val sni = p.get("sni").ifEmpty { "zivpn" }
        val cfg = JSONObject()
        cfg.put("server", server)
        cfg.put("auth", p.get("password"))
        cfg.put("tls", JSONObject().put("insecure", p.gb("insecure", true)).put("sni", sni))
        cfg.put("socks5", JSONObject().put("listen", "127.0.0.1:$socksPort"))
        cfg.put("obfs", JSONObject()
            .put("type", "salamander")
            .put("salamander", JSONObject().put("password", "hu``hqb`c")))
        return cfg.toString(2)
    }

    // DNSTT yerleşik istemci argümanları (OutlineFoundation dnstt-client).
    // Bilgisayar kanıtı: yerel dnstt-server -> yerel SOCKS5 zinciriyle
    // generate_204 = 204 ve example.com = 200 alındı.
    fun buildDnsttArgs(p: ServerProfile, socksPort: Int): Array<String> {
        val flag = when (p.get("resolver_type", "udp")) {
            "doh" -> "-doh"
            "dot" -> "-dot"
            else -> "-udp"
        }
        return arrayOf(flag, p.get("resolver"), "-pubkey", p.get("pubkey"), p.get("domain"), "127.0.0.1:$socksPort")
    }

    data class DnsttExitDetect(val kind: String, val detail: String, val attempts: Int)

    // v48: DNSTT tünel ucunun türünü yalnizca gercek kanitla ayirir.
    // Kanitlar: (1) SSH banner'i ("SSH-" ile baslayan veri, parca parca
    // gelse bile), (2) SOCKS selamina 5xx cevabi, (3) iki ayri denemede
    // SOCKS selami sonrasi kapanma (sshd bilinen protokolu reddedince
    // baglantiyi kapatir). Zaman asimi TEK BASINA kanit sayilmaz:
    // v47'deki tek 8 sn'lik yoklama yavas mobil oturumda banner'i
    // kacirip yanlis SOCKS varsayimi yapiyordu. Sure dolarsa UNKNOWN
    // doner; cagiran kopru kurmadan siniflandirilmis hatayla durur.
    // onProgress istisnasi (or. KES/oturum kontrolu) yutulmadan yukari
    // firlar.
    fun dnsttDetectExit(port: Int, deadlineMs: Long = 60000, onProgress: (String) -> Unit = {}): DnsttExitDetect {
        val endNs = System.nanoTime() + deadlineMs * 1_000_000L
        var attempt = 0
        var bannerTimeouts = 0
        var greetingTimeouts = 0
        var greetingResets = 0
        var resets = 0
        var eofs = 0
        var connectFails = 0
        var last = "yok"
        fun remainingMs(): Long = ((endNs - System.nanoTime()) / 1_000_000L).coerceAtLeast(0L)
        fun isSshPrefix(b: ByteArray): Boolean {
            if (b.isEmpty() || b.size > 4) return false
            val t = String(b, Charsets.US_ASCII)
            return "SSH-".startsWith(t)
        }
        fun readUpTo(s: Socket, need: Int): Pair<ByteArray, String> {
            val buf = ByteArray(need)
            var got = 0
            while (got < need) {
                try {
                    val n = s.getInputStream().read(buf, got, need - got)
                    if (n < 0) return buf.copyOf(got) to "EOF"
                    if (n == 0) continue
                    got += n
                } catch (e: SocketTimeoutException) {
                    return buf.copyOf(got) to "TIMEOUT"
                } catch (_: Exception) {
                    return buf.copyOf(got) to "RESET"
                }
            }
            return buf to "DATA"
        }
        while (remainingMs() > 1500L) {
            attempt++
            onProgress("dnstt tunel ucu yoklamasi deneme $attempt basladi")
            var decided: DnsttExitDetect? = null
            var attemptLast = "yok"
            var sock: Socket? = null
            try {
                val s = Socket()
                sock = s
                s.connect(InetSocketAddress("127.0.0.1", port), minOf(3000L, remainingMs()).toInt().coerceAtLeast(500))
                // Faz A: banner bekle (her denemede uzun pay).
                s.soTimeout = minOf(12000L, remainingMs()).toInt().coerceAtLeast(1000)
                val (banner, outA) = readUpTo(s, 4)
                if (isSshPrefix(banner) && (outA == "DATA" || banner.size >= 4)) {
                    decided = DnsttExitDetect("SSH", "attempts=$attempt banner=1", attempt)
                } else if (outA == "TIMEOUT" && isSshPrefix(banner)) {
                    decided = DnsttExitDetect("SSH", "attempts=$attempt bannerParca=1", attempt)
                } else if (outA == "DATA") {
                    attemptLast = "fazA-other-bytes"
                } else if (outA == "TIMEOUT") {
                    bannerTimeouts++
                    onProgress("dnstt tunel ucu deneme $attempt: banner gelmedi, SOCKS selami gonderiliyor")
                    var greetingResetThis = false
                    try {
                        s.getOutputStream().write(byteArrayOf(5, 1, 0))
                        s.getOutputStream().flush()
                    } catch (_: Exception) {
                        greetingResetThis = true
                        attemptLast = "greeting-write-reset"
                    }
                    if (!greetingResetThis && decided == null) {
                        s.soTimeout = minOf(12000L, remainingMs()).toInt().coerceAtLeast(1000)
                        val (rep, outB) = readUpTo(s, 2)
                        when {
                            outB == "DATA" && rep.isNotEmpty() && (rep[0].toInt() and 0xff) == 5 ->
                                decided = DnsttExitDetect("SOCKS", "attempts=$attempt socksReply=1", attempt)
                            outB == "DATA" && isSshPrefix(rep) ->
                                decided = DnsttExitDetect("SSH", "attempts=$attempt bannerS=1", attempt)
                            outB == "DATA" -> attemptLast = "greeting-other"
                            outB == "TIMEOUT" -> { greetingTimeouts++; attemptLast = "banner+greeting-timeout" }
                            else -> { greetingResetThis = true; attemptLast = "greeting-after-$outB" }
                        }
                    }
                    if (greetingResetThis) {
                        greetingResets++
                        if (greetingResets >= 2) {
                            decided = DnsttExitDetect("SSH", "attempts=$attempt greetingResets=$greetingResets", attempt)
                        }
                    }
                } else if (outA == "EOF") {
                    eofs++; attemptLast = "fazA-eof"
                } else {
                    resets++; attemptLast = "fazA-reset"
                }
            } catch (e: InterruptedException) {
                throw e
            } catch (_: Exception) {
                connectFails++
                attemptLast = "connect-fail"
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
            if (decided != null) return decided
            last = attemptLast
            onProgress("dnstt tunel ucu deneme $attempt sonucu belirsiz($attemptLast), yeniden yoklanacak")
            if (remainingMs() <= 1500L) break
            try { Thread.sleep(600) } catch (e: InterruptedException) { throw e }
        }
        val detail = "attempts=$attempt bannerTimeouts=$bannerTimeouts greetingTimeouts=$greetingTimeouts greetingResets=$greetingResets resets=$resets eofs=$eofs connectFails=$connectFails last=$last"
        return DnsttExitDetect("UNKNOWN", detail, attempt)
    }

    // Eski tek-yoklama imzasi (geriye uyum): artik kanitli algilamanin
    // kisa-deadline'li kisayoludur; zaman asimi SSH sayilmaz.
    fun dnsttExitLooksLikeSsh(port: Int, timeoutMs: Int = 8000): Boolean =
        dnsttDetectExit(port, timeoutMs.toLong()).kind == "SSH"

    // v47: DNSTT hata sınıflandırması. Kanıt: son prob aşama detayı +
    // çekirdek (dnstt.log) ve köprü (dnstt-ssh.log) kuyrukları.
    fun dnsttFailureReason(useChain: Boolean, probeDetail: String, coreTail: List<String>, bridgeTail: List<String>): String {
        val bridge = bridgeTail.joinToString("\n").lowercase()
        // NOT: kopru gunlugunun basindaki packages.xml WARN satiri da
        // "permission denied" icerir; kimlik hatasi yalnizca SSH el
        // sikisma baglaminda sayilir.
        val authBridge = ("unable to authenticate" in bridge) || ("authentication failed" in bridge) ||
            ("permission denied" in bridge && "handshake" in bridge)
        if (useChain && authBridge) {
            return "SSH köprüsü kimlik doğrulamada reddedildi: SSH kullanıcı adı veya şifresi yanlış olabilir (hesap süresi de dolmuş olabilir). Bilgileri kontrol edip tekrar dene."
        }
        if (useChain && "expected socks version" in bridge) {
            return "SSH köprüsü tünel ucundan SOCKS cevabı bekledi ama SSH banner'ı geldi. Günlük görüntülerini temizlemeden gönderirsen köprü şekli düzeltilir."
        }
        if (useChain && "connection refused" in bridge) {
            return "SSH köprüsü bağlantı reddi aldı: SSH adresi/portu yanlış olabilir ya da sunucu kapalı olabilir. SSH host ve portunu kontrol et."
        }
        if (useChain && ("i/o timeout" in bridge || "deadline exceeded" in bridge)) {
            return "SSH köprüsü DNSTT üzerinden SSH sunucusuna zamanında ulaşamadı: çözücü/domain cevap vermiyor ya da sunucu çok yavaş olabilir."
        }
        if (probeDetail.contains("stage=exit-detect")) {
            return "DNSTT tünel ucu zamanında hiç cevap vermedi (detay: $probeDetail). Çözücü adresi/türü, tünel domain kaydı (Name Server) ya da Pub Key yanlış olabilir; sunucu kapalı ya da çok yavaş da olabilir. Bilgileri kontrol edip tekrar dene, olmazsa Günlük'ü temizlemeden gönder."
        }
        if (useChain && ("connection reset by peer" in bridge || "handshake failed" in bridge)) {
            return "SSH köprüsü el sıkışmasında bağlantıyı kaybetti: tünel ucu beklenen şekilde konuşmuyor olabilir ya da oturum kopuyor olabilir. Günlük'ü temizlemeden gönderirsen köprü ve istemci satırlarından netleşir."
        }
        val m = Regex("stage=socks-greeting rep=(\\d+)/(\\d+)").find(probeDetail)
        if (m != null && m.groupValues[1] != "5") {
            val first = m.groupValues[1].toIntOrNull() ?: -1
            return if (first == 83) {
                "DNSTT istemcisi SOCKS cevabı vermedi; tünel ucundan SSH banner'ı geldi (ilk bayt 'S'). Bu hesap SSH zinciri istiyor: kaydı düzenleyip SSH Host/Port/Kullanıcı/Şifre alanlarını eksiksiz doldur. SSH'siz DNSTT bu hesapta çalışmaz."
            } else {
                "DNSTT istemcisi SOCKS selamına beklenen cevabı vermedi (detay: $probeDetail). Tünel ucu farklı konuşuyor olabilir; Günlük görüntüsünü temizlemeden gönder."
            }
        }
        val timedOut = probeDetail.contains("SocketTimeoutException") || probeDetail.contains("timed out")
        if (probeDetail.contains("stage=socks-greeting") && timedOut) {
            val anyStream = coreTail.any { it.contains("begin stream") }
            return if (!anyStream) {
                "DNSTT oturumu hiç kurulamadı: çözücü adresi/türü cevap vermiyor, tünel domaininin (Name Server) kaydı yanlış/yok ya da Pub Key yanlış olabilir. Çözücü ve domain bilgilerini kontrol et."
            } else {
                "DNSTT oturumu kuruldu ama tünel ucu zamanında cevap vermedi; bağlantı yavaş ya da sunucu meşgul olabilir, tekrar dene."
            }
        }
        if (probeDetail.contains("stage=socks-connect")) {
            return "DNSTT tüneli açıldı ama çıkış SOCKS bağlantıyı kabul etmedi (detay: $probeDetail). Sunucu tarafında çıkış kapalı olabilir ya da hesap süresi dolmuş olabilir."
        }
        if (probeDetail.contains("bos cevap")) {
            return "Tünel ucu bağlantıyı hemen kapattı (detay: $probeDetail). Sunucu çıkışı ölü olabilir ya da hesap süresi dolmuş olabilir."
        }
        if (probeDetail.contains("stage=http-reply")) {
            return "DNSTT üzerinden SOCKS açıldı ama internet çıkışı cevap vermedi (detay: $probeDetail). Sunucu çıkışı yavaş ya da ölü olabilir, tekrar dene."
        }
        if (useChain) {
            return "SSH zincirli DNSTT bağlantısı kurulamadı (son prob: $probeDetail). Köprü ve istemci Günlük'ünü temizlemeden gönderirsen sebep netleşir."
        }
        return "DNSTT bağlantısı kurulamadı (son prob: $probeDetail). Günlük görüntülerini temizlemeden gönderirsen sebep netleşir."
    }

    // v45: DNSTT + SSH zinciri. SSH alanlari tam doluysa zincir vardir;
    // hepsi bossa eski DNSTT-only yol aynen calisir. Hicbir hazir bilgi
    // gomulu degildir; degerler yalnizca kullanicinin telefonda girdigi
    // kayittan okunur.
    fun hasDnsttSshChain(p: ServerProfile): Boolean =
        (p.methodId == "dnstt" || p.methodId == "paketsiz_dntt") &&
            p.get("ssh_host").isNotEmpty() && p.get("ssh_port").isNotEmpty() &&
            p.get("ssh_username").isNotEmpty() && p.get("ssh_password").isNotEmpty()

    fun dnsttSshLocalPort(p: ServerProfile): Int =
        p.get("ssh_local_port").toIntOrNull()?.takeIf { it in 1..65535 } ?: 1080

    // v47: zincir iki tünel ucu türünü de destekler. useSocksDetour=true:
    // tünel ucunda SOCKS5 çıkışı var, SSH oradan dolanılır (detour).
    // useSocksDetour=false: tünel ucu doğrudan sshd (SlowDNS SSH hesapları);
    // ssh-out DNSTT istemci portuna ham TCP ile bağlanır, SOCKS selamı atılmaz.
    fun buildDnsttSshChainConfig(p: ServerProfile, dnsttSocksPort: Int, finalSocksPort: Int, useSocksDetour: Boolean = true): String {
        val cfg = JSONObject()
        cfg.put("log", JSONObject().put("level", "warn").put("timestamp", true))
        cfg.put("inbounds", JSONArray().put(
            JSONObject().put("type", "socks").put("tag", "socks-in")
                .put("listen", "127.0.0.1").put("listen_port", finalSocksPort)
        ))
        val outs = JSONArray()
        val sshOut = JSONObject().put("type", "ssh").put("tag", "ssh-out")
            .put("user", p.get("ssh_username"))
            .put("password", p.get("ssh_password"))
        if (useSocksDetour) {
            outs.put(
                JSONObject().put("type", "socks").put("tag", "dnstt-socks").put("version", "5")
                    .put("server", "127.0.0.1").put("server_port", dnsttSocksPort)
            )
            sshOut.put("server", normalizeServerInput(p.get("ssh_host")))
                .put("server_port", p.get("ssh_port").toIntOrNull() ?: 443)
                .put("detour", "dnstt-socks")
        } else {
            sshOut.put("server", "127.0.0.1").put("server_port", dnsttSocksPort)
        }
        outs.put(sshOut)
        cfg.put("outbounds", outs)
        cfg.put("dns", JSONObject()
            .put("servers", JSONArray().put(JSONObject()
                .put("type", "tcp").put("tag", "tcpdns-out")
                .put("server", "1.1.1.1").put("detour", "ssh-out")))
            .put("final", "tcpdns-out"))
        val rules = JSONArray()
        rules.put(JSONObject().put("port", 53).put("action", "hijack-dns"))
        rules.put(JSONObject().put("inbound", "socks-in").put("outbound", "ssh-out"))
        cfg.put("route", JSONObject().put("final", "ssh-out").put("rules", rules))
        return cfg.toString(2)
    }

    // ---------- Bağlantı linki içe aktarma ----------

    private fun dec(s: String): String = try { URLDecoder.decode(s, "UTF-8") } catch (_: Exception) { s }

    private fun splitHostPort(s: String): Pair<String, String> {
        if (s.startsWith("[")) {
            val end = s.indexOf(']')
            if (end > 0) {
                val rest = s.substring(end + 1)
                return s.substring(1, end) to rest.removePrefix(":")
            }
        }
        val i = s.lastIndexOf(':')
        return if (i < 0) s to "" else s.substring(0, i) to s.substring(i + 1)
    }

    private fun parseQuery(q: String): Map<String, String> {
        val m = mutableMapOf<String, String>()
        if (q.isEmpty()) return m
        for (part in q.split('&')) {
            if (part.isEmpty()) continue
            val i = part.indexOf('=')
            if (i >= 0) m[dec(part.substring(0, i))] = dec(part.substring(i + 1))
            else m[dec(part)] = ""
        }
        return m
    }

    private fun withDefaults(methodId: String, name: String, fields: Map<String, String>): ServerProfile {
        val f = mutableMapOf<String, String>()
        methodById(methodId)?.fields?.forEach { spec ->
            if (spec.type == FType.BOOL || spec.type == FType.CHOICE) f[spec.key] = spec.def
        }
        f.putAll(fields)
        return ServerProfile(UUID.randomUUID().toString(), methodId, name, f)
    }

    fun parseLink(rawInput: String, preferredMethodId: String = ""): ServerProfile {
        val text = rawInput.trim()
        if (text.isEmpty()) throw IllegalArgumentException("Bağlantı metni boş")
        // WireGuard .conf metni ([Interface]/[Peer]) link degildir; once onu ayristir.
        // Hangi ekrandan yapistirilirsa yapistirilsin sema/format belirler; ekran yalnizca
        // WireGuard'da esdeger metotlar (zivpn_udp / wireguard2) arasinda tercih yapar.
        val lower = text.lowercase()
        if (lower.contains("[interface]") || (lower.contains("privatekey") && lower.contains("endpoint") && text.contains("="))) {
            return parseWireGuardConf(text, preferredMethodId)
        }
        val link = text.split(Regex("\\s+")).firstOrNull { it.contains("://") }
            ?: throw IllegalArgumentException("Bağlantı bulunamadı. vless://, vmess://, trojan://, ss://, hysteria2://, hysteria://, tuic://, anytls://, socks5://, http://, https://, ssh://, wireguard://, zivpn:// linki ya da [Interface]/[Peer] WireGuard ayarı yapıştırın. UDP Custom ve DNSTT metotlarının linki yoktur; onlar için Sunucu ekle formunu kullanın.")
        val scheme = link.substringBefore("://").lowercase()
        return when (scheme) {
            "vless" -> parseVless(link)
            "vmess" -> parseVmess(link)
            "trojan" -> parseTrojan(link)
            "ss" -> parseSs(link)
            "hysteria2", "hy2" -> parseHysteria2(link)
            "hysteria" -> parseHysteria1(link)
            "tuic" -> parseTuic(link)
            "anytls" -> parseAnytls(link)
            "wireguard", "wg" -> parseWireGuardUri(link, preferredMethodId)
            "socks5", "socks" -> parseSocksLink(link)
            "http" -> parseHttpProxyLink(link, false)
            "https" -> parseHttpProxyLink(link, true)
            "ssh" -> parseSshLink(link)
            "zivpn" -> parseZivpnLink(link)
            else -> throw IllegalArgumentException("Bilinmeyen bağlantı türü: $scheme:// Desteklenenler: vless, vmess, trojan, ss, hysteria2, hysteria, tuic, anytls, socks5, http, https, ssh, wireguard, zivpn ve WireGuard .conf ayarı. Tanınmayan biçim yanlış metoda uydurulmadı; linkin tam ve doğru kopyalandığını kontrol edin.")
        }
    }

    private fun linkParts(link: String): Triple<String, Map<String, String>, String> {
        val frag = dec(link.substringAfter("#", ""))
        val noFrag = link.substringBefore("#")
        val noScheme = noFrag.substringAfter("://")
        val qIdx = noScheme.indexOf('?')
        val main = if (qIdx >= 0) noScheme.substring(0, qIdx) else noScheme
        val query = if (qIdx >= 0) noScheme.substring(qIdx + 1) else ""
        return Triple(main, parseQuery(query), frag)
    }

    private fun parseVless(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        if (at <= 0) throw IllegalArgumentException("VLESS bağlantısı bozuk: '@' işareti bulunamadı")
        val uuid = dec(main.substring(0, at))
        val (host, port) = splitHostPort(main.substring(at + 1))
        val type = (params["type"] ?: "tcp").lowercase()
        val security = (params["security"] ?: "none").lowercase()
        if (type !in listOf("tcp", "ws", "grpc", "httpupgrade")) throw IllegalArgumentException("Desteklenmeyen VLESS taşıması: '$type' (desteklenenler: tcp, ws, grpc, httpupgrade)")
        if (security == "reality" && type != "tcp") throw IllegalArgumentException("Reality yalnızca TCP ile desteklenir; bu linkte taşıma '$type'. Reality'li TCP linki yapıştırın.")
        val methodId = when {
            security == "reality" -> "vless_reality"
            type == "ws" -> "vless_ws"
            type == "grpc" -> "vless_grpc"
            type == "httpupgrade" -> "vless_httpupgrade"
            else -> "vless_tcp"
        }
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["uuid"] = uuid
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        when (methodId) {
            "vless_reality" -> {
                f["public_key"] = params["pbk"] ?: ""
                f["short_id"] = params["sid"] ?: ""
                if (f["sni"].isNullOrEmpty()) f["sni"] = "www.microsoft.com"
            }
            "vless_ws", "vless_httpupgrade" -> {
                f["path"] = params["path"] ?: ""
                f["host"] = params["host"] ?: ""
                f["tls"] = if (security == "tls") "true" else "false"
            }
            "vless_grpc" -> {
                f["service_name"] = params["serviceName"] ?: params["service_name"] ?: ""
                f["tls"] = if (security == "tls") "true" else "false"
            }
            "vless_tcp" -> {
                f["tls"] = if (security == "tls" || security == "reality") "true" else "false"
            }
        }
        return withDefaults(methodId, frag, f)
    }

    private fun parseVmess(link: String): ServerProfile {
        val body = link.substringAfter("://").substringBefore("#").trim()
        val jsonText = try {
            String(decodeBase64Loose(body) ?: throw IllegalArgumentException("x"), Charsets.UTF_8)
        } catch (_: Exception) {
            throw IllegalArgumentException("VMess bağlantısı çözülemedi (base64 bozuk olabilir)")
        }
        val o = try { JSONObject(jsonText) } catch (_: Exception) {
            throw IllegalArgumentException("VMess bağlantısı çözülemedi (veri bozuk olabilir)")
        }
        val net = (o.optString("net", "tcp")).lowercase()
        val useTls = o.optString("tls", "") == "tls"
        if (net !in listOf("tcp", "ws")) throw IllegalArgumentException("Desteklenmeyen VMess taşıması: '$net' (bu uygulamada VMess TCP ve VMess WebSocket desteklenir)")
        if (net == "tcp" && useTls) throw IllegalArgumentException("Bu VMess linki TCP + TLS istiyor; uygulamadaki VMess (TCP) formu TLS'sizdir. TLS'li ise VMess WebSocket linki ya da TLS'siz TCP linki yapıştırın.")
        val methodId = if (net == "ws") "vmess_ws" else "vmess"
        val f = mutableMapOf<String, String>()
        f["server"] = o.optString("add", "")
        f["port"] = o.optString("port", "")
        f["uuid"] = o.optString("id", "")
        val scy = o.optString("scy", "auto").ifEmpty { "auto" }
        f["security"] = scy
        f["sni"] = o.optString("sni", "")
        if (methodId == "vmess_ws") {
            f["path"] = o.optString("path", "")
            f["host"] = o.optString("host", "")
            f["tls"] = if (useTls) "true" else "false"
            f["insecure"] = "true"
        }
        return withDefaults(methodId, o.optString("ps", ""), f)
    }

    private fun parseTrojan(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        if (at <= 0) throw IllegalArgumentException("Trojan bağlantısı bozuk: '@' işareti bulunamadı")
        val password = dec(main.substring(0, at))
        val (host, port) = splitHostPort(main.substring(at + 1))
        val type = (params["type"] ?: "tcp").lowercase()
        if (type !in listOf("tcp", "ws")) throw IllegalArgumentException("Desteklenmeyen Trojan taşıması: '$type' (desteklenenler: tcp, ws)")
        val methodId = if (type == "ws") "trojan_ws" else "trojan"
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["password"] = password
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        if (methodId == "trojan_ws") {
            f["path"] = params["path"] ?: ""
            f["host"] = params["host"] ?: ""
        }
        return withDefaults(methodId, frag, f)
    }

    private fun parseSs(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        if (params.containsKey("plugin")) throw IllegalArgumentException("Bu Shadowsocks linkinde plugin var ('" + (params["plugin"] ?: "") + "'); uygulamada Shadowsocks plugin'i desteklenmez. Pluginsiz SIP002 linki (ss://metot:şifre@sunucu:port) yapıştırın.")
        var at = main.lastIndexOf('@')
        var body = main
        if (at <= 0) {
            // Eski bicim: ss://base64(metot:sifre@sunucu:port)
            val decoded0 = decodeBase64Loose(main.trim())
            val decodedText = if (decoded0 != null) String(decoded0, Charsets.UTF_8) else ""
            val at0 = decodedText.lastIndexOf('@')
            if (at0 <= 0) throw IllegalArgumentException("Shadowsocks bağlantısı bozuk: '@' işareti bulunamadı; ss://metot:şifre@sunucu:port biçiminde yapıştırın")
            body = decodedText
            at = at0
        }
        val userInfo = body.substring(0, at)
        val (host, port) = splitHostPort(body.substring(at + 1))
        val credText: String = if (userInfo.contains(':')) {
            dec(userInfo)
        } else {
            val decoded = decodeBase64Loose(userInfo)
                ?: throw IllegalArgumentException("Shadowsocks bağlantısı çözülemedi (base64 bozuk olabilir)")
            String(decoded, Charsets.UTF_8)
        }
        val idx = credText.indexOf(':')
        if (idx < 0) throw IllegalArgumentException("Shadowsocks bağlantısı bozuk: metot:şifre bulunamadı")
        val ssMethod = credText.substring(0, idx).trim()
        if (ssMethod !in SS_METHODS) throw IllegalArgumentException("Desteklenmeyen Shadowsocks metodu: '$ssMethod' (desteklenenler: " + SS_METHODS.joinToString(", ") + ")")
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port
        f["ss_method"] = ssMethod
        f["ss_password"] = credText.substring(idx + 1)
        return withDefaults("shadowsocks", frag, f)
    }

    private fun parseHysteria2(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        if (at < 0) throw IllegalArgumentException("Hysteria2 bağlantısı bozuk: '@' işareti bulunamadı")
        val password = if (at > 0) dec(main.substring(0, at)) else ""
        val (host, port) = splitHostPort(main.substring(at + 1))
        val obfs = (params["obfs"] ?: "").lowercase()
        val methodId = if (obfs == "salamander") "hysteria2_obfs" else "hysteria2"
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["password"] = password
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        val mport = (params["mport"] ?: "").trim()
        if (mport.isNotEmpty()) {
            val pp = mport.split("-").map { it.toIntOrNull() }
            if (pp.size != 2 || pp.any { it == null || it !in 1..65535 } || pp[0]!! >= pp[1]!!) {
                throw IllegalArgumentException("Hysteria2 bağlantısındaki port aralığı (mport) bozuk: '$mport'. '20000-30000' biçiminde olmalı (1-65535 arası, küçükten büyüğe)")
            }
            f["port_hopping"] = "true"
            f["port_range"] = "${pp[0]}-${pp[1]}"
        } else {
            f["port_hopping"] = "false"
        }
        if (methodId == "hysteria2_obfs") f["obfs_password"] = params["obfs-password"] ?: params["obfs_password"] ?: ""
        return withDefaults(methodId, frag, f)
    }

    private fun parseTuic(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        if (at <= 0) throw IllegalArgumentException("TUIC bağlantısı bozuk: '@' işareti bulunamadı")
        val userInfo = dec(main.substring(0, at))
        val idx = userInfo.indexOf(':')
        val uuid = if (idx >= 0) userInfo.substring(0, idx) else userInfo
        val password = if (idx >= 0) userInfo.substring(idx + 1) else ""
        val (host, port) = splitHostPort(main.substring(at + 1))
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["uuid"] = uuid; f["password"] = password
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        return withDefaults("udp_tuic", frag, f)
    }

    private fun parseAnytls(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        if (at < 0) throw IllegalArgumentException("AnyTLS bağlantısı bozuk: '@' işareti bulunamadı")
        val password = if (at > 0) dec(main.substring(0, at)) else ""
        val (host, port) = splitHostPort(main.substring(at + 1))
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["password"] = password
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        return withDefaults("anytls", frag, f)
    }

    private fun parseHysteria1(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        val password0 = if (at > 0) dec(main.substring(0, at)) else ""
        val hostPortPart = if (at >= 0) main.substring(at + 1) else main
        val (host, port) = splitHostPort(hostPortPart)
        val password = password0.ifEmpty { params["auth_str"] ?: params["auth"] ?: "" }
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["password"] = password
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        return withDefaults("hysteria1", frag, f)
    }

    private fun parseSocksLink(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        val userInfo = if (at > 0) dec(main.substring(0, at)) else ""
        val (host, port) = splitHostPort(if (at >= 0) main.substring(at + 1) else main)
        val idx = userInfo.indexOf(':')
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port
        f["username"] = if (idx >= 0) userInfo.substring(0, idx) else userInfo
        f["password"] = if (idx >= 0) userInfo.substring(idx + 1) else ""
        return withDefaults("socks5", frag, f)
    }

    // http:// -> http_proxy (TLS'siz HTTP proxy); https:// veya security=tls -> bhttp_v2
    // (sing-box http + TLS). Port yoksa uydurma yapilmaz, Turkce hata verilir.
    private fun parseHttpProxyLink(link: String, isHttps: Boolean): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        val userInfo = if (at > 0) dec(main.substring(0, at)) else ""
        val (host, port) = splitHostPort(if (at >= 0) main.substring(at + 1) else main)
        if (host.isEmpty() || port.isEmpty()) throw IllegalArgumentException("Proxy bağlantısında port bulunamadı; kullanıcı:şifre@sunucu:port biçiminde tam link yapıştırın (örn. http://kullanici:sifre@sunucu.com:8080)")
        val sec = (params["security"] ?: "").lowercase()
        val useTls = isHttps || sec == "tls"
        val idx = userInfo.indexOf(':')
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port
        f["username"] = if (idx >= 0) userInfo.substring(0, idx) else userInfo
        f["password"] = if (idx >= 0) userInfo.substring(idx + 1) else ""
        f["sni"] = params["sni"] ?: ""
        f["insecure"] = insecureParam(params)
        return withDefaults(if (useTls) "bhttp_v2" else "http_proxy", frag, f)
    }

    private fun parseSshLink(link: String): ServerProfile {
        val (main, params, frag) = linkParts(link)
        val at = main.lastIndexOf('@')
        val userInfo = if (at > 0) dec(main.substring(0, at)) else ""
        val (host, port0) = splitHostPort(if (at >= 0) main.substring(at + 1) else main)
        val idx = userInfo.indexOf(':')
        val f = mutableMapOf<String, String>()
        f["server"] = host
        f["port"] = port0.ifEmpty { "22" }
        f["user"] = if (idx >= 0) userInfo.substring(0, idx) else userInfo
        f["password"] = if (idx >= 0) userInfo.substring(idx + 1) else ""
        return withDefaults("ssh", frag, f)
    }

    private fun wgPreferredMethod(preferredMethodId: String): String =
        if (preferredMethodId == "zivpn_udp" || preferredMethodId == "wireguard2") preferredMethodId else "wireguard2"

    // wireguard://baglantilari: kullanici bilgisi ozel anahtar olabilir;
    // parametre adlari birden cok bicimde gelir (publickey/presharedkey/address/dns/...).
    private fun parseWireGuardUri(link: String, preferredMethodId: String): ServerProfile {
        // Anahtarlar + ve / icerebilir; query ve userinfo '+'yi bosluga cevirmeden cozülür.
        val frag = pctDec(link.substringAfter("#", ""))
        val noFrag = link.substringBefore("#")
        val noScheme = noFrag.substringAfter("://")
        val qIdx = noScheme.indexOf('?')
        val main = if (qIdx >= 0) noScheme.substring(0, qIdx) else noScheme
        val params = mutableMapOf<String, String>()
        if (qIdx >= 0) {
            for (part in noScheme.substring(qIdx + 1).split('&')) {
                if (part.isEmpty()) continue
                val eqi = part.indexOf('=')
                if (eqi >= 0) params[pctDec(part.substring(0, eqi))] = pctDec(part.substring(eqi + 1))
                else params[pctDec(part)] = ""
            }
        }
        val at = main.lastIndexOf('@')
        val userInfo = if (at > 0) pctDec(main.substring(0, at)) else ""
        val hostPortPart = if (at >= 0) main.substring(at + 1) else main
        val (host, port) = splitHostPort(hostPortPart)
        if (host.isEmpty() || port.isEmpty()) throw IllegalArgumentException("WireGuard linkinde sunucu:port bulunamadı; wireguard://...@sunucu.com:51820 biçiminde yapıştırın")
        fun p(vararg keys: String): String {
            for (k in keys) { val v = params[k]; if (!v.isNullOrEmpty()) return v }
            return ""
        }
        fun normList(v: String): String = splitCommaList(v).joinToString(", ")
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port
        f["private_key"] = userInfo.ifEmpty { p("privatekey", "private_key", "privkey") }
        f["peer_public_key"] = p("publickey", "public_key", "peer_public_key", "peerpublickey")
        f["preshared_key"] = p("presharedkey", "preshared_key", "preshared", "psk")
        val addr = p("address", "addr", "local_address")
        if (addr.isNotEmpty()) f["local_address"] = normList(addr)
        val dns = p("dns", "dns_servers")
        if (dns.isNotEmpty()) f["dns"] = normList(dns)
        val allowed = p("allowedips", "allowed_ips", "allowedip")
        if (allowed.isNotEmpty()) f["allowed_ips"] = normList(allowed)
        val ka = p("persistentkeepalive", "persistent_keepalive", "keepalive")
        if (ka.isNotEmpty()) f["persistent_keepalive"] = ka.trim()
        val reserved = p("reserved")
        if (reserved.isNotEmpty()) f["reserved"] = normList(reserved)
        return withDefaults(wgPreferredMethod(preferredMethodId), frag, f)
    }

    // WireGuard .conf metnini (Link Yapistir / QR) WireGuard form alanlarina cevirir.
    // Yalnizca ilk [Peer] alinir; coklu peer desteklenmez. Anahtarlar saklanmaz, loglanmaz.
    private fun parseWireGuardConf(text: String, preferredMethodId: String): ServerProfile {
        var section = ""
        var peerCount = 0
        val iface = mutableMapOf<String, String>()
        val peer = mutableMapOf<String, String>()
        for (rawLine in text.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                section = line.substring(1, line.length - 1).trim().lowercase()
                if (section == "peer") peerCount++
                continue
            }
            val eq = line.indexOf('=')
            if (eq < 0) continue
            val key = line.substring(0, eq).trim().lowercase().replace("_", "").replace(" ", "")
            val value = line.substring(eq + 1).trim()
            val effSection = when {
                section == "interface" -> "interface"
                section == "peer" -> "peer"
                key in listOf("privatekey", "address", "dns", "mtu", "listenport") -> "interface"
                else -> "peer"
            }
            if (effSection == "interface") iface[key] = value
            else if (peerCount <= 1) peer[key] = value
        }
        if (peer.isEmpty()) throw IllegalArgumentException("WireGuard ayarında [Peer] bulunamadı; PublicKey, Endpoint ve AllowedIPs satırlarını kontrol edin")
        val endpointRaw = peer["endpoint"] ?: ""
        if (endpointRaw.isEmpty()) throw IllegalArgumentException("WireGuard ayarında Endpoint satırı bulunamadı (örn. Endpoint = sunucu.com:51820)")
        val (host, port) = splitHostPort(endpointRaw)
        if (host.isEmpty() || port.isEmpty()) throw IllegalArgumentException("WireGuard Endpoint biçimi 'host:port' olmalı: '$endpointRaw'")
        fun normList(v: String): String = splitCommaList(v).joinToString(", ")
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port
        f["private_key"] = iface["privatekey"] ?: ""
        f["peer_public_key"] = peer["publickey"] ?: ""
        f["preshared_key"] = peer["presharedkey"] ?: ""
        iface["address"]?.let { f["local_address"] = normList(it) }
        iface["dns"]?.let { f["dns"] = normList(it) }
        peer["allowedips"]?.let { f["allowed_ips"] = normList(it) }
        peer["persistentkeepalive"]?.let { f["persistent_keepalive"] = it.trim() }
        peer["reserved"]?.let { f["reserved"] = normList(it) }
        return withDefaults(wgPreferredMethod(preferredMethodId), "WireGuard " + host, f)
    }


    // ZIVPN resmî uygulaması zivpn://<base64>; AES/CBC/PKCS5Padding ile şifrelenmiş Java properties-XML taşır
    // (udpserver, udpauth, sniHost, beta, speedup/speeddown vb.).
    // Linkte tek port kaydı yoktur; resmî uygulama port aralıklarını dener.
    // Burada: host:port veya tek port varsa port alanına yazılır; aralık varsa
    // port_range alanına saklanır ve port alanına aralığın başı yazılır; port
    // bilgisi hiç yoksa port boş bırakılır (kullanıcı hesap sayfasından doldurur).
    // Bozuk/eksik kopyada hiçbir alan uydurulmaz, Türkçe hata verilir.

    private fun xmlUnescape(s: String): String {
        var t = s
        t = Regex("&#x([0-9a-fA-F]+);").replace(t) { mr ->
            try { String(Character.toChars(mr.groupValues[1].toInt(16))) } catch (_: Exception) { "" }
        }
        t = Regex("&#(\\d+);").replace(t) { mr ->
            try { String(Character.toChars(mr.groupValues[1].toInt())) } catch (_: Exception) { "" }
        }
        t = t.replace("&quot;", "\"").replace("&apos;", "'")
            .replace("&lt;", "<").replace("&gt;", ">")
            .replace("&amp;", "&")
        return t
    }

    private fun parseZivpnLink(link: String): ServerProfile {
        val b64raw = link.substringAfter("://").substringBefore("?").substringBefore("#").trim()
        if (b64raw.isEmpty()) throw IllegalArgumentException("ZIVPN bağlantısı bozuk: bağlantı kodu boş. Linki baştan kopyalayıp yapıştırın.")
        val raw = decodeBase64Loose(pctDec(b64raw))
            ?: throw IllegalArgumentException("ZIVPN bağlantısı bozuk: kod okunamadı (base64 değil). Linki kesmeden baştan kopyalayıp yapıştırın.")
        if (raw.isEmpty()) throw IllegalArgumentException("ZIVPN bağlantısı bozuk: bağlantı kodu boş. Linki baştan kopyalayıp yapıştırın.")
        if (raw.size % 16 != 0) throw IllegalArgumentException("ZIVPN bağlantısı bozuk/eksik görünüyor: kod " + raw.size + " bayt geldi; tam bir şifreli bağlantı 16'nın katı olmalıdır. Link sohbette kesilmiş olabilir; .txt dosya eki olarak gönderin ya da baştan kopyalayın. Eksik parça uydurulmadı.")
        val plain: String = try {
            val keyBytes = MessageDigest.getInstance("SHA-256").digest("u9quwlqk881di1gxjn1auby3fafvom9t".toByteArray(Charsets.UTF_8))
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), IvParameterSpec(ByteArray(16)))
            String(cipher.doFinal(raw), Charsets.UTF_8)
        } catch (_: Exception) {
            throw IllegalArgumentException("ZIVPN bağlantısı çözülemedi: kod bozuk ya da bu bağlantı ziVPN biçiminde değil. Linki baştan kopyalayın.")
        }
        if (!plain.contains("<entry") && !plain.contains("udpserver")) {
            throw IllegalArgumentException("ZIVPN bağlantısı açıldı ama ziVPN ayarları bulunamadı; bu link farklı bir biçimde olabilir. Linki baştan kopyalayın.")
        }
        val entries = mutableMapOf<String, String>()
        val entryRe = Regex("<entry\\b[^>]*/>|<entry\\b[^>]*>(.*?)</entry>", RegexOption.DOT_MATCHES_ALL)
        for (mr in entryRe.findAll(plain)) {
            val kmatch = Regex("key\\s*=\\s*\"([^\"]+)\"|key\\s*=\\s*'([^']+)'").find(mr.value) ?: continue
            val ekey = kmatch.groupValues[1].ifEmpty { kmatch.groupValues[2] }
            val eval = if (mr.groupValues.size > 1) mr.groupValues[1] else ""
            entries[ekey] = xmlUnescape(eval).trim()
        }
        if (entries.isEmpty()) throw IllegalArgumentException("ZIVPN ayarında kayıt bulunamadı; link eksik olabilir. Baştan kopyalayıp yapıştırın.")
        val hostRaw0 = entries["udpserver"].orEmpty().ifEmpty { entries["server"].orEmpty() }.ifEmpty { entries["host"].orEmpty() }
        if (hostRaw0.isEmpty()) throw IllegalArgumentException("ZIVPN ayarında sunucu adresi (udpserver) bulunamadı; link eksik olabilir. Baştan kopyalayın.")
        var password = entries["udpauth"].orEmpty()
        if (password.isEmpty()) password = entries["udpauth2"].orEmpty()
        if (password.isEmpty()) throw IllegalArgumentException("ZIVPN ayarında şifre (udpauth) bulunamadı; link eksik olabilir. Baştan kopyalayın.")
        var host = normalizeServerInput(hostRaw0)
        var port = ""
        var portRange = ""
        fun applyPortSpec(spec: String) {
            val sp = spec.trim()
            if (sp.isEmpty()) return
            if (Regex("^\\d+-\\d+$").matches(sp)) { portRange = sp; port = sp.substringBefore("-") }
            else if (sp.all { it.isDigit() }) { port = sp }
            else if (portRange.isEmpty()) { portRange = sp }
        }
        val (h0, rest0) = splitHostPort(host)
        host = h0
        applyPortSpec(rest0)
        val portEntry = listOf("port", "udpport", "serverport").firstOrNull { !entries[it].isNullOrEmpty() }?.let { entries[it].orEmpty() } ?: ""
        if (portEntry.isNotEmpty()) applyPortSpec(portEntry)
        val sni = entries["sniHost"].orEmpty().ifEmpty { entries["v2ray_tls_sni"].orEmpty() }.ifEmpty { entries["sni"].orEmpty() }
        val betaRaw = entries["beta"].orEmpty().trim()
        val expiry: String = when {
            betaRaw.isEmpty() -> ""
            Regex("^\\d+$").matches(betaRaw) -> {
                var ms = betaRaw.toLongOrNull() ?: 0L
                if (ms > 0 && ms < 100000000000L) ms *= 1000L
                if (ms > 0) java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).apply { timeZone = java.util.TimeZone.getTimeZone("Europe/Istanbul") }.format(java.util.Date(ms)) else ""
            }
            else -> betaRaw
        }
        fun cleanSpeed(k: String): String = entries[k].orEmpty().trim().removeSuffix(" mbps").trim()
        val f = mutableMapOf<String, String>()
        f["server"] = host; f["port"] = port; f["password"] = password; f["sni"] = sni; f["insecure"] = "true"
        if (portRange.isNotEmpty()) f["port_range"] = portRange
        if (expiry.isNotEmpty()) f["expiry"] = expiry
        val spUp = cleanSpeed("speedup"); if (spUp.isNotEmpty()) f["speedup"] = spUp
        val spDown = cleanSpeed("speeddown"); if (spDown.isNotEmpty()) f["speeddown"] = spDown
        return withDefaults("zivpn", "ZIVPN " + host, f)
    }

    // ---------- Test et (tünelsiz, gerçek istekle) ----------

    fun testProfile(ctx: Context, p: ServerProfile, cb: (String) -> Unit) {
        Thread {
            cb(testProfileSync(ctx, p))
        }.apply { isDaemon = true; name = "mina-test"; start() }
    }

    // Senkron test: Test et düğmesi tam testi kullanır.
    fun testProfileSync(ctx: Context, p: ServerProfile): String =
        testProfileSyncInternal(ctx, p, socksPort = 18080, fast = false)

    // Senkron testin çekirdeği: Test düğmesi bunu tam testle (fast=false)
    // çağırır; fark yalnızca port, zaman aşımı ve deneme sayısıdır.
    fun testProfileSyncInternal(ctx: Context, p: ServerProfile, socksPort: Int, fast: Boolean): String {
        val suffix = if (socksPort == 18080) "" else "-$socksPort"
        var pid = -1
        var bridgePid = -1
        var result: String
        try {
            val errs = validate(p)
            if (errs.isNotEmpty()) {
                return "Önce düzelt: " + errs.joinToString("; ")
            }
            val isUdpCustom = p.methodId == "udp_custom"
            val isZivpn = p.methodId == "zivpn"
            val isDnstt = p.methodId == "dnstt" || p.methodId == "paketsiz_dntt"
            // v45: SSH alanlari tam doluysa DNSTT SOCKS ic portta, sing-box
            // SSH koprusu istenen test portunda dinler; prob son porttan gecer.
            val useChain = isDnstt && hasDnsttSshChain(p)
            val dnsttInternalPort = if (socksPort >= 65535) socksPort - 1 else socksPort + 1
            val coreBin = extractBin(ctx, when { isUdpCustom -> "udp-custom-client"; isZivpn -> "zivpn-client"; isDnstt -> "dnstt-client"; else -> "sing-box" })
            val logPath = File(ctx.filesDir, when { isUdpCustom -> "test-udp-custom$suffix.log"; isZivpn -> "test-zivpn$suffix.log"; isDnstt -> "test-dnstt$suffix.log"; else -> "test-sing-box$suffix.log" }).absolutePath
            pid = if (isUdpCustom) {
                val target = normalizeServerInput(p.get("server")) + ":" + p.get("port")
                NativeExec.execWithFd(
                    -1, coreBin,
                    arrayOf(coreBin, target, p.get("user"), p.get("password"), socksPort.toString()),
                    -1, logPath
                )
            } else if (isDnstt) {
                NativeExec.execWithFd(
                    -1, coreBin,
                    arrayOf(coreBin) + buildDnsttArgs(p, if (useChain) dnsttInternalPort else socksPort),
                    -1, logPath
                )
            } else if (isZivpn) {
                val cfgFile = File(ctx.cacheDir, "test-zivpn$suffix.json")
                cfgFile.writeText(buildZivpnConfig(p, socksPort))
                NativeExec.execWithFd(
                    -1, coreBin,
                    arrayOf(coreBin, "client", "-c", cfgFile.absolutePath, "--disable-update-check"),
                    -1, logPath
                )
            } else {
                val cfgFile = File(ctx.cacheDir, "test-client$suffix.json")
                cfgFile.writeText(buildConfig(p, socksPort))
                NativeExec.execWithFd(
                    -1, coreBin,
                    arrayOf(coreBin, "run", "-c", cfgFile.absolutePath),
                    -1, logPath
                )
            }
            if (pid <= 0) {
                return "Test çekirdeği başlatılamadı"
            }
            if (useChain) {
                val bridgeBin = extractBin(ctx, "sing-box")
                val bridgeCfg = File(ctx.cacheDir, "test-dnstt-ssh$suffix.json")
                val detect = dnsttDetectExit(dnsttInternalPort, 60000L)
                if (detect.kind == "UNKNOWN") {
                    killPid(pid)
                    return "Internet yok: " + dnsttFailureReason(true, "stage=exit-detect " + detect.detail, emptyList(), emptyList())
                }
                val exitIsSsh = detect.kind == "SSH"
                bridgeCfg.writeText(buildDnsttSshChainConfig(p, dnsttInternalPort, socksPort, useSocksDetour = !exitIsSsh))
                bridgePid = NativeExec.execWithFd(
                    -1, bridgeBin,
                    arrayOf(bridgeBin, "run", "-c", bridgeCfg.absolutePath),
                    -1, logPath
                )
                if (bridgePid <= 0) {
                    killPid(pid)
                    return "Test SSH köprüsü başlatılamadı (DNSTT+SSH zinciri kurulamadı)"
                }
            }
            if (!waitPort(socksPort, if (fast) 6000L else 10000L)) {
                val arr = intArrayOf(0)
                val pr = try { NativeExec.pollExit(pid, arr) } catch (_: Exception) { -1 }
                val info = when (pr) {
                    1 -> "exit=" + arr[0]
                    0 -> "hala calisiyor ama port acilmadi"
                    else -> "cikis bilgisi alinamadi"
                }
                killPid(pid); if (bridgePid > 0) killPid(bridgePid)
                return "Test çekirdeği açılmadı ($info; Günlük ekranına bak)"
            }
            val t0 = System.currentTimeMillis()
            var okTcp = false
            var okExample = false
            var okDns = false
            var st204 = -1
            var stEx = -1
            // Özel istemcili metotlarda (udp_custom/zivpn/dnstt) DNS şartı
            // aranmaz; eski TCP kanıtı korunur. sing-box metotlarında test:
            // generate_204 + example.com 200 + SOCKS üzerinden DNS aranır.
            val needDns = !isUdpCustom && !isZivpn && !isDnstt
            val maxMs = when { isDnstt -> 60000L; fast -> 12000L; else -> 25000L }
            val maxTries = when { isDnstt -> 24; fast -> 4; else -> 10 }
            val probeConnectMs = if (isDnstt) 5000 else if (fast) 2500 else 3000
            val probeReadMs = if (isDnstt) 12000 else if (fast) 4000 else 5000
            var tries = 0
            while (System.currentTimeMillis() - t0 < maxMs && tries < maxTries) {
                tries++
                try {
                    if (!okTcp) {
                        st204 = probeHttpStatus(socksPort, "connectivitycheck.gstatic.com", "/generate_204", probeConnectMs, probeReadMs)
                        if (st204 == 204 || st204 == 200) okTcp = true
                    }
                    if (okTcp && !okExample) {
                        stEx = probeHttpStatus(socksPort, "example.com", "/", probeConnectMs, probeReadMs)
                        if (stEx == 200) okExample = true
                    }
                } catch (_: Exception) {}
                if (okTcp && okExample) break
                try { Thread.sleep(if (isDnstt) 1000L else if (fast) 500L else 600L) } catch (_: Exception) {}
            }
            if (needDns && okTcp && okExample) {
                var dnsTries = 0
                val dnsMaxTries = if (fast) 2 else 3
                while (!okDns && dnsTries < dnsMaxTries) {
                    dnsTries++
                    try {
                        // v29: DNS olcutu gercek baglantiyla ayni yola cekildi:
                        // UDP/TCP ham DNS probu veya SOCKS uzerinden DoH'tan
                        // biri gercek DNS cevabi verirse sunucu DNS'li sayilir.
                        // Hicbiri cevap vermezse eski 'internetsiz' karari korunur.
                        if (probeDnsViaSocks(socksPort, probeConnectMs, if (fast) 2500 else 4000, if (fast) 2000 else 3500)) okDns = true
                        else if (probeDnsViaDoh(socksPort, probeConnectMs, if (fast) 4000 else 6000)) okDns = true
                    } catch (_: Exception) {}
                    if (!okDns) try { Thread.sleep(if (fast) 400L else 500L) } catch (_: Exception) {}
                }
            } else if (!needDns) {
                okDns = true
            }
            val ms = System.currentTimeMillis() - t0
            val success = okTcp && okExample && okDns
            result = if (success) {
                "Test başarılı (${ms} ms)"
            } else if (fast && okTcp && okExample && !okDns) {
                // TCP geçti ama DNS gelmedi: hızlı eleme bunu kesin saymaz,
                // çağıran taraf tam testle doğrular.
                "Sonuç alınamadı (hızlı eleme: TCP geçti DNS gelmedi; tam test gerekli)"
            } else if (isDnstt) {
                val tailLines = try { File(logPath).readText().lines().filter { it.isNotBlank() }.takeLast(40) } catch (_: Exception) { emptyList() }
                val synthDetail = if (st204 == -1) "stage=socks-greeting hata=SocketTimeoutException: timed out" else "stage=http-reply status=$st204"
                "İnternet yok: " + dnsttFailureReason(useChain, synthDetail, tailLines, tailLines) + " (g204=$st204 example=$stEx)"
            } else if (deviceOnline(if (fast) 2500 else 5000, if (fast) 2500 else 5000)) {
                if (fast) {
                    "İnternet yok (hızlı eleme; cihazda internet var; bu sunucudan gerçek trafik geçmedi: g204=$st204 example=$stEx dns=$okDns)"
                } else {
                    "İnternet yok (cihazda internet var; bu sunucudan gerçek trafik geçmedi: g204=$st204 example=$stEx dns=$okDns)"
                }
            } else {
                "Sonuç alınamadı (cihazda internet yok; önce telefon bağlantını kontrol et)"
            }
            killPid(pid); if (bridgePid > 0) killPid(bridgePid)
        } catch (e: Exception) {
            result = "Test hatası: " + (e.message ?: e.javaClass.simpleName)
            if (pid > 0) killPid(pid)
            if (bridgePid > 0) killPid(bridgePid)
        }
        return result
    }

    private val extractLock = Any()

    private fun extractBin(ctx: Context, name: String): String = synchronized(extractLock) {
        val dir = File(ctx.filesDir, "bin"); if (!dir.exists()) dir.mkdirs()
        val out = File(dir, name)
        val srcSize = try { ctx.assets.openFd("bin/$name").length } catch (_: Exception) { -1L }
        if (!out.exists() || (srcSize >= 0 && out.length() != srcSize)) {
            ctx.assets.open("bin/$name").use { input -> out.outputStream().use { input.copyTo(it) } }
        }
        try { Os.chmod(out.absolutePath, 493) } catch (_: Exception) { out.setExecutable(true, false) }
        return out.absolutePath
    }

    private fun waitPort(port: Int, timeoutMs: Long): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < end) {
            try { Socket("127.0.0.1", port).use { return true } } catch (_: Exception) { Thread.sleep(120) }
        }
        return false
    }

    private fun readFully(inp: java.io.InputStream, buf: ByteArray): Int {
        var off = 0
        while (off < buf.size) {
            val n = try { inp.read(buf, off, buf.size - off) } catch (_: Exception) { -1 }
            if (n <= 0) break
            off += n
        }
        return off
    }

    private fun dnsQueryPacket(): ByteArray {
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

    private fun dnsResponseOk(resp: ByteArray): Boolean {
        if (resp.size < 12) return false
        val qid = ((resp[0].toInt() and 0xFF) shl 8) or (resp[1].toInt() and 0xFF)
        val an = ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)
        return qid == 0x1234 && an > 0
    }

    // SOCKS üzerinden gerçek HTTP isteği; HTTP durum kodu döner (-1 = cevap yok).
    private fun probeHttpStatus(socksPort: Int, host: String, path: String, connectMs: Int = 3000, readMs: Int = 5000): Int {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", socksPort), connectMs)
            s.soTimeout = readMs
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return -1
            val hb = host.toByteArray(Charsets.UTF_8)
            val req = ByteArray(5 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = hb.size.toByte()
            hb.copyInto(req, 5)
            req[req.size - 2] = 0; req[req.size - 1] = 80
            out.write(req); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return -1
            inp.read()
            when (inp.read()) {
                1 -> { val b = ByteArray(6); readFully(inp, b) }
                3 -> { val l = inp.read(); if (l > 0) { val b = ByteArray(l + 2); readFully(inp, b) } }
                4 -> { val b = ByteArray(18); readFully(inp, b) }
                else -> return -1
            }
            val http = "GET $path HTTP/1.0\r\nHost: $host\r\nConnection: close\r\n\r\n"
            out.write(http.toByteArray(Charsets.UTF_8)); out.flush()
            val buf = ByteArray(256)
            val n = inp.read(buf)
            if (n <= 0) return -1
            val head = String(buf, 0, n, Charsets.UTF_8)
            return head.split(" ").getOrNull(1)?.toIntOrNull() ?: -1
        }
    }

    private fun probeOnce(socksPort: Int): Boolean {
        val st = probeHttpStatus(socksPort, "connectivitycheck.gstatic.com", "/generate_204")
        return st == 204 || st == 200
    }

    // SOCKS üzerinden DNS: önce UDP associate ile 1.1.1.1'e sorgu,
    // olmazsa SOCKS üzerinden TCP DNS (hijack_tcp yolunu da doğrular).
    private fun probeDnsViaSocks(socksPort: Int, connectMs: Int = 3000, readMs: Int = 4000, udpMs: Int = 3500): Boolean {
        var udp: DatagramSocket? = null
        var tcp: Socket? = null
        try {
            tcp = Socket()
            tcp.connect(InetSocketAddress("127.0.0.1", socksPort), connectMs)
            tcp.soTimeout = readMs
            val out = tcp.getOutputStream()
            val inp = tcp.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
            out.write(byteArrayOf(5, 3, 0, 1, 127, 0, 0, 1, 0, 0)); out.flush()
            val head = ByteArray(4)
            if (readFully(inp, head) != 4 || head[0] != 5.toByte() || head[1] != 0.toByte()) {
                return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
            }
            var relayIp = "127.0.0.1"
            var relayPort = 0
            when (head[3].toInt() and 0xFF) {
                1 -> {
                    val b = ByteArray(6)
                    if (readFully(inp, b) != 6) return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
                    relayIp = java.net.InetAddress.getByAddress(b.copyOfRange(0, 4)).hostAddress ?: "127.0.0.1"
                    relayPort = ((b[4].toInt() and 0xFF) shl 8) or (b[5].toInt() and 0xFF)
                }
                3 -> {
                    val l = inp.read()
                    if (l <= 0) return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
                    val b = ByteArray(l + 2)
                    if (readFully(inp, b) != b.size) return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
                    relayIp = String(b, 0, l, Charsets.UTF_8)
                    relayPort = ((b[l].toInt() and 0xFF) shl 8) or (b[l + 1].toInt() and 0xFF)
                }
                else -> return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
            }
            if (relayIp == "0.0.0.0" || relayIp == "::") relayIp = "127.0.0.1"
            val query = dnsQueryPacket()
            val pkt = ByteArray(10 + query.size)
            pkt[3] = 1; pkt[4] = 1; pkt[5] = 1; pkt[6] = 1; pkt[7] = 1
            pkt[8] = 0; pkt[9] = 53
            query.copyInto(pkt, 10)
            udp = DatagramSocket()
            udp.soTimeout = udpMs
            udp.connect(java.net.InetAddress.getByName(relayIp), relayPort)
            udp.send(DatagramPacket(pkt, pkt.size))
            val buf = ByteArray(2048)
            val resp = DatagramPacket(buf, buf.size)
            udp.receive(resp)
            val data = buf.copyOfRange(resp.offset, resp.offset + resp.length)
            if (data.size < 12) return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
            val off = when (data[3].toInt() and 0xFF) {
                1 -> 10
                3 -> if (data.size > 4) 5 + (data[4].toInt() and 0xFF) else 0
                4 -> 22
                else -> 0
            }
            if (data.size < off + 12) return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
            if (dnsResponseOk(data.copyOfRange(off, data.size))) return true
            // Cevap geldi ama okunamadi/uyusmadi: 'false' ile bitirme, TCP yoluna dus.
            // (v29: telefonda UDP cevabi ile TCP yedegi ayni testte arka arkaya denenir.)
        } catch (_: Exception) {
            return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
        } finally {
            try { udp?.close() } catch (_: Exception) {}
            try { tcp?.close() } catch (_: Exception) {}
        }
        return probeDnsViaTcpSocks(socksPort, connectMs, readMs)
    }

    // SOCKS uzerinden DoH (HTTPS, dns-json): cikis uzerinden DNS'in gercek
    // cevabini (Answer) kanitlar. v29: telefonda ham DNS probu (UDP associate /
    // TCP 1.1.1.1:53) tum metotlarda takiliyor ama BAGLAN (tun2socks -> SOCKS ->
    // sing-box ic DNS) calisiyor; ayni bilgisayarda ayni ayar/prob geciyor.
    // Olcu de HTTP prob'larindaki gibi SOCKS domain baglantisi uzerinden
    // giden HTTPS sorgusu, sing-box'in kendi DNS cozumunu de dolayli dogrular:
    // domain'li HTTP prob'lar bu cikisin DNS'ini kullanarak geliyor.
    private fun probeDnsViaDoh(socksPort: Int, connectMs: Int = 3000, readMs: Int = 6000): Boolean {
        var plain: Socket? = null
        var secure: Socket? = null
        try {
            plain = Socket()
            plain.connect(InetSocketAddress("127.0.0.1", socksPort), connectMs)
            plain.soTimeout = readMs
            val out = plain.getOutputStream()
            val inp = plain.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return false
            val host = "cloudflare-dns.com"
            val hb = host.toByteArray(Charsets.UTF_8)
            val req = ByteArray(5 + hb.size + 2)
            req[0] = 5; req[1] = 1; req[3] = 3; req[4] = hb.size.toByte()
            hb.copyInto(req, 5)
            req[req.size - 2] = 1; req[req.size - 1] = 91 // 443
            out.write(req); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return false
            inp.read()
            when (inp.read()) {
                1 -> { val b = ByteArray(6); readFully(inp, b) }
                3 -> { val l = inp.read(); if (l > 0) { val b = ByteArray(l + 2); readFully(inp, b) } }
                4 -> { val b = ByteArray(18); readFully(inp, b) }
                else -> return false
            }
            val factory = javax.net.ssl.SSLSocketFactory.getDefault() as javax.net.ssl.SSLSocketFactory
            secure = factory.createSocket(plain, host, 443, true) as javax.net.ssl.SSLSocket
            plain = null
            secure.soTimeout = readMs
            (secure as javax.net.ssl.SSLSocket).startHandshake()
            val http = "GET /dns-query?name=example.com&type=A HTTP/1.1\r\nHost: cloudflare-dns.com\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n"
            val sout = secure.getOutputStream()
            sout.write(http.toByteArray(Charsets.UTF_8)); sout.flush()
            val buf = ByteArray(8192)
            val sb = StringBuilder()
            val sin = secure.getInputStream()
            var total = 0
            while (total < 65536) {
                val n = sin.read(buf)
                if (n <= 0) break
                total += n
                sb.append(String(buf, 0, n, Charsets.UTF_8))
            }
            val body = sb.toString()
            val compact = body.replace(" ", "").replace("\n", "")
            return compact.contains("\"Status\":0") && compact.contains("\"Answer\"")
        } catch (_: Exception) {
            return false
        } finally {
            try { secure?.close() } catch (_: Exception) {}
            try { plain?.close() } catch (_: Exception) {}
        }
    }

    private fun probeDnsViaTcpSocks(socksPort: Int, connectMs: Int = 3000, readMs: Int = 5000, serverIp: String = "1.1.1.1"): Boolean {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", socksPort), connectMs)
            s.soTimeout = readMs
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(byteArrayOf(5, 1, 0)); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return false
            val ipb = serverIp.split('.').map { it.toIntOrNull() ?: 0 }
            if (ipb.size != 4) return false
            out.write(byteArrayOf(5, 1, 0, 1, ipb[0].toByte(), ipb[1].toByte(), ipb[2].toByte(), ipb[3].toByte(), 0, 53)); out.flush()
            if (inp.read() != 5 || inp.read() != 0) return false
            inp.read()
            when (inp.read()) {
                1 -> { val b = ByteArray(6); readFully(inp, b) }
                3 -> { val l = inp.read(); if (l > 0) { val b = ByteArray(l + 2); readFully(inp, b) } }
                4 -> { val b = ByteArray(18); readFully(inp, b) }
                else -> return false
            }
            val q = dnsQueryPacket()
            out.write(byteArrayOf(((q.size shr 8) and 0xFF).toByte(), (q.size and 0xFF).toByte()))
            out.write(q); out.flush()
            val lb = ByteArray(2)
            if (readFully(inp, lb) != 2) return false
            val len = ((lb[0].toInt() and 0xFF) shl 8) or (lb[1].toInt() and 0xFF)
            if (len <= 0 || len > 4096) return false
            val resp = ByteArray(len)
            if (readFully(inp, resp) != len) return false
            return dnsResponseOk(resp)
        }
    }

    // Cihaz interneti: tek uca bagli kalinmaz; uc bagimsiz uctan biri bile
    // dogru kodu verirse cihaz cevrimici sayilir (v26). Donus: calisan uc
    // sayisi ve denenmis uc sayisi (ilk basarida durulur; v27 gunluk
    // bunu dogru yazar). Toplam uc sayisi 3'tur.
    private fun deviceOnlineDetail(connectMs: Int = 5000, readMs: Int = 5000): Pair<Int, Int> {
        val urls = listOf(
            "http://connectivitycheck.gstatic.com/generate_204",
            "http://www.example.com/",
            "http://www.msftconnecttest.com/connecttest.txt"
        )
        var ok = 0
        var tried = 0
        for (u in urls) {
            tried++
            var conn: java.net.HttpURLConnection? = null
            try {
                conn = (URL(u).openConnection() as java.net.HttpURLConnection).apply {
                    connectTimeout = connectMs
                    readTimeout = readMs
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "MinaProNet")
                }
                val code = conn.responseCode
                if (code == 204 || code == 200) ok++
                if (ok > 0) break
            } catch (_: Exception) {
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return ok to tried
    }

    private fun deviceOnline(connectMs: Int = 5000, readMs: Int = 5000): Boolean =
        deviceOnlineDetail(connectMs, readMs).first > 0

    private fun killPid(pid: Int) {
        if (pid <= 0) return
        try { Os.kill(pid, OsConstants.SIGTERM) } catch (_: Exception) {}
        val arr = intArrayOf(0)
        var waited = 0
        while (waited < 900) {
            val r = try { NativeExec.pollExit(pid, arr) } catch (_: Exception) { -1 }
            if (r != 0) break
            try { Thread.sleep(90) } catch (_: Exception) {}
            waited += 90
        }
        try { Os.kill(pid, OsConstants.SIGKILL) } catch (_: Exception) {}
        waited = 0
        while (waited < 600) {
            val r = try { NativeExec.pollExit(pid, arr) } catch (_: Exception) { -1 }
            if (r != 0) break
            try { Thread.sleep(90) } catch (_: Exception) {}
            waited += 90
        }
    }
}
