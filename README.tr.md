[English README](README.md)

# MücoNet Pro

Samsung Galaxy S9 (Android 10, arm64) için yapılmış bir Android VPN istemcisi. Kendi sunucularını eklersin, bağlantı linki yapıştırırsın ya da yerleşik herkese açık sunuculardan birini seçersin; tek dokunuşla bağlanılır. Uygulamanın ana dili İngilizcedir; Türkçe uygulama içinden seçilebilir (ana ekrandaki `Dil: EN — Türkçeye geç` / `Language: TR — switch to English` düğmesi seçimi cihazda saklar).

## Özellikler

- Gerçek sing-box 1.14.11 çekirdeği üzerinde 25 bağlantı metodu; UDP Custom, ZIVPN UDP ve DNSTT için yerleşik istemciler (uydurma düğme yok: çekirdeğin yapamadığı metotlar karşılık olarak etiketlenir).
- Her metot için kendi sunucunu ekle / düzenle / sil. Kayıtlar telefonda şifreli saklanır (AndroidKeyStore + AES-GCM).
- Bağlantı linki yapıştır (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `tuic://`, `anytls://`, `socks5://`, `http://`, `https://`, `ssh://`, `wireguard://`, `zivpn://`) ya da WireGuard `.conf` ayarı yapıştır; form kendini doldurur. QR tarama yoktur.
- Her metot ekranında Hesap Aç / Sunucu Oluştur düğmeleri; ilgili hizmetlerin kayıt sayfalarına gider.
- Yerleşik herkese açık sunucular (55 adet); gömülmeden önce bilgisayarda gerçek trafikle doğrulandılar. Uygulama içi tarama ya da güncelleme düğmesi yoktur; yerleşik sunucular zamanla ölebilir.
- Ana ekranda canlı indirme/yükleme hızları, veri sayaçları ve bağlı kalma süresi.
- Temizlenmiş, canlı yenilenen ve yalnızca bağlı metodun günlüklerini gösteren Günlük penceresi; Temizle düğmesi dosyaları yerinde boşaltır, günlük akmaya devam eder.
- İsteğe bağlı otomatik yeniden bağlanma: kurulu bağlantı düşerse aynı kayıt en fazla 5 kez artan beklemelerle (3-6-12-24-48 sn) yeniden dener. Kes her zaman durdurur.
- Hysteria2 port atlama anahtarı: link gerçek bir port aralığı (`mport`) taşıyorsa uygulama her 10 saniyede bir atlar. Tek portlu kayıtlar asla atlamaz ve atlama başarısızlığı olarak sayılmaz. Ana ekrandaki sayaç, atlamayı ancak kesin kanıt varsa başarılı sayar; telefonda bu bilinçli olarak 0'da kalır.

## Ekran görüntüleri

Bu repoda ekran görüntüsü yoktur. Ekranlar yukarıdaki Özellikler bölümünde anlatılmıştır; uygulama gerçek cihazda denenmek içindir.

## Kurulum

Kaynaktan derle (JDK 17 ve Android SDK gerekir; compileSdk 35, minSdk 26, targetSdk 28):

```bash
git clone https://github.com/mucotr1923/MucoNet-Pro.git
cd MucoNet-Pro
./gradlew assembleRelease
```

Debug imzalı APK `app/build/outputs/apk/release/` altına çıkar. arm64 Android telefona kur (hedef cihaz: Galaxy S9 / Android 10). Not: `targetSdk` bilinçli olarak düşük (28) tutulur; böylece yerleşik yardımcı çalıştırılabilirler hedef cihazda uygulamanın dosya klasöründen çalışabilir.

## Geliştirme notları

- Dil: `UiText.kt`, Türkçe→İngilizce görüntüleme sözlüğünü tutar. İlk açılışta varsayılan İngilizcedir (`ui_lang` tercihi, varsayılan `"en"`); Türkçe seçilebilir kalır. İç durum/günlük metinleri Türkçe kalır ve yalnızca `MainActivity` içindeki görüntüleme noktalarında çevrilir; bu metinleri eşleştiren mantık etkilenmez.
- Herkese açık kaynak düzeni: iki "hazır kayıt" (`UDPUDPCUSTOM1`, `UDPZIVPN1`) bu repoda devre dışı yer tutucudur (`example.com` / `YOUR_USERNAME` / `YOUR_PASSWORD`). Gerçek kimlik bilgilerini, sunucu bilgilerini, keystore'ları ya da tokenları asla commit etme. `keystore.properties.example` boş kalması gereken biçimi gösterir; bu kaynaktaki release derlemesi varsayılan olarak debug imza ayarını kullanır.
- Yerleşik yardımcılar `app/src/main/assets/bin/` altındadır (sing-box, tun2socks, dnstt-client, udp-custom-client, zivpn-client) ve `app/src/main/cpp/fdhelper.c`.
- Sunucu listeleri eskir: yerleşik herkese açık sunucular zamanla ölür ve uygulama içinde tazelenmez. Yerleşik çalışmazsa o metot için kendi sunucunu ekle.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
