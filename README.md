[Türkçe README](README.tr.md)

# MücoNet Pro

An Android VPN client built for a Samsung Galaxy S9 (Android 10, arm64). You add your own servers, paste connection links, or pick from the built-in public servers, then connect with one tap. The app's main language is English; Turkish can be selected in the app (the `Dil: EN — Türkçeye geç` / `Language: TR — switch to English` button on the home screen stores the choice on the device).

## Features

- 25 connection methods on a real sing-box 1.14.11 core, plus built-in clients for UDP Custom, ZIVPN UDP and DNSTT (no fake buttons: methods the core cannot do are labelled as equivalents).
- Add / edit / delete your own servers per method. Records are stored encrypted on the phone (AndroidKeyStore + AES-GCM).
- Paste a connection link (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `tuic://`, `anytls://`, `socks5://`, `http://`, `https://`, `ssh://`, `wireguard://`, `zivpn://`) or a WireGuard `.conf` setting and the form fills itself. No QR scanning.
- Account / create-server buttons on every method screen, leading to the signup pages of the respective services.
- Built-in public servers (55) that were verified with real traffic on a computer before being embedded. There is no in-app scanning or update button; embedded servers can die over time.
- Live download/upload speeds, data counters and connection duration on the home screen.
- A cleaned-up, live-refreshing Log window showing only the connected method's logs, with a clear button that empties the files in place so logging continues.
- Optional auto-reconnect: if an established connection drops, the same record retries up to 5 times with growing waits (3-6-12-24-48 s). Disconnect always stops it.
- Hysteria2 port hopping toggle: when a link carries a real port range (`mport`), the app hops every 10 seconds. Single-port records never hop and are never counted as hop failures. The home-screen counter only counts a hop as successful when it is certain; on a phone that stays deliberately at 0.

## Screenshots

No screenshots are included in this repository. The screens are described under Features above; the app is meant to be tried on a real device.

## Installation

Build from source (you need JDK 17 and the Android SDK; compileSdk 35, minSdk 26, targetSdk 28):

```bash
git clone https://github.com/mucotr1923/MucoNet-Pro.git
cd MucoNet-Pro
./gradlew assembleRelease
```

The debug APK lands in `app/build/outputs/apk/release/`. Install it on an arm64 Android phone (tested target: Galaxy S9 / Android 10). Note: `targetSdk` is intentionally kept low (28) so the bundled native helpers can run from the app's files directory on the target device.

## Development notes

- Language: `UiText.kt` holds the Turkish→English display dictionary. English is the default on first launch (`ui_lang` preference, default `"en"`); Turkish remains selectable. Internal status/log texts stay Turkish and are translated only at display points in `MainActivity`, so logic that matches those texts is unaffected.
- Public-source hygiene: the two "ready records" (`UDPUDPCUSTOM1`, `UDPZIVPN1`) are disabled placeholders in this repository (`example.com` / `YOUR_USERNAME` / `YOUR_PASSWORD`). Never commit real credentials, server details, keystores or tokens. `keystore.properties.example` shows the expected empty shape; the release build in this source uses the debug signing config by default.
- The native helpers live in `app/src/main/assets/bin/` (sing-box, tun2socks, dnstt-client, udp-custom-client, zivpn-client) and `app/src/main/cpp/fdhelper.c`.
- Server lists can go stale: embedded public servers die over time and are not refreshed inside the app. If a built-in stops working, add your own server for that method.

## Licence

MIT — see [LICENSE](LICENSE).
