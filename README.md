# Router Assistant

An Android app (8.0 and newer) for one's own home Wi-Fi: heat map, channel check, devices, data use, blocking, limits, router settings, speed test and outages. English screens. What it learns stays on the phone.

## Install
Open the [newest release](https://github.com/Mahmoudkhalafalah/router-assistant/releases/latest) on the phone and download the file that ends in `.apk`. Android asks once to allow installs from the browser. From version 1.3.0 on, the app looks for new versions itself.

What it can do depends on the router, see the table below. The heat map, the channel check and the speed test work with any router. To block devices or change the Wi-Fi, the app needs the sign-in of your own router. Allow location, because Android shows Wi-Fi names only then.

## Parts
- `core`: Kotlin without Android. The engine (`Engine.kt`), the advice, the counting, and one adapter for each kind of router in `router/`.
- `app`: the thin Android part (`ra.app`), and the screens in `app/src/main/assets/web` (plain HTML, CSS and JavaScript in a web view that loads nothing from outside).
- `tools`: `build-apk.sh`, the test of the Android part on a simulated phone (`android-test`), and the test of the screens (`screen-test`).

## Kinds of routers
Each adapter says what it can do in `caps`, and the screens show only that. None has been tried on a real router yet. The app keeps one router for each home Wi-Fi and changes between them by itself. They follow public documentation and other open projects, named in each file.

| Kind | Read | Block devices | Change Wi-Fi | Restart |
|---|---|---|---|---|
| ZTE, newer pages | yes | yes | yes | yes |
| ZTE, older pages | yes | yes | yes | yes |
| ZTE, app-style pages (SR series) | yes | no | no | no |
| Huawei home (HG, DG) | yes | no | no | yes |
| Huawei mobile (4G, 5G) | yes | yes | name, password | yes |
| TP-Link Archer | yes | yes | yes | yes |
| TP-Link VDSL, 4G and provider routers | yes | no | switch only | yes |
| OpenWrt | yes | yes | yes | yes |
| MikroTik | yes | yes | yes | yes |
| Xiaomi | yes | yes | yes | yes |
| DSL modem routers with Realtek pages (TP-Link TD-W8961N v5 and similar) | devices, line speed | yes, on Wi-Fi only | no | no |
| Huawei fibre (EchoLife HG8145V5 and similar) | yes | yes, up to 8, if the account may open the page | yes | yes |
| FiberHome (HG6145 series) | yes | only with the administrator's account | yes | yes |

A router that isn't in the table still gets the heat map, the checks and the speed test. If it has UPnP on, the app also counts the data of the whole home. `Identify.kt` works out the likely brand and model from what a router tells everyone on its Wi-Fi.

To add one: implement `Family` and `RouterAdapter`, list it in `Families.kt`, and write a simulated router with tests in `core/src/test`. The in-app "Router check" report gives the facts that are needed.

## Build and test
- `./gradlew :core:test`: the engine and all adapters against simulated routers.
- `./gradlew :core:dev`: the screens on a desktop at http://127.0.0.1:8123, with a demo and a simulated router. `-Pdev="8123 app/src/main/assets/web openwrt"` picks another router.
- `tools/build-apk.sh`: the signed APK. Its first lines say what it needs. A new version installs over an old one only when the same key signs both. Without a key it makes an unsigned file for the tests.
- `./gradlew -p tools/android-test test`: the Android part on simulated Android 8 and 14. Run `tools/build-apk.sh` and `tools/get-phones.sh` first.

## Releases
GitHub Actions tests every push. On `main` it also builds and signs the app, and publishes it under Releases when that version has none yet. For a new version, raise `versionCode` and `versionName` in `app/src/main/AndroidManifest.xml` and `VERSION` in `core/src/main/kotlin/ra/Engine.kt`, write what changed in `RELEASE_NOTES.md`, and push.

The signing key is in the repository secrets `KEYSTORE_BASE64` and `KEYSTORE_PASS`, never in the files. GitHub doesn't show a secret again, so keep a copy of the key elsewhere.

Each release also holds `update.json`, written by `tools/update-info.sh`. The app reads it from the newest release once a day, over Wi-Fi, unless the person turns that off. It hands a file to Android's installer only when the size and checksum match, it is this app, it is newer, and it has the same signing key. The address is `UPDATES` in `core/src/main/kotlin/ra/Updates.kt`.

Pull requests only run the tests. They get no secret and can't publish.

## Rules the app keeps
It works only on the network that the phone is on. It asks before every change on the router and keeps what is needed to undo it. It never guesses a password: a refused one is not tried again. The router password is kept only if the person chooses so, encrypted with a key in the phone's own key store.

## Other people's work
The full texts are in `app/src/main/assets/licenses.txt`. qrcode-generator (MIT), Figtree (OFL 1.1), the maker names from oui-data (BSD 2-Clause), Kotlin standard library (Apache 2.0).
