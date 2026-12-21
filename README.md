# Droynis

<p align="center">
  <img src="art/droynis-privacy-poster.webp" width="560" alt="Droynis owl characters. Be whoever you want to be. We will never know. Droynis does not connect to the internet or collect telemetry.">
</p>

<img src="fastlane/metadata/android/en-US/images/icon.png" width="96" align="right" alt="">

A read-only security and privacy audit for Android. Droynis
checks the phone it runs on, explains every finding, shows the evidence and opens the Settings
screen that fixes it. It never changes anything itself.

[Visit the Droynis website](https://capitan0n.github.io/droynis/)

- **140+ checks** in six areas: device integrity, access control, app security, privacy, suspicious
  apps, and network and radios. Full list: [docs/CHECKS.md](docs/CHECKS.md).
- **Private:** no `INTERNET` permission, no Google Play Services, no analytics. Nothing leaves the
  phone unless you share a report.
- **Honest:** a check passes only on a value it actually read. When Android won't say, the result
  is Unknown, never Passed.

> **Scope.** Droynis audits device settings, app access and activity that Android exposes.
> Its findings help you decide what to review. Droynis never removes anything.

## Install

Android 8.0 or later.

| Source | |
|---|---|
| [<img src="https://fdroid.gitlab.io/artwork/badge/get-it-on.png" alt="Get it on F-Droid" height="60">](https://f-droid.org/en/packages/io.github.capitan0n.droynis/) | Built by F-Droid from the tagged source; can arrive a few days after a release. |
| [<img src="art/badge_obtainium.png" alt="Get it on Obtainium" height="60">](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22io.github.capitan0n.droynis%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Fcapitan0n%2Fdroynis%22%2C%22author%22%3A%22capitan0n%22%2C%22name%22%3A%22Droynis%22%7D) | Installs each GitHub release directly. Pre-releases only with **Include prereleases**. |
| [<img src="art/badge_openapk.png" alt="Get it on OpenAPK" height="60">](https://www.openapk.net/droynis/io.github.capitan0n.droynis/) | Download the official Droynis APK via OpenAPK. |
| [<img src="art/badge_github_releases.png" alt="Get it from GitHub Releases" height="60">](https://github.com/capitan0n/droynis/releases) | The APK, with a checksum and a GitHub build attestation. |

To verify a GitHub download:

```sh
sha256sum -c droynis-<version>.apk.sha256
gh attestation verify droynis-<version>.apk --repo capitan0n/droynis
```

Each release lists the signing certificate's SHA-256. Check it on first install (for example with
AppVerifier); Android then refuses any update signed with another key.

## Tiers

Most checks need nothing. More access unlocks more checks; each tier also runs the ones before it.

| Tier | Setup | Adds |
|---|---|---|
| Base | none | everything public Android APIs can read |
| ADB | two grants from a computer, once | `dumpsys` checks: special app access, Smart Lock, background camera, microphone and location use, Wi-Fi privacy, hotspot security, call forwarding |
| Shizuku | the [Shizuku](https://github.com/RikkaApps/Shizuku) app | settings Android hides from apps: SELinux, SIM PIN, always-on VPN lockdown, passkey providers, mobile network encryption |
| Root | opt-in switch in the app | computers authorized for ADB, Wi-Fi access points approved for wireless debugging, apps with root, root modules, ASLR, permissive SELinux domains, apps listening on the network, premium SMS access, Quick Share visibility |

**⋮ › Check catalog** shows which tiers are active and how to set up the rest. Shizuku and root run
only a fixed set of read-only commands, and root stays off until you turn it on.

**ADB tier setup** (not needed with Shizuku or root): turn on USB debugging, connect the phone to a
computer with `adb` (Arch: `android-tools`, Debian/Ubuntu: `adb`) and run:

```sh
adb shell pm grant io.github.capitan0n.droynis android.permission.DUMP
adb shell pm grant io.github.capitan0n.droynis android.permission.PACKAGE_USAGE_STATS
```

Tap Scan again, then turn USB debugging off. The grants survive reboots; `pm revoke` removes them.

## Using it

- **Score:** passed weight ÷ scored weight × 100 (critical 10, warning 5, notice 2, info 0). Any
  critical failure caps it at 40. Unknown, N/A and muted checks don't count.
- **Mute** a check you can't fix, such as a patch only the maker can ship.
- **Trust** an app that needs a lot of access on purpose, such as a watch app: it stays listed but
  stops counting for the access you reviewed in checks that support trust. Tap **Trust app** on an **Apps to review** card or
  open **Checks → Suspicious apps → Manage app trust**. You can also stop trusting an app there.
  Trust requires a matching signing identity, app revision and granted permissions. Older exceptions
  without reviewed evidence show as inactive under **⋮ › Trusted apps** until you trust them again.
- **Apps to review** groups findings by app. The **Suspicious** and **Risky** labels can appear
  together. Filter the list by either label in **Apps to review** or **Manage app trust**.
  See [scope and limits](docs/DESIGN.md#apps-to-review).
- **Reports:** save or share as Markdown or JSON from the ⋮ menu. **Hide personal details** (on by
  default) hides IP addresses, DNS and proxy servers, trusted computers and Wi-Fi names. JSON keeps
  a fixed order, so `diff` compares two scans.
- **Scheduled scans** (Reports tab, off by default) run about daily or weekly and can notify you of
  what got worse or got fixed, including additional apps flagged at the same severity. Comparisons
  keep the last status, severity and private per-app tokens. If Android holds scans back to save
  battery, the card says so.

## Build

JDK 21 and Android SDK Platforms 37.0 and 37.1 (`platforms;android-37.0` and `platforms;android-37.1`).

```sh
./gradlew check          # unit tests, lint, and docs/CHECKS.md matching the code
./gradlew assembleDebug  # app/build/outputs/apk/debug/app-debug.apk
```

`assembleRelease` signs with `keystore.properties` (git-ignored) or `DROYNIS_*` environment
variables, and builds an unsigned APK without them, as F-Droid expects.

## In the media

- English: [Android Authority](https://www.androidauthority.com/droynis-open-source-android-security-app-3731115/)
- Russian: [AndroidInsider.ru](https://androidinsider.ru/obzory-prilozhenij/nashyol-prilozhenie-dlya-proverki-android-ono-obnaruzhilo-5-opasnyh-nastroek.html) · [Trashbox.ru](https://trashbox.ru/topics/222847/droynis-0.17.0)
- Ukrainian: [Mezha.net](https://mezha.net/eng/news/mezha-1ba92eaa6e0246c5f1b9dab6)
- Portuguese: [GD Eurisko](https://gd.eurisko.com.br/2026/11/08/droynis-o-app-gratuito-que-revela-falhas-de-seguranca-no-seu-android)
- Chinese: [驱动中国 (Qudong)](https://m.qudong.com/index.php/article/529105.html) · [Tencent News](https://news.qq.com/rain/a/20261109A0B0JO00)
- Turkish: [Teknoblog](https://www.teknoblog.com/droynis-android-guvenlik-90-kontrol)
- Czech: [ITTB.cz](https://ittb.cz/2026/11/08/mate-android-opravdu-zabezpeceny-bezplatna-aplikace-proveri-90-veci-ktere-mozna-prehlizite/)
- Lithuanian: [iBlog.lt](https://iblog.lt/gidai/droynis-tikrina-telefono-sauguma-bet-nustatymu-nekeicia/)
- Video (German, English subtitles): [CH3 on YouTube](https://www.youtube.com/watch?v=pE8tvQCQzJ0)

## More

- [docs/CHECKS.md](docs/CHECKS.md): every check and when it fails
- [docs/DESIGN.md](docs/DESIGN.md): how it works, and what Android allows
- [CONTRIBUTING.md](CONTRIBUTING.md): report a wrong result, translate, add a check
- [SECURITY.md](SECURITY.md): report a vulnerability privately
- [Droynis 1.0.0 Play Protect warning and follow-up](https://github.com/capitan0n/droynis/issues/17)

## Credits and license

Droynis is GPL-3.0-or-later ([LICENSE](LICENSE)), by Alexandros (capitan0n) ·
<https://github.com/capitan0n> · [capitan0n@protonmail.com](mailto:capitan0n@protonmail.com).
