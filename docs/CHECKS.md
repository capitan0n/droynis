# Droynis checks

<!-- Generated from the check definitions by CatalogDocTest. Don't edit by hand: after
     changing a check, run UPDATE_CHECKS_DOC=1 ./gradlew :checks-adb:test -->

150 checks. Each one's full explanation and fix are in the app: tap the check.

- A check passes only on a value it read. Unverified results are marked Unknown or Not available.
- A failure weighs by severity (critical 10, warning 5, notice 2, info 0); any critical failure caps the score at 40.
- Higher tiers need setup ([README](../README.md#tiers)) and also run every check of the tiers before them.

| Category | Base | ADB | Shizuku | Root | All |
|---|---|---|---|---|---|
| [Device integrity](#device-integrity) | 21 | 1 | 2 | 5 | 29 |
| [Access control](#access-control) | 20 | 2 | 2 | 3 | 27 |
| [App security](#app-security) | 20 | 9 | 2 | 5 | 36 |
| [Privacy](#privacy) | 10 | 6 | 1 | – | 17 |
| [Suspicious apps](#suspicious-apps) | 9 | 5 | – | – | 14 |
| [Network and radios](#network-and-radios) | 13 | 9 | 3 | 2 | 27 |
| **All** | 93 | 32 | 10 | 15 | 150 |

## Device integrity

| ID | Check | Tier | Severity | Fails when |
|---|---|---|---|---|
| INTG-1010 | Security patch age | Base | Warning | the security patch is older than 90 days (critical when over a year old) |
| INTG-1011 | Vendor and kernel patch level | Base | Warning | the vendor or kernel patch is more than 90 days older than Android's (critical beyond a year) |
| INTG-1012 | Google Play system update (Android 10+) | Base | Notice | the Google Play system update is older than 180 days (a warning when over a year old) |
| INTG-1013 | Chip with an unfixable boot flaw | Base | Notice | the chip has a published boot ROM flaw no update can fix, such as Qualcomm's CVE-2026-25262 or MediaTek's kamakiri (a warning when the screen lock isn't a strong PIN or password) |
| INTG-1020 | Storage encryption | Base | Critical | storage is unencrypted, or encrypted only with the default key |
| INTG-1021 | StrongBox security chip (Android 9+) | Base | Notice | the phone has no StrongBox security chip for keys |
| INTG-1030 | Advanced Protection (Android 16+) | Base | Info | Advanced Protection is off |
| INTG-1031 | Not managed by an organization | Base | Info | a device or profile owner manages this user, or an organization owns the phone (information only; a warning when the owner came from outside an app store) |
| INTG-1040 | Bootloader lock | Base | Critical | the bootloader is unlocked or verified boot isn't passing (hardware key attestation, boot properties as a fallback) |
| INTG-1041 | OEM unlocking | Base | Notice | the OEM unlocking switch is on (not applicable once the bootloader is unlocked) |
| INTG-1050 | Root access | Base | Critical | an su binary is found or Droynis was given a root shell |
| INTG-1060 | Android build | Base | Warning | it's a userdebug or eng build, signed with the public test keys, or ro.debuggable=1 (critical when ro.adb.secure=0 lets adb in without authorization) |
| INTG-1061 | Privileged app permission allowlist | Base | Info | never (reports the allowlist enforcement mode) |
| INTG-1062 | Storage metadata encryption (Android 9+) | Base | Info | never (reports metadata encryption evidence) |
| INTG-1063 | Partition verification (dm-verity) | Base | Info | never (reports dm-verity mode or active targets) |
| INTG-1064 | Compiled system code verification (odsign) (Android 12+) | Base | Info | never (reports odsign completion and result) |
| INTG-1065 | Memory Tagging Extension (MTE) (Android 13+) | Base | Info | never (reports MTE boot controls and selected overrides) |
| INTG-1070 | WebView updates | Base | Warning | WebView hasn't been updated for more than 60 days, or its Chromium version is older than that |
| INTG-1080 | Time since restart | Base | Info | never (reports time since restart) |
| INTG-1090 | Storage space | Base | Notice | more than 80% of the internal storage is in use |
| INTG-1091 | Portable storage mounted | Base | Info | never (reports mounted portable storage and its unverified encryption state) |
| INTG-1101 | Android Safety Center (Android 13+) | ADB | Info | never (reports Safety Center availability) |
| INTG-1201 | SELinux mode | Shizuku | Critical | SELinux is permissive or disabled |
| INTG-1202 | Spoofed boot properties | Shizuku | Warning | a boot property disagrees with the kernel command line or Android Keystore |
| INTG-1301 | Root modules | Root | Info | an enabled root module is installed (information only) |
| INTG-1302 | Root boot code others can change | Root | Notice | a boot script root runs, or a folder holding it, is not owned by root or is writable by others |
| INTG-1303 | Programs staged in shared temp | Root | Notice | a script or executable is staged in /data/local/tmp |
| INTG-1304 | Memory address randomization (ASLR) | Root | Notice | system-wide ASLR is partial (notice) or disabled (warning) |
| INTG-1305 | Permissive SELinux domains | Root | Info | a permissive domain is configured (info for a recognized root-shell domain; warning for other domains or global permissive mode) |

## Access control

| ID | Check | Tier | Severity | Fails when |
|---|---|---|---|---|
| ACCS-2001 | Secure lock screen | Base | Critical | no PIN, pattern or password is set |
| ACCS-2002 | Screen timeout | Base | Notice | the screen stays on for more than 2 minutes |
| ACCS-2003 | Password visibility | Base | Notice | typed password characters are shown |
| ACCS-2004 | Lock screen notifications | Base | Notice | notification content is visible while the phone is locked |
| ACCS-2005 | Stay awake while charging | Base | Notice | the screen never turns off, so never locks, while charging |
| ACCS-2006 | Lock after screen timeout | Base | Notice | the phone stays unlocked for more than 30 seconds after the screen turns off |
| ACCS-2007 | Screen lock strength (Android 10+) | Base | Notice | the screen lock is a pattern or a PIN with repeated or ordered digits |
| ACCS-2008 | Notification history (Android 11+) | Base | Notice | notification history is on, keeping 24 hours of notification text |
| ACCS-2009 | Biometric unlock strength (Android 11+) | Base | Notice | the only biometric unlock set up is weak (Class 2), such as most camera-only face unlock |
| ACCS-2010 | Developer options | Base | Info | never (reports the Developer options state) |
| ACCS-2011 | USB debugging | Base | Warning | adb over USB is on |
| ACCS-2012 | Wireless debugging (Android 11+) | Base | Warning | adb over Wi-Fi is on |
| ACCS-2013 | USB debugging authorization timeout (Android 11+) | Base | Notice | computers allowed for USB debugging keep their access for more than 7 days without connecting, or for good |
| ACCS-2014 | Unlock required after app pinning | Base | Notice | app pinning is on and unpinning does not require unlocking |
| ACCS-2015 | Add users from the lock screen | Base | Notice | the lock-screen switch for adding users is on and the profile can add users |
| ACCS-2016 | 3GPP AT command blocking (Samsung) | Base | Notice | Samsung's AT-command blocking flag is explicitly off |
| ACCS-2017 | Screen sharing protections (Android 15+) | Base | Info | never (reports the screen sharing protection override) |
| ACCS-2020 | Remote lock and erase | Base | Notice | no known remote recovery service or device admin with lock and erase permissions is detected |
| ACCS-2021 | Theft Detection Lock (Android 10+) | Base | Info | a supported device explicitly reports Theft Detection Lock off |
| ACCS-2022 | Parental supervision | Base | Info | Android reports active supervision or the Family Link profile owner is active (information only) |
| ACCS-2101 | Smart Lock and Extend Unlock | ADB | Notice | a trust agent reports granting trust or an active unlock is running |
| ACCS-2102 | Default USB configuration (Android 9+) | ADB | Notice | a USB data mode is set as the default in Developer options |
| ACCS-2201 | SIM card PIN (Android 11+) | Shizuku | Notice | a SIM in use has its PIN turned off |
| ACCS-2202 | Device controls on the lock screen (Android 13+) | Shizuku | Notice | device controls can be used without unlocking the phone |
| ACCS-2301 | Computers authorized for ADB | Root | Notice | a computer has a saved ADB authorization |
| ACCS-2302 | Magisk superuser prompt protections | Root | Notice | user authentication or tapjacking protection is confirmed off for Magisk prompts |
| ACCS-2303 | Wi-Fi networks trusted for wireless debugging (Android 11+) | Root | Notice | a Wi-Fi access point has a saved wireless debugging approval |

## App security

| ID | Check | Tier | Severity | Fails when |
|---|---|---|---|---|
| APPS-4001 | Accessibility services | Base | Notice | any accessibility service is enabled (a warning when its app came from outside an app store) |
| APPS-4002 | Device admin apps | Base | Notice | a device admin you installed, or a device or profile owner, is active (a warning when it came from outside an app store) |
| APPS-4003 | Debuggable apps | Base | Warning | an installed app is debuggable |
| APPS-4004 | Apps from unknown sources | Base | Notice | an app came from outside a known app store |
| APPS-4006 | Keyboard apps | Base | Notice | a third-party keyboard is enabled |
| APPS-4007 | Apps built for old Android | Base | Notice | a user app targets Android 8.1 (API 27) or older |
| APPS-4009 | Apps that can send SMS | Base | Notice | an app other than your SMS app can send SMS (a warning when it came from outside an app store) |
| APPS-4010 | Autofill service (Android 9+) | Base | Notice | an autofill service from an app you installed is selected (a warning when it came from outside an app store) |
| APPS-4011 | Digital assistant app | Base | Notice | the digital assistant is an app you installed (a warning when it came from outside an app store) |
| APPS-4013 | Apps that skip battery optimization | Base | Info | never (lists user apps that skip battery optimization) |
| APPS-4014 | Google Play services | Base | Info | never (reports Google Play services status and privileges) |
| APPS-4015 | App scanning (Play Protect) | Base | Warning | the verifier or the ADB verification switch is off, or verification consent was declined |
| APPS-4016 | Apps with Shizuku access | Base | Notice | an app other than Droynis may use Shizuku (a warning when it came from outside an app store, or Shizuku runs as root) |
| APPS-4017 | Profiles this scan doesn't cover | Base | Info | another profile shares this user, Droynis doesn't run in the phone's main user, or (ADB tier and up) the phone has another user or profile (information only) |
| APPS-4018 | Apps that allow unencrypted connections | Base | Info | an app you installed has network access and declares that it may connect without encryption (information only) |
| APPS-4019 | Apps that can run commands through Termux or Tasker | Base | Notice | another app may run commands in Termux or start Tasker tasks (a warning when it came from outside an app store) |
| APPS-4020 | Apps with system permissions | Base | Warning | an app you installed holds WRITE_SECURE_SETTINGS, READ_LOGS, DUMP or INTERACT_ACROSS_USERS |
| APPS-4021 | Active spell checker | Base | Info | never (reports the enabled spell checker) |
| APPS-4022 | Android backup status | Base | Info | never (reports the Android backup switch) |
| APPS-4025 | Apps sharing a name | Base | Info | never (lists groups of installed apps that share a visible name) |
| APPS-4102 | Apps that can draw over other apps (Android 10+) | ADB | Notice | a user app may display over other apps |
| APPS-4104 | Apps that can install other apps (Android 10+) | ADB | Notice | a user app other than a known app store may install apps |
| APPS-4105 | Apps with usage access (Android 10+) | ADB | Notice | a user app has usage access |
| APPS-4106 | Apps that can change system settings (Android 10+) | ADB | Info | a user app may change system settings (information only) |
| APPS-4109 | Apps that keep their permissions while unused (Android 11+) | ADB | Info | a user app is exempt from having its permissions removed while unused (information only) |
| APPS-4110 | Printing services (Android 9+) | ADB | Info | never (inventory of installed printing services and their switches) |
| APPS-4111 | Apps allowed to fake location (Android 10+) | ADB | Notice | a user app has mock location access |
| APPS-4112 | Apps allowed to show full-screen alerts (Android 14+) | ADB | Info | never (reports apps with full-screen alert access) |
| APPS-4114 | Do Not Disturb access (Android 10+) | ADB | Info | never (lists direct Do Not Disturb grants for the current profile) |
| APPS-4201 | Passkey and password providers (Android 14+) | Shizuku | Notice | a passkey or password provider from an app you installed is turned on (a warning when it came from outside an app store) |
| APPS-4203 | Apps with companion-device associations (Android 15+) | Shizuku | Info | never (lists apps with companion-device associations in this profile) |
| APPS-4301 | Apps with root access | Root | Warning | an app other than Droynis may get root |
| APPS-4302 | Root access over ADB | Root | Warning | Magisk allows ADB to request root, or the ADB shell has an unexpired Magisk 31.1 grant |
| APPS-4303 | Apps allowed to text premium numbers | Root | Warning | an app's Premium SMS access is set to Always allow |
| APPS-4304 | Hooking frameworks and module scope | Root | Info | LSPosed's policy test denies the required rule (information only) |
| APPS-4305 | MMS auto-download | Root | Info | MMS auto-download is on for an active SIM (information only) |

## Privacy

| ID | Check | Tier | Severity | Fails when |
|---|---|---|---|---|
| APPS-4005 | Notification access | Base | Notice | an app you installed has notification access (a warning when it came from outside an app store) |
| APPS-4008 | Apps that can read your SMS or call log | Base | Notice | a user app can read SMS or the call log without a trusted default role (a warning when it came from outside an app store) |
| APPS-4012 | Apps with location all the time (Android 10+) | Base | Notice | an app you installed may use location all the time (a warning when it came from outside an app store) |
| APPS-4023 | Apps that request the Advertising ID | Base | Info | an app declares the Advertising ID permission (information only) |
| APPS-4024 | Advertising ID settings | Base | Info | never (Advertising ID state cannot currently be verified) |
| APPS-4026 | Apps with photo library permissions | Base | Info | never (reports photo read grants and original-location permission) |
| APPS-4027 | Apps requesting broad visibility of installed apps (Android 11+) | Base | Info | never (lists QUERY_ALL_PACKAGES and broad MAIN queries in user apps) |
| APPS-4028 | Apps requesting high-rate motion sensor access (Android 12+) | Base | Info | never (lists requests for high sampling rates on motion and position sensors) |
| APPS-4029 | Older apps with local network access (Android 17+) | Base | Info | never (lists user apps targeting API 36 or lower with Internet and local network grants) |
| APPS-4030 | Link to Windows app and notification access | Base | Info | never (reports known Link to Windows packages and their notification access) |
| APPS-4103 | Apps with access to all files (Android 11+) | ADB | Notice | a user app has all files access |
| APPS-4107 | Apps that can manage your media (Android 12+) | ADB | Info | a user app may change or delete media without asking (information only) |
| APPS-4113 | Camera and microphone privacy switches (Android 12+) | ADB | Info | never (reports the camera and microphone privacy switches) |
| APPS-4115 | Apps with persistent folder access | ADB | Notice | a user app has a persisted writable directory-tree grant from another provider |
| APPS-4116 | Apps registered for motion sensors | ADB | Info | never (lists current motion sensor registrations in this profile) |
| APPS-4117 | Unknown tracker alerts (Android 13+) | ADB | Info | never (reports tracker alerts and the switch when available) |
| APPS-4202 | Clipboard access alerts (Android 12+) | Shizuku | Notice | "Show clipboard access" is off, so apps read the clipboard silently |

## Suspicious apps

| ID | Check | Tier | Severity | Fails when |
|---|---|---|---|---|
| SUSP-5001 | Apps hiding from the app drawer | Base | Warning | an installed app turned its app drawer icon off, or shows a blank name or a transparent icon (critical when it came from outside an app store, or has accessibility, device admin or notification access) |
| SUSP-5002 | Hidden apps set up to run in the background | Base | Warning | an app that hides from the app drawer, or one without an icon from outside an app store, declares it starts at boot, runs foreground services, draws over other apps, shows full-screen pop-ups or skips battery limits (critical when it hides and came from outside an app store) |
| SUSP-5003 | Hidden apps showing screens | Base | Warning | an app that hides from the app drawer, or one without an icon from outside an app store, brought its own screen to the front in the last 7 days (critical when it hides and came from outside an app store) |
| SUSP-5004 | Apps installed by another app | Base | Warning | an app was installed by another app you installed that isn't an app store or an installer tool (directly installed stores with a recognized signing certificate are listed but not counted) |
| SUSP-5005 | Apps requesting accessibility, SMS and overlays | Base | Warning | an installed app declares an accessibility service and asks for SMS and to draw over other apps (critical when it came from outside an app store and has both enabled accessibility and an SMS grant) |
| SUSP-5006 | Public test certificates and debug builds | Base | Notice | a user app matches a public AOSP test certificate (warning) or is debuggable and uses the standard Android Debug certificate name |
| SUSP-5007 | Known stalkerware and monitoring apps (inactive) | Base | Info | never (inactive by design) |
| SUSP-5008 | Apps using a built-in app's name | Base | Notice | an app from outside an app store shows the same name as an app that came with the phone (a warning when that app is a core one, such as Settings or Google Play services) |
| SUSP-5009 | Apps posing as an app store | Base | Warning | a user app uses the package name of an app store whose signing keys Droynis knows, but none of them (critical when it has installed other apps) |
| SUSP-5101 | Hidden apps running in the background (Android 10+) | ADB | Warning | an app that hides from the app drawer, or one without an icon from outside an app store, runs a service it started, or started a foreground service or drew over other apps in the last 7 days (critical when it hides and came from outside an app store) |
| SUSP-5102 | Background camera, microphone and location use (Android 10+) | ADB | Notice | available AppOps records contain camera, microphone or location access by a user app in a background-classified UID state within the last 7 days (warning for camera or microphone) |
| SUSP-5103 | Apps that can record the screen without asking (Android 10+) | ADB | Warning | a user app may record or cast the screen without asking |
| SUSP-5104 | Background SMS, call log and contacts use (Android 10+) | ADB | Notice | available AppOps records contain SMS, call log or contacts access or SMS receipt by a user app in a background-classified UID state within the last 7 days (warning when it came from outside an app store) |
| SUSP-5105 | Active screen capture | ADB | Warning | Android's MediaProjection service reports an active screen capture or mirroring session |

## Network and radios

| ID | Check | Tier | Severity | Fails when |
|---|---|---|---|---|
| NETW-3001 | Private DNS (Android 9+) | Base | Warning | Private DNS is inactive and no VPN is active |
| NETW-3002 | VPN | Base | Info | no VPN is active |
| NETW-3003 | User CA certificates | Base | Warning | a user-installed CA certificate can intercept TLS |
| NETW-3004 | Bluetooth | Base | Info | never (reports the Bluetooth state) |
| NETW-3005 | Wi-Fi security (Android 12+) | Base | Warning | the phone is on an open or WEP Wi-Fi network |
| NETW-3006 | NFC | Base | Info | NFC is on |
| NETW-3007 | HTTP proxy | Base | Warning | web traffic on Wi-Fi, mobile data or another network goes through an HTTP proxy |
| NETW-3008 | Location | Base | Info | never (reports the Location switch) |
| NETW-3009 | Wi-Fi and Bluetooth scanning | Base | Notice | Wi-Fi or Bluetooth scanning is on |
| NETW-3010 | 2G mobile networks | Base | Notice | a SIM in use may connect to 2G networks |
| NETW-3011 | Secure NFC (Android 10+) | Base | Notice | NFC is on and works while the phone is locked |
| NETW-3012 | Added system CA certificates | Base | Warning | a CA certificate was added to the system store, which every app trusts (by a root module or a modified system) |
| NETW-3013 | Active tethering | Base | Info | the phone is sharing a connection (information only) |
| NETW-3101 | Wi-Fi MAC randomization (Android 10+) | ADB | Notice | the current Wi-Fi connection or a saved network uses the phone's own MAC address |
| NETW-3102 | Open Wi-Fi networks that join automatically (Android 11+) | ADB | Notice | a saved open, Enhanced Open or WEP network joins automatically |
| NETW-3103 | Hotspot security (Android 11+) | ADB | Notice | the hotspot has no password (a warning), or doesn't turn off by itself when no device is connected |
| NETW-3104 | Hidden Wi-Fi networks (Android 11+) | ADB | Notice | a saved Wi-Fi network is hidden, so the phone calls out its name when it looks for Wi-Fi |
| NETW-3105 | Saved Wi-Fi networks with broken encryption (Android 11+) | ADB | Notice | a saved Wi-Fi network uses WEP |
| NETW-3106 | Call forwarding | ADB | Warning | a SIM in use forwards all calls to another number |
| NETW-3107 | Hotspot 2.0 (Passpoint) | ADB | Info | never (reports the Hotspot 2.0 switch) |
| NETW-3108 | Enterprise Wi-Fi server validation (Android 11+) | ADB | Warning | a saved enterprise Wi-Fi network is configured to skip server certificate validation |
| NETW-3109 | Paired Bluetooth wearables and LE connections | ADB | Info | never (reports observed Bluetooth pairings and available GATT connections) |
| NETW-3201 | Always-on VPN lockdown | Shizuku | Notice | lockdown is off for an always-on VPN, or installed apps are exempt from lockdown |
| NETW-3202 | Mobile network encryption (Android 14+) | Shizuku | Notice | the phone accepts mobile connections without encryption (Require encryption is off) |
| NETW-3203 | Mobile network security alerts (Android 15+) | Shizuku | Notice | the phone doesn't warn about signs of a fake cell tower (Network notifications are off) |
| NETW-3301 | Apps listening on the network | Root | Notice | a user app accepts connections from the network |
| NETW-3302 | Quick Share visibility | Root | Notice | Quick Share (Nearby Share) is visible to everyone nearby |
