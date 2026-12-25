/* Droynis v1.6.1 catalog, from docs/CHECKS.md */
window.DROYNIS_CHECKS = [
  {
    "id": "INTG-1010",
    "title": "Security patch age",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "the security patch is older than 90 days (critical when over a year old)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1011",
    "title": "Vendor and kernel patch level",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "the vendor or kernel patch is more than 90 days older than Android's (critical beyond a year)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1012",
    "title": "Google Play system update (Android 10+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the Google Play system update is older than 180 days (a warning when over a year old)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1013",
    "title": "Chip with an unfixable boot flaw",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the chip has a published boot ROM flaw no update can fix, such as Qualcomm's CVE-2026-25262 or MediaTek's kamakiri (a warning when the screen lock isn't a strong PIN or password)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1020",
    "title": "Storage encryption",
    "tier": "Base",
    "severity": "Critical",
    "failsWhen": "storage is unencrypted, or encrypted only with the default key",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1021",
    "title": "StrongBox security chip (Android 9+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the phone has no StrongBox security chip for keys",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1030",
    "title": "Advanced Protection (Android 16+)",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "Advanced Protection is off",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1031",
    "title": "Not managed by an organization",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "a device or profile owner manages this user, or an organization owns the phone (information only; a warning when the owner came from outside an app store)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1040",
    "title": "Bootloader lock",
    "tier": "Base",
    "severity": "Critical",
    "failsWhen": "the bootloader is unlocked or verified boot isn't passing (hardware key attestation, boot properties as a fallback)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1041",
    "title": "OEM unlocking",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the OEM unlocking switch is on (not applicable once the bootloader is unlocked)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1050",
    "title": "Root access",
    "tier": "Base",
    "severity": "Critical",
    "failsWhen": "an su binary is found or Droynis was given a root shell",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1060",
    "title": "Android build",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "it's a userdebug or eng build, signed with the public test keys, or ro.debuggable=1 (critical when ro.adb.secure=0 lets adb in without authorization)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1070",
    "title": "WebView updates",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "WebView hasn't been updated for more than 60 days, or its Chromium version is older than that",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1080",
    "title": "Time since restart",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the phone hasn't restarted for more than 7 days",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1090",
    "title": "Storage space",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "more than 80% of the internal storage is in use",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1091",
    "title": "Portable storage mounted",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (reports mounted portable storage and its unverified encryption state)",
    "category": "Device integrity",
    "statusNote": "Reports mounted portable storage and its unverified encryption state."
  },
  {
    "id": "INTG-1201",
    "title": "SELinux mode",
    "tier": "Shizuku",
    "severity": "Critical",
    "failsWhen": "SELinux is permissive or disabled",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1202",
    "title": "Spoofed boot properties",
    "tier": "Shizuku",
    "severity": "Warning",
    "failsWhen": "a boot property disagrees with the kernel command line or Android Keystore",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1301",
    "title": "Root modules",
    "tier": "Root",
    "severity": "Info",
    "failsWhen": "an enabled root module is installed (information only)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1302",
    "title": "Root boot code others can change",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "a boot script root runs, or a folder holding it, is not owned by root or is writable by others",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1303",
    "title": "Programs staged in shared temp",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "a script or executable is staged in /data/local/tmp",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1304",
    "title": "Memory address randomization (ASLR)",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "system-wide ASLR is partial (notice) or disabled (warning)",
    "category": "Device integrity"
  },
  {
    "id": "INTG-1305",
    "title": "Permissive SELinux domains",
    "tier": "Root",
    "severity": "Info",
    "failsWhen": "a permissive domain is configured (info for a recognized root-shell domain; warning for other domains or global permissive mode)",
    "category": "Device integrity"
  },
  {
    "id": "ACCS-2001",
    "title": "Secure lock screen",
    "tier": "Base",
    "severity": "Critical",
    "failsWhen": "no PIN, pattern or password is set",
    "category": "Access control"
  },
  {
    "id": "ACCS-2002",
    "title": "Screen timeout",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the screen stays on for more than 2 minutes",
    "category": "Access control"
  },
  {
    "id": "ACCS-2003",
    "title": "Password visibility",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "typed password characters are shown",
    "category": "Access control"
  },
  {
    "id": "ACCS-2004",
    "title": "Lock screen notifications",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "notification content is visible while the phone is locked",
    "category": "Access control"
  },
  {
    "id": "ACCS-2005",
    "title": "Stay awake while charging",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the screen never turns off, so never locks, while charging",
    "category": "Access control"
  },
  {
    "id": "ACCS-2006",
    "title": "Lock after screen timeout",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the phone stays unlocked for more than 30 seconds after the screen turns off",
    "category": "Access control"
  },
  {
    "id": "ACCS-2007",
    "title": "Screen lock strength (Android 10+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the screen lock is a pattern or a PIN with repeated or ordered digits",
    "category": "Access control"
  },
  {
    "id": "ACCS-2008",
    "title": "Notification history (Android 11+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "notification history is on, keeping 24 hours of notification text",
    "category": "Access control"
  },
  {
    "id": "ACCS-2009",
    "title": "Biometric unlock strength (Android 11+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the only biometric unlock set up is weak (Class 2), such as most camera-only face unlock",
    "category": "Access control"
  },
  {
    "id": "ACCS-2010",
    "title": "Developer options",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "developer options are on",
    "category": "Access control"
  },
  {
    "id": "ACCS-2011",
    "title": "USB debugging",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "adb over USB is on",
    "category": "Access control"
  },
  {
    "id": "ACCS-2012",
    "title": "Wireless debugging (Android 11+)",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "adb over Wi-Fi is on",
    "category": "Access control"
  },
  {
    "id": "ACCS-2013",
    "title": "USB debugging authorization timeout (Android 11+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "computers allowed for USB debugging keep their access for more than 7 days without connecting, or for good",
    "category": "Access control"
  },
  {
    "id": "ACCS-2014",
    "title": "Unlock required after app pinning",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "app pinning is on and unpinning does not require unlocking",
    "category": "Access control"
  },
  {
    "id": "ACCS-2015",
    "title": "Add users from the lock screen",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the lock-screen switch for adding users is on and the profile can add users",
    "category": "Access control"
  },
  {
    "id": "ACCS-2016",
    "title": "3GPP AT command blocking (Samsung)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "Samsung's AT-command blocking flag is explicitly off",
    "category": "Access control"
  },
  {
    "id": "ACCS-2020",
    "title": "Remote lock and erase",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "no known remote recovery service or device admin with lock and erase permissions is detected",
    "category": "Access control"
  },
  {
    "id": "ACCS-2021",
    "title": "Google theft protection (Android 10+)",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (theft protection settings cannot currently be verified)",
    "category": "Access control",
    "statusNote": "Theft protection settings cannot currently be verified."
  },
  {
    "id": "ACCS-2022",
    "title": "Parental supervision",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "Android reports active supervision or the Family Link profile owner is active (information only)",
    "category": "Access control",
    "addedIn": "1.5.0"
  },
  {
    "id": "ACCS-2101",
    "title": "Smart Lock and Extend Unlock",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a trust agent such as Smart Lock can keep the phone unlocked",
    "category": "Access control"
  },
  {
    "id": "ACCS-2102",
    "title": "Default USB configuration (Android 9+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a USB data mode is set as the default in Developer options",
    "category": "Access control"
  },
  {
    "id": "ACCS-2201",
    "title": "SIM card PIN (Android 11+)",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "a SIM in use has its PIN turned off",
    "category": "Access control"
  },
  {
    "id": "ACCS-2202",
    "title": "Device controls on the lock screen (Android 13+)",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "device controls can be used without unlocking the phone",
    "category": "Access control"
  },
  {
    "id": "ACCS-2301",
    "title": "Computers authorized for ADB",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "a computer has a saved ADB authorization",
    "category": "Access control"
  },
  {
    "id": "ACCS-2302",
    "title": "Magisk superuser prompt protections",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "user authentication or tapjacking protection is confirmed off for Magisk prompts",
    "category": "Access control"
  },
  {
    "id": "ACCS-2303",
    "title": "Wi-Fi networks trusted for wireless debugging (Android 11+)",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "a Wi-Fi access point has a saved wireless debugging approval",
    "category": "Access control"
  },
  {
    "id": "APPS-4001",
    "title": "Accessibility services",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "any accessibility service is enabled (a warning when its app came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4002",
    "title": "Device admin apps",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "a device admin you installed, or a device or profile owner, is active (a warning when it came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4003",
    "title": "Debuggable apps",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an installed app is debuggable",
    "category": "App security"
  },
  {
    "id": "APPS-4004",
    "title": "Apps from unknown sources",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an app came from outside a known app store",
    "category": "App security"
  },
  {
    "id": "APPS-4006",
    "title": "Keyboard apps",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "a third-party keyboard is enabled",
    "category": "App security"
  },
  {
    "id": "APPS-4007",
    "title": "Apps built for old Android",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "a user app targets Android 8.1 (API 27) or older",
    "category": "App security"
  },
  {
    "id": "APPS-4009",
    "title": "Apps that can send SMS",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an app other than your SMS app can send SMS (a warning when it came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4010",
    "title": "Autofill service (Android 9+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an autofill service from an app you installed is selected (a warning when it came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4011",
    "title": "Digital assistant app",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "the digital assistant is an app you installed (a warning when it came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4013",
    "title": "Apps that skip battery optimization",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "an app you installed may skip battery optimization (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4014",
    "title": "Google Play services",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "Google Play services is built into the system, with privileged access (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4015",
    "title": "App scanning (Play Protect)",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "the install-time app verifier, Play Protect scanning, or the separate ADB verification switch is off",
    "category": "App security"
  },
  {
    "id": "APPS-4016",
    "title": "Apps with Shizuku access",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an app other than Droynis may use Shizuku (a warning when it came from outside an app store, or Shizuku runs as root)",
    "category": "App security"
  },
  {
    "id": "APPS-4017",
    "title": "Profiles this scan doesn't cover",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "another profile shares this user, Droynis doesn't run in the phone's main user, or (ADB tier and up) the phone has another user or profile (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4018",
    "title": "Apps that allow unencrypted connections",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "an app you installed has network access and declares that it may connect without encryption (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4019",
    "title": "Apps that can run commands through Termux or Tasker",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "another app may run commands in Termux or start Tasker tasks (a warning when it came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4020",
    "title": "Apps with system permissions",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an app you installed holds WRITE_SECURE_SETTINGS, READ_LOGS, DUMP or INTERACT_ACROSS_USERS",
    "category": "App security"
  },
  {
    "id": "APPS-4021",
    "title": "Active spell checker",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (reports the enabled spell checker)",
    "category": "App security",
    "statusNote": "Reports the enabled spell checker."
  },
  {
    "id": "APPS-4022",
    "title": "Android backup status",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (reports the Android backup switch)",
    "category": "App security",
    "statusNote": "Reports the Android backup switch."
  },
  {
    "id": "APPS-4025",
    "title": "Apps sharing a name",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (lists groups of installed apps that share a visible name)",
    "category": "App security",
    "addedIn": "1.4.0",
    "statusNote": "Lists groups of installed apps that share a visible name."
  },
  {
    "id": "APPS-4102",
    "title": "Apps that can draw over other apps (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a user app may display over other apps",
    "category": "App security"
  },
  {
    "id": "APPS-4104",
    "title": "Apps that can install other apps (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a user app other than a known app store may install apps",
    "category": "App security"
  },
  {
    "id": "APPS-4105",
    "title": "Apps with usage access (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a user app has usage access",
    "category": "App security"
  },
  {
    "id": "APPS-4106",
    "title": "Apps that can change system settings (Android 10+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "a user app may change system settings (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4109",
    "title": "Apps that keep their permissions while unused (Android 11+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "a user app is exempt from having its permissions removed while unused (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4110",
    "title": "Printing services (Android 9+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "never (inventory of installed printing services and their switches)",
    "category": "App security",
    "statusNote": "Inventory of installed printing services and their switches."
  },
  {
    "id": "APPS-4111",
    "title": "Apps allowed to fake location (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a user app has mock location access",
    "category": "App security"
  },
  {
    "id": "APPS-4112",
    "title": "Apps allowed to show full-screen alerts (Android 14+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "never (reports apps with full-screen alert access)",
    "category": "App security",
    "statusNote": "Reports apps with full-screen alert access."
  },
  {
    "id": "APPS-4114",
    "title": "Do Not Disturb access (Android 10+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "never (lists direct Do Not Disturb grants for the current profile)",
    "category": "App security",
    "statusNote": "Lists direct Do Not Disturb grants for the current profile."
  },
  {
    "id": "APPS-4201",
    "title": "Passkey and password providers (Android 14+)",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "a passkey or password provider from an app you installed is turned on (a warning when it came from outside an app store)",
    "category": "App security"
  },
  {
    "id": "APPS-4203",
    "title": "Apps with companion-device associations (Android 15+)",
    "tier": "Shizuku",
    "severity": "Info",
    "failsWhen": "never (lists apps with companion-device associations in this profile)",
    "category": "App security",
    "addedIn": "1.5.0",
    "statusNote": "Lists apps with companion-device associations in this profile."
  },
  {
    "id": "APPS-4301",
    "title": "Apps with root access",
    "tier": "Root",
    "severity": "Warning",
    "failsWhen": "an app other than Droynis may get root",
    "category": "App security"
  },
  {
    "id": "APPS-4302",
    "title": "Root access over ADB",
    "tier": "Root",
    "severity": "Warning",
    "failsWhen": "Magisk allows ADB to request root, or the ADB shell has an unexpired Magisk 31.1 grant",
    "category": "App security"
  },
  {
    "id": "APPS-4303",
    "title": "Apps allowed to text premium numbers",
    "tier": "Root",
    "severity": "Warning",
    "failsWhen": "an app's Premium SMS access is set to Always allow",
    "category": "App security"
  },
  {
    "id": "APPS-4304",
    "title": "Hooking frameworks and module scope",
    "tier": "Root",
    "severity": "Info",
    "failsWhen": "LSPosed's policy test denies the required rule (information only)",
    "category": "App security"
  },
  {
    "id": "APPS-4305",
    "title": "MMS auto-download",
    "tier": "Root",
    "severity": "Info",
    "failsWhen": "MMS auto-download is on for an active SIM (information only)",
    "category": "App security",
    "addedIn": "1.4.0"
  },
  {
    "id": "APPS-4005",
    "title": "Notification access",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an app you installed has notification access (a warning when it came from outside an app store)",
    "category": "Privacy"
  },
  {
    "id": "APPS-4008",
    "title": "Apps that can read your SMS or call log",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "a user app can read SMS or the call log without a trusted default role (a warning when it came from outside an app store)",
    "category": "Privacy"
  },
  {
    "id": "APPS-4012",
    "title": "Apps with location all the time (Android 10+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an app you installed may use location all the time (a warning when it came from outside an app store)",
    "category": "Privacy"
  },
  {
    "id": "APPS-4023",
    "title": "Apps that request the Advertising ID",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "an app declares the Advertising ID permission (information only)",
    "category": "Privacy"
  },
  {
    "id": "APPS-4024",
    "title": "Advertising ID settings",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (Advertising ID state cannot currently be verified)",
    "category": "Privacy",
    "statusNote": "Advertising ID state cannot currently be verified."
  },
  {
    "id": "APPS-4026",
    "title": "Apps with photo library permissions",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (reports photo read grants and original-location permission)",
    "category": "Privacy",
    "addedIn": "1.5.0",
    "statusNote": "Reports photo read grants and original-location permission."
  },
  {
    "id": "APPS-4027",
    "title": "Apps requesting broad visibility of installed apps (Android 11+)",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (lists QUERY_ALL_PACKAGES and broad MAIN queries in user apps)",
    "category": "Privacy",
    "addedIn": "1.6.0",
    "statusNote": "Lists QUERY_ALL_PACKAGES and broad MAIN queries in user apps."
  },
  {
    "id": "APPS-4028",
    "title": "Apps requesting high-rate motion sensor access (Android 12+)",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (lists requests for high sampling rates on motion and position sensors)",
    "category": "Privacy",
    "addedIn": "1.6.0",
    "statusNote": "Lists requests for high sampling rates on motion and position sensors."
  },
  {
    "id": "APPS-4029",
    "title": "Older apps with local network access (Android 17+)",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (lists user apps targeting API 36 or lower with Internet and local network grants)",
    "category": "Privacy",
    "addedIn": "1.6.0",
    "statusNote": "Lists user apps targeting API 36 or lower with Internet and local network grants."
  },
  {
    "id": "APPS-4030",
    "title": "Link to Windows app and notification access",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (reports known Link to Windows packages and their notification access)",
    "category": "Privacy",
    "addedIn": "1.6.0",
    "statusNote": "Reports known Link to Windows packages and their notification access."
  },
  {
    "id": "APPS-4103",
    "title": "Apps with access to all files (Android 11+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a user app has all files access",
    "category": "Privacy"
  },
  {
    "id": "APPS-4107",
    "title": "Apps that can manage your media (Android 12+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "a user app may change or delete media without asking (information only)",
    "category": "Privacy"
  },
  {
    "id": "APPS-4113",
    "title": "Camera and microphone privacy switches (Android 12+)",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "never (reports the camera and microphone privacy switches)",
    "category": "Privacy",
    "statusNote": "Reports the camera and microphone privacy switches."
  },
  {
    "id": "APPS-4115",
    "title": "Apps with persistent folder access",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a user app has a persisted writable directory-tree grant from another provider",
    "category": "Privacy",
    "addedIn": "1.5.0"
  },
  {
    "id": "APPS-4116",
    "title": "Apps registered for motion sensors",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "never (lists current motion sensor registrations in this profile)",
    "category": "Privacy",
    "addedIn": "1.6.0",
    "statusNote": "Lists current motion sensor registrations in this profile."
  },
  {
    "id": "APPS-4202",
    "title": "Clipboard access alerts (Android 12+)",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "\"Show clipboard access\" is off, so apps read the clipboard silently",
    "category": "Privacy"
  },
  {
    "id": "SUSP-5001",
    "title": "Apps hiding from the app drawer",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an installed app turned its app drawer icon off, or shows a blank name or a transparent icon (critical when it came from outside an app store, or has accessibility, device admin or notification access)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5002",
    "title": "Hidden apps set up to run in the background",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an app that hides from the app drawer, or one without an icon from outside an app store, declares it starts at boot, runs foreground services, draws over other apps, shows full-screen pop-ups or skips battery limits (critical when it hides and came from outside an app store)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5003",
    "title": "Hidden apps showing screens",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an app that hides from the app drawer, or one without an icon from outside an app store, brought its own screen to the front in the last 7 days (critical when it hides and came from outside an app store)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5004",
    "title": "Apps installed by another app",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an app was installed by another app you installed that isn't an app store or an installer tool (directly installed stores with a recognized signing certificate are listed but not counted)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5005",
    "title": "Apps requesting accessibility, SMS and overlays",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "an installed app declares an accessibility service and asks for SMS and to draw over other apps (critical when it came from outside an app store and has both enabled accessibility and an SMS grant)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5006",
    "title": "Public test certificates and debug builds",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "a user app matches a public AOSP test certificate (warning) or is debuggable and uses the standard Android Debug certificate name",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5007",
    "title": "Known stalkerware and monitoring apps (inactive)",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "never (inactive by design)",
    "category": "Suspicious apps",
    "statusNote": "Inactive since 1.1.0. Droynis marks this check N/A and excludes it from the score."
  },
  {
    "id": "SUSP-5008",
    "title": "Apps using a built-in app's name",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "an app from outside an app store shows the same name as an app that came with the phone (a warning when that app is a core one, such as Settings or Google Play services)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5009",
    "title": "Apps posing as an app store",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "a user app uses the package name of an app store whose signing keys Droynis knows, but none of them (critical when it has installed other apps)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5101",
    "title": "Hidden apps running in the background (Android 10+)",
    "tier": "ADB",
    "severity": "Warning",
    "failsWhen": "an app that hides from the app drawer, or one without an icon from outside an app store, runs a service it started, or started a foreground service or drew over other apps in the last 7 days (critical when it hides and came from outside an app store)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5102",
    "title": "Background camera, microphone and location use (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "available AppOps records contain camera, microphone or location access by a user app in a background-classified UID state within the last 7 days (warning for camera or microphone)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5103",
    "title": "Apps that can record the screen without asking (Android 10+)",
    "tier": "ADB",
    "severity": "Warning",
    "failsWhen": "a user app may record or cast the screen without asking",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5104",
    "title": "Background SMS, call log and contacts use (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "available AppOps records contain SMS, call log or contacts access or SMS receipt by a user app in a background-classified UID state within the last 7 days (warning when it came from outside an app store)",
    "category": "Suspicious apps"
  },
  {
    "id": "SUSP-5105",
    "title": "Active screen capture",
    "tier": "ADB",
    "severity": "Warning",
    "failsWhen": "Android's MediaProjection service reports an active screen capture or mirroring session",
    "category": "Suspicious apps"
  },
  {
    "id": "NETW-3001",
    "title": "Private DNS (Android 9+)",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "Private DNS is inactive and no VPN is active",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3002",
    "title": "VPN",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "no VPN is active",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3003",
    "title": "User CA certificates",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "a user-installed CA certificate can intercept TLS",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3004",
    "title": "Bluetooth",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "Bluetooth is on",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3005",
    "title": "Wi-Fi security (Android 12+)",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "the phone is on an open or WEP Wi-Fi network",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3006",
    "title": "NFC",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "NFC is on",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3007",
    "title": "HTTP proxy",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "web traffic on Wi-Fi, mobile data or another network goes through an HTTP proxy",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3008",
    "title": "Location",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "Location is on",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3009",
    "title": "Wi-Fi and Bluetooth scanning",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "Wi-Fi or Bluetooth scanning is on",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3010",
    "title": "2G mobile networks",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "a SIM in use may connect to 2G networks",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3011",
    "title": "Secure NFC (Android 10+)",
    "tier": "Base",
    "severity": "Notice",
    "failsWhen": "NFC is on and works while the phone is locked",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3012",
    "title": "Added system CA certificates",
    "tier": "Base",
    "severity": "Warning",
    "failsWhen": "a CA certificate was added to the system store, which every app trusts (by a root module or a modified system)",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3013",
    "title": "Active tethering",
    "tier": "Base",
    "severity": "Info",
    "failsWhen": "the phone is sharing a connection (information only)",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3101",
    "title": "Wi-Fi MAC randomization (Android 10+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "the current Wi-Fi connection or a saved network uses the phone's own MAC address",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3102",
    "title": "Open Wi-Fi networks that join automatically (Android 11+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a saved open, Enhanced Open or WEP network joins automatically",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3103",
    "title": "Hotspot security (Android 11+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "the hotspot has no password (a warning), or doesn't turn off by itself when no device is connected",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3104",
    "title": "Hidden Wi-Fi networks (Android 11+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a saved Wi-Fi network is hidden, so the phone calls out its name when it looks for Wi-Fi",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3105",
    "title": "Saved Wi-Fi networks with broken encryption (Android 11+)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "a saved Wi-Fi network uses WEP",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3106",
    "title": "Call forwarding",
    "tier": "ADB",
    "severity": "Warning",
    "failsWhen": "a SIM in use forwards all calls to another number",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3107",
    "title": "Hotspot 2.0 (Passpoint)",
    "tier": "ADB",
    "severity": "Notice",
    "failsWhen": "Hotspot 2.0 (Passpoint) is enabled",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3108",
    "title": "Enterprise Wi-Fi server validation (Android 11+)",
    "tier": "ADB",
    "severity": "Warning",
    "failsWhen": "a saved enterprise Wi-Fi network is configured to skip server certificate validation",
    "category": "Network and radios",
    "addedIn": "1.4.0"
  },
  {
    "id": "NETW-3109",
    "title": "Paired Bluetooth wearables and LE connections",
    "tier": "ADB",
    "severity": "Info",
    "failsWhen": "never (reports observed Bluetooth pairings and available GATT connections)",
    "category": "Network and radios",
    "addedIn": "1.6.0",
    "statusNote": "Reports observed Bluetooth pairings and available GATT connections."
  },
  {
    "id": "NETW-3201",
    "title": "Always-on VPN lockdown",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "lockdown is off for an always-on VPN, or installed apps are exempt from lockdown",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3202",
    "title": "Mobile network encryption (Android 14+)",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "the phone accepts mobile connections without encryption (Require encryption is off)",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3203",
    "title": "Mobile network security alerts (Android 15+)",
    "tier": "Shizuku",
    "severity": "Notice",
    "failsWhen": "the phone doesn't warn about signs of a fake cell tower (Network notifications are off)",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3301",
    "title": "Apps listening on the network",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "a user app accepts connections from the network",
    "category": "Network and radios"
  },
  {
    "id": "NETW-3302",
    "title": "Quick Share visibility",
    "tier": "Root",
    "severity": "Notice",
    "failsWhen": "Quick Share (Nearby Share) is visible to everyone nearby",
    "category": "Network and radios"
  }
];
