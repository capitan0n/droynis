package io.github.capitan0n.droynis.checks.root

import io.github.capitan0n.droynis.checks.base.Keyguard
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.core.Reading

/** The root manager that answers `su`. */
enum class RootManager(val label: String) {
    MAGISK("Magisk"),
    KERNELSU("KernelSU"),
    APATCH("APatch"),
    OTHER("an unknown root manager"),
}

/** Socket tables in `/proc/net`, which apps can't read since Android 10. */
enum class ProcNet(val file: String, val protocol: String) {
    TCP("tcp", "TCP"),
    TCP6("tcp6", "TCP"),
    UDP("udp", "UDP"),
    UDP6("udp6", "UDP"),
}

/** MMS auto-download switches for one active subscription in the default SMS app. */
data class MmsAutoDownloadSetting(val subscriptionId: Int, val enabled: Boolean?, val whileRoaming: Boolean?)

/**
 * Fixed, read-only reads through a root shell. Every command is a constant in the platform: no
 * method takes a path or a command, so nothing can make the shell run anything else.
 */
interface RootShellProbe {
    /** `/data/misc/adb/adb_keys`, one public key per line; `Value(null)` when the file doesn't exist. */
    fun adbKeys(): Reading<String?>

    /** Android's wireless debugging keystore as text, or `Value(null)` when there is no saved file. */
    fun adbWifiKeystore(): Reading<String?>

    /** Installed root modules, in the format [RootModules.parse] reads. */
    fun modules(): Reading<String>

    fun manager(): Reading<RootManager>

    /** Version code from the running Magisk daemon. */
    fun magiskVersion(): Reading<Int>

    /** Magisk's version-dependent default when its Zygisk switch has no saved value. */
    fun zygiskDefault(): Reading<Boolean>

    /** Saved overlay-protection switch in the confirmed Magisk manager's preferences. */
    fun tapjackingProtection(): Reading<Boolean>

    /** LSPosed/Vector identity, saved module scopes, and the LSPosed-only policy probe. */
    fun lsposed(): Reading<String>

    /** `magisk --sqlite "SELECT uid, policy, until FROM policies"`; Magisk only. */
    fun magiskPolicies(): Reading<String>

    /** `magisk --sqlite "SELECT key, value FROM settings"`, one `key=…|value=…` per line; Magisk only. */
    fun magiskSettings(): Reading<String>

    /**
     * `magisk --sqlite "SELECT key, value FROM strings"`, one `key=…|value=…` per line; Magisk only.
     * Its `requester` row holds the package name the Magisk app was hidden under ("Hide the Magisk
     * app"); there is no such row while the app keeps its own name.
     */
    fun magiskStrings(): Reading<String>

    /**
     * The boot scripts root runs under `/data/adb` and the directories that hold them, each as a
     * line `D|F <octal-perms> <owner> <path>` ([BootScripts] reads it). Covers `service.d`,
     * `post-fs-data.d` and each module's `post-fs-data.sh`/`service.sh`.
     */
    fun bootScripts(): Reading<String>

    /**
     * What is staged in `/data/local/tmp`, each entry as `D|F <octal-perms> <owner> <size> <mtime> <path>`
     * ([TempFiles] reads it).
     */
    fun tempFiles(): Reading<String>

    /** `/proc/sys/kernel/randomize_va_space`: 0 off, 1 partial, 2 full. */
    fun aslr(): Reading<String>

    /** Complete live-policy permissive-domain inventory; an unreadable inventory is never empty. */
    fun permissiveDomains(): Reading<String>

    /** The contents of `/proc/net/<file>`; `Unsupported` when the kernel has no such table. */
    fun procNet(table: ProcNet): Reading<String>

    /**
     * `/data/misc/sms/premium_sms_policy.xml` as text (binary XML converted with `abx2xml`), in the
     * format [PremiumSmsPolicies.parse] reads; `Value(null)` when the file doesn't exist.
     */
    fun premiumSmsPolicy(): Reading<String?>

    /** The default SMS app's MMS preferences. No texts, attachments, or account details. */
    fun mmsAutoDownload(): Reading<List<MmsAutoDownloadSetting>>

    /**
     * Google Play services' Quick Share settings for this user: each
     * `/data/user/<user>/com.google.android.gms/shared_prefs/nearbysharing*.xml` as text after a
     * [QuickSharePrefs.FILE] line, in the format [QuickSharePrefs.parse] reads; `Value(null)` when Play
     * services has no settings folder.
     */
    fun quickShareSettings(): Reading<String?>
}

/** Everything the root-tier checks read. Implemented by :platform-android. */
interface RootProbes {
    val keyguard: Keyguard
    val root: RootShellProbe
    val packages: PackageInventory
}
