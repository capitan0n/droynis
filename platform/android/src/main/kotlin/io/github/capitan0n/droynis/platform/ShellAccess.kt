package io.github.capitan0n.droynis.platform

import io.github.capitan0n.droynis.checks.shizuku.PrivilegedShell
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.platform.root.RootShell
import io.github.capitan0n.droynis.platform.shizuku.ShizukuShell

/** The fixed reads both privileged shells offer: Shizuku's shell user and root. */
interface ShellAccess {
    /** True while the shell can answer right now. */
    val isReady: Boolean

    /** `settings get` as the shell, which Android never redacts or denies. */
    fun readSetting(table: String, key: String): Reading<String?>

    fun companionList(): Reading<String>

    fun wifiList(): Reading<String>

    fun oemUnlockSwitch(): Reading<String?>

    fun selinuxMode(): Reading<String>

    /** `/proc/cmdline`: the boot parameters the bootloader passed, which apps can't read. */
    fun kernelCmdline(): Reading<String>

    /** `dumpsys <command>` for an allowlisted command: a service name, or one with fixed arguments such as "activity services". */
    fun dumpsys(service: String): Reading<String>

    /** [TelephonyReader]'s read, run as this shell's user. */
    fun telephony(): Reading<String>

    /** [UsageReader]'s read since [sinceMillis] (epoch milliseconds), run as this shell's user. */
    fun usage(sinceMillis: Long): Reading<String>
}

/**
 * Picks the shell to read through: Shizuku while connected, as it has the fewest rights, else root
 * while its shell is open.
 */
internal class ShellRouter(
    private val shizuku: ShizukuShell,
    private val root: RootShell,
) : PrivilegedShell {

    fun active(): ShellAccess? = when {
        shizuku.isReady -> shizuku
        root.isReady -> root
        else -> null
    }

    fun companionPackages(): Reading<Set<String>> {
        val shell = if (shizuku.isReady) readCompanionPackages(shizuku) else null
        if (shell is Reading.Value) return shell
        if (root.isReady) return readCompanionPackages(root)
        return shell ?: Reading.Unavailable("neither Shizuku nor root is connected", Source("Android companion-device service"))
    }

    private fun readCompanionPackages(shell: ShellAccess): Reading<Set<String>> = when (val read = shell.companionList()) {
        is Reading.Value -> activeCompanionPackages(read.value)?.let { Reading.Value(it, read.source) }
            ?: Reading.Unavailable("unrecognized companion association table", read.source)
        is Reading.Unsupported -> read
        is Reading.Unavailable -> Reading.Unavailable("companion association query failed", read.source)
    }

    fun oemUnlockSwitch(): Reading<String?> {
        val shell = if (shizuku.isReady) shizuku.oemUnlockSwitch() else null
        if (shell is Reading.Value && shell.value in setOf("0", "1")) return shell
        if (root.isReady) return root.oemUnlockSwitch()
        return shell ?: Reading.Unavailable("neither Shizuku nor root is connected", Source("getprop sys.oem_unlock_allowed"))
    }

    override fun selinuxMode(): Reading<String> =
        active()?.selinuxMode() ?: Reading.Unavailable("neither Shizuku nor root is connected", Source("getenforce"))

    override fun kernelCmdline(): Reading<String> {
        val shell = if (shizuku.isReady) shizuku.kernelCmdline() else null
        if (shell is Reading.Value) return shell
        if (root.isReady) return root.kernelCmdline()
        return shell ?: Reading.Unavailable("neither Shizuku nor root is connected", Source("/proc/cmdline"))
    }

    fun telephony(): Reading<String> =
        active()?.telephony() ?: Reading.Unavailable("neither Shizuku nor root is connected", Source("telephony service"))

    fun usage(sinceMillis: Long): Reading<String> =
        active()?.usage(sinceMillis) ?: Reading.Unavailable("neither Shizuku nor root is connected", Source("usage stats service"))
}
