package io.github.capitan0n.droynis.platform.shizuku

import android.os.IBinder
import android.os.ParcelFileDescriptor
import io.github.capitan0n.droynis.platform.HARDENING_COMMAND
import io.github.capitan0n.droynis.platform.SHELL_DUMPSYS_COMMANDS
import io.github.capitan0n.droynis.platform.TelephonyReader
import io.github.capitan0n.droynis.platform.UsageReader
import io.github.capitan0n.droynis.platform.root.RootConfigReader
import java.io.IOException
import java.io.Reader
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.system.exitProcess

/**
 * Droynis' read-only shell. Shizuku starts it in a process of its own that runs as the shell user
 * (as root when Shizuku itself was started with root), creates it by class name, and hands its
 * binder to the app.
 *
 * Every method runs one fixed, read-only command with checked arguments, or, for [telephony], a fixed
 * set of telephony getters. There is deliberately no general "run this" call, so whatever reaches this
 * binder can only ask for these reads. It runs outside the app process, so it must not use the app's
 * state; [TelephonyReader] keeps none.
 *
 * Failures reach the app as IllegalArgumentException or IllegalStateException, the exceptions a
 * binder call carries back.
 */
class ShellService : IShellService.Stub() {

    /** Shizuku calls this when it stops the service, for example when the app unbinds or dies. */
    override fun destroy() {
        exitProcess(0)
    }

    override fun readSetting(table: String?, key: String?, userId: Int): String? {
        require(table != null && table in TABLES) { "unknown settings table" }
        require(key != null && KEY.matches(key)) { "invalid settings key" }
        require(userId >= 0) { "invalid user" }
        val value = run(listOf(SETTINGS, "--user", userId.toString(), "get", table, key)).removeSuffix("\n")
        // `settings get` prints "null" for a key that is not set.
        return value.takeUnless { it == "null" }
    }

    override fun companionList(userId: Int): String {
        require(userId >= 0) { "invalid user" }
        return run(listOf("/system/bin/cmd", "companiondevice", "list", userId.toString()))
    }

    override fun wifiList(): String =
        run(listOf("/system/bin/cmd", "wifi", "list-networks"))

    override fun hardeningProperties(): String =
        run(listOf("/system/bin/sh", "-c", HARDENING_COMMAND))

    // Shizuku runs this getter in its own shell process. Android still checks the caller's permission.
    @android.annotation.SuppressLint("PrivateApi", "DiscouragedPrivateApi", "SoonBlockedPrivateApi", "BlockedPrivateApi")
    override fun oemUnlockSwitch(): String {
        val property = run(listOf("/system/bin/getprop", "sys.oem_unlock_allowed")).trim()
        if (property == "0" || property == "1") return property
        // Read only the user switch. The combined isOemUnlockAllowed() getter can also
        // synchronize the persistent data block and includes carrier restrictions.
        return try {
            val binder = Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java)
                .invoke(null, "oem_lock") as? IBinder ?: return ""
            val api = "android.service.oemlock.IOemLockService"
            val service = Class.forName("$api\$Stub").getMethod("asInterface", IBinder::class.java)
                .invoke(null, binder) ?: return ""
            when (Class.forName(api).getMethod("isOemUnlockAllowedByUser").invoke(service)) {
                true -> "user:1"
                false -> "user:0"
                else -> ""
            }
        } catch (e: ReflectiveOperationException) {
            if (e.cause is SecurityException) "user:denied" else ""
        } catch (_: SecurityException) {
            "user:denied"
        } catch (_: LinkageError) {
            ""
        }
    }

    override fun selinuxMode(): String = run(listOf(GETENFORCE)).trim()

    override fun telephony(): String = TelephonyReader.read()

    override fun usbDefault(): String = try {
        RootConfigReader.readUsbDefault()
    } catch (e: ReflectiveOperationException) {
        val cause = e.cause ?: e
        throw IllegalStateException("could not read saved USB functions: ${cause.javaClass.simpleName}")
    } catch (e: LinkageError) {
        throw IllegalStateException("the USB service getter is unavailable")
    }

    override fun usage(sinceMillis: Long): String {
        require(sinceMillis >= 0) { "invalid start time" }
        return UsageReader.read(sinceMillis)
    }

    /** Read straight from the file, no subprocess: it is a few hundred bytes the shell user can read. */
    override fun kernelCmdline(): String = try {
        java.io.File(PROC_CMDLINE).readText()
    } catch (e: IOException) {
        throw IllegalStateException("could not read $PROC_CMDLINE: ${e.message}")
    }

    override fun dumpsys(service: String?): ParcelFileDescriptor {
        val arguments = service?.let { SHELL_DUMPSYS_COMMANDS[it] } ?: throw IllegalArgumentException("dumpsys service not allowed")
        val process = start(listOf(DUMPSYS) + arguments, DUMPSYS_TIMEOUT_SECONDS)
        val (read, write) = try {
            ParcelFileDescriptor.createReliablePipe()
        } catch (e: IOException) {
            process.destroy()
            throw IllegalStateException("could not create a pipe: ${e.message}")
        }
        thread(name = "droynis-dumpsys", isDaemon = true) {
            val out = ParcelFileDescriptor.AutoCloseOutputStream(write)
            try {
                process.inputStream.use { it.copyTo(out) }
                val exit = process.waitFor()
                if (exit == 0) out.close()
                else write.closeWithError("dumpsys failed (exit $exit)")
            } catch (_: Exception) {
                // A failed command or broken pipe must not look like a completed dump.
                runCatching { write.closeWithError("dumpsys output interrupted") }
            } finally {
                process.destroy()
                runCatching { out.close() }
            }
        }
        // Returning it hands the read end to the app and closes this process's copy.
        return read
    }

    /** Starts the fixed [command] and kills it if it runs longer than [timeoutSeconds]. */
    private fun start(command: List<String>, timeoutSeconds: Long): Process {
        val process = try {
            ProcessBuilder(command).redirectErrorStream(true).start()
        } catch (e: IOException) {
            throw IllegalStateException("${command.first()} could not run: ${e.message}")
        }
        try {
            process.outputStream.close()
        } catch (e: IOException) {
            // Nothing is ever written to it; a failed close changes nothing.
        }
        // A hung command must not hold a binder thread for good.
        thread(name = "droynis-timeout", isDaemon = true) {
            try {
                if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) process.destroyForcibly()
            } catch (e: InterruptedException) {
                process.destroyForcibly()
            }
        }
        return process
    }

    /** Runs [command] to the end and returns what it printed; fails on a non-zero exit. */
    private fun run(command: List<String>): String {
        val process = start(command, COMMAND_TIMEOUT_SECONDS)
        try {
            val output = try {
                process.inputStream.bufferedReader().use(::readLimited)
            } catch (e: IOException) {
                throw IllegalStateException("could not read the output: ${e.message}")
            }
            val exit = process.waitFor()
            val name = command.first().substringAfterLast('/')
            check(exit == 0) { "$name exited with code $exit: ${output.trim().take(MAX_ERROR)}" }
            return output
        } catch (e: InterruptedException) {
            throw IllegalStateException("interrupted")
        } finally {
            process.destroy()
        }
    }

    private fun readLimited(reader: Reader): String {
        val text = StringBuilder()
        val buffer = CharArray(4096)
        while (true) {
            val n = reader.read(buffer)
            if (n < 0) return text.toString()
            text.appendRange(buffer, 0, n)
            check(text.length <= MAX_OUTPUT) { "output longer than $MAX_OUTPUT characters" }
        }
    }

    private companion object {
        const val SETTINGS = "/system/bin/settings"
        const val GETENFORCE = "/system/bin/getenforce"
        const val DUMPSYS = "/system/bin/dumpsys"
        const val PROC_CMDLINE = "/proc/cmdline"

        val TABLES = setOf("global", "secure", "system")

        /** Settings keys are lower case with digits and underscores; a few use dots or dashes. */
        val KEY = Regex("[a-z0-9_.-]{1,100}")

        const val COMMAND_TIMEOUT_SECONDS = 10L
        const val DUMPSYS_TIMEOUT_SECONDS = 30L
        const val MAX_OUTPUT = 64 * 1024
        const val MAX_ERROR = 200
    }
}
