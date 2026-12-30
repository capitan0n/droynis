package io.github.capitan0n.droynis.platform

import android.os.Process
import io.github.capitan0n.droynis.checks.adb.Dumpsys
import io.github.capitan0n.droynis.checks.adb.appOpsForProfile
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import java.io.Reader
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Fixed read-only dumps with short service-side deadlines, shared by every privilege route. */
internal val SHORT_DUMPSYS_COMMANDS = mapOf(
    "safety_center" to listOf("-t", "2", "safety_center"),
    "contextual_mode" to listOf("-t", "3", "contextual_mode"),
    "sensorservice" to listOf("-t", "1", "sensorservice"),
    "bluetooth_manager" to listOf("-t", "2", "bluetooth_manager"),
)

/** Fixed argument vectors accepted by both privileged shells. */
internal val SHELL_DUMPSYS_COMMANDS = listOf(
    "companiondevice", "appops", "trust", "usb", "wifi", "print", "media_projection", "sensor_privacy",
    "notification --zen", "tethering", "connectivity tethering", "activity permissions",
    "activity services", "telephony.registry", "user", "supervision",
).associateWith { it.split(' ') } + SHORT_DUMPSYS_COMMANDS

/**
 * Runs `/system/bin/dumpsys` as Droynis itself. The service checks our permissions (DUMP, and for
 * some services PACKAGE_USAGE_STATS) and answers "Permission Denial" without them. No hidden API
 * is used; the binary is the same one adb runs.
 */
internal object AndroidDumpsys : Dumpsys {

    private const val DUMPSYS = "/system/bin/dumpsys"

    override fun dump(service: String, vararg args: String): Reading<String> {
        val source = Source((listOf("dumpsys", service) + args).joinToString(" "), Grant.DUMP)
        return probe(source) {
            val arguments = SHORT_DUMPSYS_COMMANDS[service]?.takeIf { args.isEmpty() } ?: (listOf(service) + args)
            val process = ProcessBuilder(listOf(DUMPSYS) + arguments).redirectErrorStream(true).start()
            thread(name = "droynis-dumpsys-timeout", isDaemon = true) {
                try {
                    if (!process.waitFor(25, TimeUnit.SECONDS)) process.destroyForcibly()
                } catch (_: InterruptedException) { process.destroyForcibly() }
            }
            try {
                process.outputStream.close()
                val result = process.inputStream.bufferedReader().use { readDumpsys(it, source) }
                if (!process.waitFor(5, TimeUnit.SECONDS)) Reading.Unavailable("dumpsys did not finish", source)
                else if (process.exitValue() != 0 && result !is Reading.Unsupported) Reading.Unavailable("dumpsys failed (exit ${process.exitValue()})", source)
                else result
            } finally {
                process.destroy()
            }
        }
    }
}

/**
 * Runs dumpsys as Droynis while it holds the adb grants, and otherwise through a privileged shell
 * (Shizuku or root) while one is ready: both cover the ADB tier.
 */
internal class RoutedDumpsys(
    private val grants: AndroidGrants,
    private val shells: ShellRouter,
) : Dumpsys {

    // Most ADB-tier checks read `dumpsys appops` in the same scan: one read serves them all, so
    // they judge the same snapshot and the phone prints a few MB once instead of once per check.
    // One lock per command, so `dumpsys trust` never waits for a slow `dumpsys appops`.
    @Volatile private var commands = ConcurrentHashMap<String, ScanCache<String>>()

    override fun dump(service: String, vararg args: String): Reading<String> {
        val key = (listOf(service) + args).joinToString(" ")
        // Do not retain raw dumps containing unrelated personal details.
        when (key) {
            "safety_center", "contextual_mode", "notification --zen", "usb", "supervision", "activity permissions",
            "companiondevice", "sensorservice", "bluetooth_manager" -> return read(service, *args)
        }
        return commands.computeIfAbsent(key) { ScanCache() }.get { read(service, *args) }
    }

    override fun wifiList(): Reading<String>? {
        // This command has no --user argument; do not compare another profile's inventory.
        if (Process.myUid() / 100_000 != 0) return null
        val shell = shells.active() ?: return null
        return commands.computeIfAbsent("cmd wifi list-networks") { ScanCache() }.get(shell::wifiList)
    }

    /** Drops the outputs kept for one scan, so they don't stay in memory between scans. */
    fun clear() { commands = ConcurrentHashMap() }

    private fun read(service: String, vararg args: String): Reading<String> {
        val ownGrants = grants.detect().containsAll(setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS))
        // The shells take the whole command, such as "activity services", and refuse any they don't list.
        val shell = if (ownGrants) null else shells.active()
        val dump = shell?.dumpsys((listOf(service) + args).joinToString(" ")) ?: AndroidDumpsys.dump(service, *args)
        // Filter once, on the app side of the shell boundary, before caching the shared snapshot.
        return if (service == "appops" && dump is Reading.Value) appOpsForProfile(dump, Process.myUid()) else dump
    }
}

// dumpsys appops on a phone with a few hundred apps prints a few MB at most.
private const val MAX_CHARS = 16 * 1024 * 1024

/** Reads dumpsys output up to a size limit and turns refusals into readings without a value. */
internal fun readDumpsys(reader: Reader, source: Source): Reading<String> {
    val text = StringBuilder()
    val buffer = CharArray(64 * 1024)
    while (true) {
        val n = reader.read(buffer)
        if (n < 0) break
        text.appendRange(buffer, 0, n)
        if (text.length > MAX_CHARS) return Reading.Unavailable("output longer than $MAX_CHARS characters", source)
    }
    return readDumpsys(text.toString(), source)
}

internal fun readDumpsys(text: String, source: Source): Reading<String> {
    if (text.length > MAX_CHARS) return Reading.Unavailable("output longer than $MAX_CHARS characters", source)
    val firstLine = text.lineSequence().firstOrNull { it.isNotBlank() }?.trim().orEmpty()
    return when {
        firstLine.isEmpty() -> Reading.Unavailable("dumpsys printed nothing", source)
        firstLine.startsWith("Permission Denial") -> Reading.Unavailable(firstLine, source)
        firstLine.startsWith("Can't find service") -> Reading.Unsupported(firstLine, source)
        "TIMEOUT" in text && text.lineSequence().any { it.trimStart().startsWith("*** SERVICE ") && "TIMEOUT" in it } ->
            Reading.Unavailable("dumpsys service timed out", source)
        else -> Reading.Value(text, source)
    }
}
