package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class DefaultUsbConfigurationCheck(
    private val dumpsys: Dumpsys,
    private val usbDefaultFromRoot: () -> Reading<String>,
    private val usbDefaultFromShizuku: () -> Reading<String>,
) : Check {
    override val spec = CheckSpec(
        id = "ACCS-2102",
        category = Category.ACCESS_CONTROL,
        title = "Default USB configuration",
        severity = Severity.NOTICE,
        explanation = "The default in Developer options determines which USB data functions Android can " +
            "enable automatically when the phone is unlocked. Choose charging only and select a data " +
            "mode for individual connections when you need it.",
        remediation = Remediation(
            text = "Open Settings › Developer options › Default USB configuration and choose " +
                "No data transfer (called Charging phone only on some devices).",
            settingsActions = listOf(SettingsActions.DEVELOPER_OPTIONS),
        ),
        minSdk = 28,
        requires = setOf(Grant.DUMP),
        timeout = 10.seconds,
        failsWhen = "a USB data mode is set as the default in Developer options",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val dump = dumpsys.dump("usb")
        val fromDump = when (dump) {
            is Reading.Value -> {
                val mode = UsbDefaultDump.parse(dump.value)
                if (mode == null) Reading.Unavailable("unrecognized USB default", dump.source)
                else Reading.Value(mode, dump.source)
            }
            is Reading.Unavailable -> dump
            is Reading.Unsupported -> dump
        }
        var default = fromDump
        if (default !is Reading.Value && context.capabilities.has(Grant.SHIZUKU)) {
            default = savedMode(usbDefaultFromShizuku())
        }
        if (default !is Reading.Value && context.capabilities.has(Grant.ROOT)) {
            default = savedMode(usbDefaultFromRoot())
        }
        val evidence = listOf(default.toEvidence(spec.title) { it.label })
        return default.evaluate(spec.title, evidence) { mode ->
            val summary = "USB default is ${mode.label}"
            if (mode.chargingOnly) Outcome.pass(summary, evidence) else Outcome.fail(summary, evidence)
        }
    }

    private fun savedMode(saved: Reading<String>): Reading<UsbDefaultDump.Mode> = when (saved) {
        is Reading.Value -> {
            val mode = UsbDefaultDump.mode(listOf(saved.value))
            if (mode == null) Reading.Unavailable("unrecognized saved USB functions", saved.source)
            else Reading.Value(mode, saved.source)
        }
        is Reading.Unavailable -> saved
        is Reading.Unsupported -> saved
    }
}

private object UsbDefaultDump {
    data class Mode(val label: String, val chargingOnly: Boolean = false)

    private val charging = Mode("Charging only / No data transfer", chargingOnly = true)
    private val labels = mapOf(
        "mtp" to "File transfer (MTP)",
        "ptp" to "Photo transfer (PTP)",
        "rndis" to "USB tethering",
        "ncm" to "USB tethering",
        "midi" to "MIDI",
    )
    private const val DEFAULT = "screen_unlocked_functions"

    fun parse(text: String): Mode? {
        val lines = dumpLines(text).filter { it.isNotBlank() }
        if (lines.size < 5 || lines.first() != "USB MANAGER STATE (dumpsys usb):" ||
            lines.last() != "}") return null

        // Samsung may print its USB host flag before the structured state.
        val start = if (samsungHostFlag(lines[1])) 2 else 1
        if (lines[start] != "{") return null
        val body = lines.subList(start + 1, lines.lastIndex)
        val indent = body.firstOrNull { !samsungHostFlag(it) }?.takeWhile { it == ' ' } ?: return null
        val root = DumpBlock(body, indent)
        val device = root.records("device_manager")?.singleOrNull() ?: return null
        val handler = device.records("handler")?.singleOrNull() ?: return null
        // AOSP emits one entry per set bit. Zero omits the field, between these fields in a full dump.
        if (listOf("current_functions_applied", "screen_locked", "connected", "configured", "host_connected")
                .any { handler.field(it)?.toBooleanStrictOrNull() == null }) return null
        return mode(handler.values(DEFAULT) ?: return null)
    }

    private fun samsungHostFlag(line: String): Boolean =
        line.trim() == "mIsHostConnected=false" || line.trim() == "mIsHostConnected=true"

    fun mode(values: List<String>): Mode? {
        val functions = values.flatMap { it.split(',') }.map { it.trim().lowercase() }
        if (functions.isEmpty() || functions == listOf("none") || functions == listOf("0")) return charging
        val modes = functions.map { labels[it] ?: return null }
        return Mode(modes.distinct().joinToString(" + "))
    }
}
