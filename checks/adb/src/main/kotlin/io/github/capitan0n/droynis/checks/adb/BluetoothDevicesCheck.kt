package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.milliseconds

class BluetoothDevicesCheck(
    private val dumpsys: Dumpsys,
    private val connectedGattPeers: () -> Reading<Int>,
) : Check {
    override val spec = CheckSpec(
        id = "NETW-3109",
        category = Category.NETWORK,
        title = "Paired Bluetooth wearables and LE connections",
        severity = Severity.INFO,
        explanation = "Shows bonded accessories, including devices which report a Bluetooth Wearable class. " +
            "It counts current GATT peers where the system exposes them. " +
            "Pairing can persist after a device is disconnected, and some wearables report another device class. " +
            "Accessory names and addresses are omitted.",
        remediation = Remediation(
            "Review Connected devices for accessories you recognize and remove pairings you no longer use. " +
                "On Android 12 and later, you can optionally allow Nearby devices in Droynis's App info " +
                "to read live GATT peers when the Bluetooth diagnostics omit them.",
            settingsActions = listOf(SettingsActions.BLUETOOTH),
        ),
        requires = setOf(Grant.DUMP),
        timeout = 2_500.milliseconds,
        failsWhen = "never (reports observed Bluetooth pairings and available GATT connections)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = dumpsys.dump("bluetooth_manager")
        val snapshot = (read as? Reading.Value)?.value?.let(BluetoothDevicesDump::parse)
        val api = if (snapshot?.gattPeers == null) connectedGattPeers() else null
        val peers = snapshot?.gattPeers ?: (api as? Reading.Value)?.value
        if (snapshot == null && peers == null) {
            val reasons = buildList {
                add(if (read is Reading.Value) Evidence("Bluetooth diagnostics", null, read.source,
                    note = if ("DUMP TIMEOUT" in read.value) "dump timed out" else "unrecognized or incomplete Bluetooth inventory")
                else read.toEvidence("Bluetooth diagnostics"))
                api?.let { add(it.toEvidence("Current GATT peers")) }
            }
            return read.evaluate("Bluetooth accessories", reasons) {
                Outcome.unknown("Could not verify Bluetooth pairings or live connections", reasons)
            }
        }
        val paired = snapshot?.paired
        val evidence = buildList {
            if (paired != null) {
                add(Evidence("Paired Bluetooth devices", paired.size.toString(), read.source))
                add(Evidence("Paired LE or dual-mode devices", paired.count { it.le }.toString(), read.source))
                val classified = paired.takeIf { it.isEmpty() || it.any { device -> device.deviceClass != null } }
                add(Evidence("Paired devices reporting Wearable class", classified?.count { it.wearable }?.toString(),
                    read.source, note = "Only counts devices with a reported Bluetooth Wearable class"))
            }
            if (paired == null && snapshot?.radioOff != true) {
                add(Evidence("Paired Bluetooth devices", null, read.source, note = "pairing inventory unavailable or incomplete"))
            }
            snapshot?.links?.let {
                add(Evidence("Current BR/EDR links", it.classic.toString(), read.source))
                add(Evidence("Current LE links", it.le.toString(), read.source, note = "Link transport only. GATT peers are counted separately."))
            }
            snapshot?.profileState?.let { add(Evidence("Bluetooth profile connection state", it, read.source)) }
            val peerNote = when {
                peers == null -> "No readable live GATT list"
                api is Reading.Value -> "Distinct peers reported by Android's GATT API"
                else -> "Distinct peers visible to the reported GATT clients"
            }
            add(Evidence("Current GATT peers", peers?.toString(), api?.source ?: read.source, note = peerNote))
        }
        val summary = when {
            snapshot?.radioOff == true -> "Bluetooth is off"
            paired != null -> "Paired Bluetooth devices: ${paired.size}"
            peers != null -> "Current GATT peers reported: $peers"
            snapshot?.links != null -> "Current Bluetooth links: ${snapshot.links.classic + snapshot.links.le}"
            else -> "Bluetooth profile connection state: ${snapshot?.profileState}"
        }
        return Outcome.pass(summary, evidence)
    }
}

/** Parse AOSP's bonded inventory and, on releases that print it, the live client connection list. */
internal object BluetoothDevicesDump {
    data class PairedDevice(val le: Boolean, val deviceClass: Int?) {
        val wearable: Boolean get() = deviceClass?.and(0x1f00) == 0x0700
    }

    data class Links(val classic: Int, val le: Int)
    data class Snapshot(
        val paired: List<PairedDevice>?,
        val gattPeers: Int?,
        val radioOff: Boolean,
        val profileState: String?,
        val links: Links? = null,
    )
    private const val ADDRESS = """(?:[0-9A-Fa-fXx*]{2}:){5}[0-9A-Fa-fXx*]{2}"""
    private const val ENDPOINT = """$ADDRESS(?:\([A-Za-z ]+\))?"""
    private val bond = Regex("""$ENDPOINT(?:\s*=>\s*$ENDPOINT)?\s+\[\s*(LE|DUAL|BR/EDR|\?{4})\s*](?:\s*\[\s*0x([0-9a-fA-F]{1,6})\s*])?(?:\s+.*)?""")
    private val link = Regex("""$ENDPOINT transport: (BR/EDR|LE)""")
    private val details = Regex("""\[(?:BR/EDR UUIDs|LE UUIDs|Packages)\s*]:.*""")
    private val connections = Regex("""Connections:\s*(\d+)""")
    private val appId = Regex("""Application ID\s*:\s*\d+""")
    private val appUuid = Regex("""UUID\s*:\s*[a-fA-F0-9-]+""")
    private val peer = Regex(""".+ - \d+ms\s+:\s+((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s+\(\d+\)""")

    fun parse(text: String): Snapshot? {
        val lines = text.lineSequence().map(String::trim).toList()
        if (lines.any { "DUMP TIMEOUT" in it }) return null
        val status = lines.indexOfFirst { it == "Bluetooth Status" || it == "Bluetooth Status:" }
        if (status < 0) return null
        val state = lines.drop(status + 1).takeWhile { it.isNotEmpty() }
            .firstOrNull { it.startsWith("state:", ignoreCase = true) }?.substringAfter(':')?.trim()
        val radioOff = state == "OFF" || state == "STATE_OFF"
        val adapter = lines.indexOfFirst { it == "AdapterProperties" || it == "BluetoothAdapterProperties" }
        val adapterLines = if (adapter < 0) emptyList() else lines.drop(adapter + 1).takeWhile { it.isNotEmpty() }
        val remote = lines.indexOf("BluetoothRemoteDevices")
        val paired = when {
            remote >= 0 -> countedSection(lines, remote, "Bonded devices:", true)?.let(::parseBonds)
            adapter >= 0 && lines.size > adapter + adapterLines.size + 1 -> {
                val start = adapterLines.indexOf("Bonded devices:")
                if (start < 0) null else parseBonds(adapterLines.drop(start + 1))
            }
            else -> null
        }
        val links = if (remote < 0) null else currentLinks(lines, remote)
        val connected = if (radioOff) 0 else gattPeers(lines)
        val profileState = adapterLines.firstNotNullOfOrNull {
            when (it) {
                "ConnectionState: STATE_CONNECTED" -> "Connected"
                "ConnectionState: STATE_CONNECTING" -> "Connecting"
                "ConnectionState: STATE_DISCONNECTING" -> "Disconnecting"
                "ConnectionState: STATE_DISCONNECTED" -> "Disconnected"
                else -> null
            }
        }
        if (!radioOff && paired == null && connected == null && profileState == null && links == null) return null
        return Snapshot(paired, connected, radioOff, profileState, links)
    }

    // Android 17 separates bonded, other and connected devices. Each inventory has a count.
    // Stop before connection history; masked addresses cannot be used as unique identifiers.
    private fun countedSection(lines: List<String>, remote: Int, label: String, allowDetails: Boolean = false): List<String>? {
        val section = lines.drop(remote + 1).takeWhile { it != "Connection Events:" }
        val start = section.indexOfFirst { it.startsWith(label) }
        if (start < 0) return null
        val count = section[start].removePrefix(label).trim().toIntOrNull() ?: return null
        val rows = mutableListOf<String>()
        for (line in section.drop(start + 1)) {
            if (line.isEmpty() || line.startsWith("Other devices:") || line.startsWith("Connected devices:")) break
            if (allowDetails && rows.isNotEmpty() && details.matches(line)) continue
            rows.add(line)
        }
        return rows.takeIf { it.size == count }
    }

    private fun currentLinks(lines: List<String>, remote: Int): Links? {
        val rows = countedSection(lines, remote, "Connected devices:") ?: return null
        val transports = rows.map { link.matchEntire(it)?.groupValues?.get(1) ?: return null }
        val le = transports.count { it == "LE" }
        return Links(transports.size - le, le)
    }

    private fun parseBonds(rows: List<String>): List<PairedDevice>? {
        return rows.map { line ->
            val row = bond.matchEntire(line) ?: return null
            val type = row.groupValues[1]
            PairedDevice(type == "LE" || type == "DUAL", row.groupValues[2].toIntOrNull(16))
        }
    }

    private fun gattPeers(lines: List<String>): Int? {
        val start = lines.indexOfFirst { it.removeSuffix(":") == "GATT Client Map" }
        val end = lines.indexOfFirst { it.removeSuffix(":") == "GATT Server Map" }
        if (start < 0 || end <= start) return null
        val section = lines.subList(start + 1, end)
        var found = false
        val addresses = mutableSetOf<String>()
        for (index in 2 until section.size) {
            val row = connections.matchEntire(section[index]) ?: continue
            if (!appId.matches(section[index - 2]) || !appUuid.matches(section[index - 1])) continue
            val count = row.groupValues[1].toIntOrNull() ?: return null
            if (count > section.lastIndex - index) return null
            for (offset in 1..count) {
                val address = peer.matchEntire(section[index + offset])?.groupValues?.get(1) ?: return null
                addresses.add(address.uppercase())
            }
            found = true
        }
        return addresses.size.takeIf { found }
    }
}
