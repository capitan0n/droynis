package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Status
import java.util.Locale

/** Configured security modes, not the enabled state of a mode or the settings of a connection. */
internal enum class WifiListMode { OPEN, WEP, OWE, PERSONAL, ENTERPRISE, OTHER }

/** AOSP combines modes with '/' and ColorOS prints multiple rows for one network ID.
 * Do not retain SSIDs, even in parser diagnostics. Unknown modes cannot establish absence.
 */
internal object WifiListDump {
    data class Network(val modes: Set<WifiListMode>, val securityKnown: Boolean)
    data class Inventory(val networks: Map<Int, Network>)

    private val header = Regex("""Network[ \t]+Id[ \t]+SSID[ \t]+Security type""", RegexOption.IGNORE_CASE)
    private val row = Regex("""([0-9]+)[ \t]+(.+)""")
    private val gap = Regex("""[ \t]{2,}|\t""")
    private val names = mapOf(
        "open" to WifiListMode.OPEN, "wep" to WifiListMode.WEP, "owe" to WifiListMode.OWE,
        // Legacy AOSP list-networks reports "wpa2" for PSK, "wpa3" for SAE,
        // and "eap" separately. A null/unknown legacy type is not an open network.
        "wpa2" to WifiListMode.PERSONAL, "wpa3" to WifiListMode.PERSONAL,
        "eap" to WifiListMode.ENTERPRISE,
        "wpa2-psk" to WifiListMode.PERSONAL, "wpa3-sae" to WifiListMode.PERSONAL,
        "wapi-psk" to WifiListMode.PERSONAL,
        "wpa2-enterprise" to WifiListMode.ENTERPRISE, "wpa3 enterprise" to WifiListMode.ENTERPRISE,
        "wpa3 enterprise 192-bit" to WifiListMode.ENTERPRISE,
        "passpoint r1-r2" to WifiListMode.ENTERPRISE, "passpoint r3" to WifiListMode.ENTERPRISE,
        // Treat certificate-based WAPI conservatively when assessing enterprise validation.
        "wapi-cert" to WifiListMode.ENTERPRISE, "dpp" to WifiListMode.OTHER,
    )
    private sealed interface Parse {
        data class Parsed(val inventory: Inventory) : Parse
        data object Failed : Parse
    }
    private val lastParse = LastParse(::read)

    fun parse(text: String): Inventory? = (lastParse.of(text) as? Parse.Parsed)?.inventory
    fun ids(text: String): Set<Int>? = parse(text)?.networks?.keys

    private fun read(text: String): Parse {
        val lines = dumpLines(text).map(String::trim).filter(String::isNotEmpty)
        // AOSP also prints this when getConfiguredNetworks returns null. It corroborates an
        // independently read empty inventory, but alone must not establish there are no networks.
        if (lines == listOf("No networks")) return Parse.Parsed(Inventory(emptyMap()))
        if (lines.isEmpty() || !header.matches(lines.first())) return Parse.Failed
        val byId = mutableMapOf<Int, Network>()
        // Used only locally to detect inconsistent duplicate rows; never returned or cached.
        val ssids = mutableMapOf<Int, String>()
        for (line in lines.drop(1)) {
            val match = row.matchEntire(line) ?: return Parse.Failed
            val idText = match.groupValues[1]
            val id = idText.toIntOrNull() ?: return Parse.Failed
            val rest = match.groupValues[2]
            val split = gap.findAll(rest).lastOrNull()
            var ssid = split?.let { rest.substring(0, it.range.first) }
            var modes = split?.let { parseModes(rest.substring(it.range.last + 1)) }
            // A 32-character SSID can fill AOSP's entire padded column, leaving one space
            // before the security field. Use the actual fixed-width separator in that case.
            if (modes == null && line.startsWith(idText.padEnd(12) + " ") && line.length > 46 && line[45] == ' ') {
                val fixedModes = parseModes(line.substring(46))
                if (fixedModes != null) {
                    modes = fixedModes
                    ssid = line.substring(13, 45).trimEnd()
                }
            }
            val previous = byId[id]
            val consistent = ssid != null && (ssids.putIfAbsent(id, ssid.trimEnd())?.let { it == ssid.trimEnd() } != false)
            byId[id] = Network(previous?.modes.orEmpty() + modes.orEmpty(),
                (previous?.securityKnown != false) && modes != null && consistent)
        }
        return Parse.Parsed(Inventory(byId))
    }

    private fun parseModes(field: String): Set<WifiListMode>? {
        val tokens = field.trim().lowercase(Locale.ROOT).replace("passpoint r1/r2", "passpoint r1-r2").split('/')
        return tokens.map { names[it.trim().removeSuffix("^")] ?: return null }.toSet()
    }
}

/** Only these checks can rule out a relevant mode using the list, which contains no configuration
 * settings. MAC, hidden status, auto-join and enterprise certificate settings are never invented.
 */
internal enum class WifiConcern(val relevant: Set<WifiListMode> = emptySet()) {
    GENERAL, MAC, HIDDEN,
    OPEN_AUTOJOIN(setOf(WifiListMode.OPEN, WifiListMode.OWE, WifiListMode.WEP)),
    WEP(setOf(WifiListMode.WEP)),
    ENTERPRISE(setOf(WifiListMode.ENTERPRISE)),
}

/** Reconcile the independent inventory with the richer configuration dump. A missing or malformed
 * configuration never becomes a clean result unless the nonempty list explicitly rules out the
 * relevant security modes for every missing ID. Positive detections in the dump always survive.
 */
internal fun Dumpsys.verifyWifiInventory(parsedIds: Set<Int>?, result: Outcome, concern: WifiConcern = WifiConcern.GENERAL): Outcome {
    val read = wifiList() ?: return result
    val inventory = (read as? Reading.Value)?.value?.let(WifiListDump::parse)
    val networks = inventory?.networks
    val missing = networks?.filterKeys { it !in parsedIds.orEmpty() }.orEmpty()
    val mismatch = missing.isNotEmpty()
    val note = when {
        networks == null -> "independent network list unavailable or unrecognized"
        mismatch -> "${missing.size} listed networks absent from the readable configuration dump"
        networks.isEmpty() -> "shell lists no networks; an empty list alone cannot establish absence"
        else -> "listed network IDs covered by the configuration dump"
    }
    val partial = parsedIds == null || mismatch || (networks == null && parsedIds.isEmpty())
    val evidence = buildList {
        for (item in result.evidence) {
            // Counts from an incomplete configuration dump are not totals for the whole inventory.
            add(when {
                item.label == "Saved Wi-Fi networks" -> item.copy(label = "Saved network configurations parsed from dump")
                partial && item.label in CONFIG_COUNTS -> item.copy(
                    label = "${item.label} (readable configurations)",
                    value = item.value?.takeUnless { it == "0" },
                    note = listOfNotNull(item.note, "total not determined from the configuration dump").joinToString("; "),
                )
                else -> item
            })
        }
        add(Evidence("Saved network IDs in shell list", networks?.size?.toString(), read.source, note))
        if (networks != null && networks.isNotEmpty() && concern.relevant.isNotEmpty()) {
            val matches = networks.values.count { network -> network.modes.any { it in concern.relevant } }
            val unknown = networks.values.count { !it.securityKnown }
            val label = when (concern) {
                WifiConcern.OPEN_AUTOJOIN -> "Listed networks with open, OWE or WEP modes"
                WifiConcern.WEP -> "Listed networks with WEP mode"
                WifiConcern.ENTERPRISE -> "Listed networks with enterprise or certificate Wi-Fi modes"
                else -> error("unexpected security concern")
            }
            add(Evidence(label, matches.takeUnless { it == 0 && unknown > 0 }?.toString(), read.source,
                note = if (unknown > 0) "security types incomplete for $unknown listed networks" else
                    "configured modes only; enabled state, auto-join and certificate settings are not shown"))
            if (unknown > 0) add(Evidence("Listed networks with unverified security types", unknown.toString(), read.source))
        }
    }
    if (result.status == Status.FAIL || !partial) return result.copy(evidence = evidence)

    // Negative security-type findings for shell-only networks are useful. A listed WEP mode is
    // evidence of a candidate, not proof it is currently enabled; leave that result unknown.
    val missingModesRuledOut = mismatch && concern.relevant.isNotEmpty() && missing.values.all {
        it.securityKnown && it.modes.none { mode -> mode in concern.relevant }
    }
    if (missingModesRuledOut && (parsedIds == null || result.status in setOf(Status.PASS, Status.UNSUPPORTED))) {
        return when (concern) {
            WifiConcern.WEP -> Outcome.pass("No WEP in readable configurations or shell-only network security types", evidence)
            WifiConcern.OPEN_AUTOJOIN -> Outcome.pass(if (parsedIds.isNullOrEmpty())
                "No open, Enhanced Open or WEP security type in the saved network list" else
                "No unverified auto-join risk in the readable configurations or shell-only network security types", evidence)
            WifiConcern.ENTERPRISE -> if (result.status == Status.PASS) result.copy(evidence = evidence) else
                Outcome.unsupported("No enterprise Wi-Fi requiring server validation was identified in the readable configurations or shell-only security types", evidence)
            else -> error("unexpected security concern")
        }
    }
    if (mismatch && concern.relevant.isNotEmpty()) {
        val candidates = missing.values.count { network -> network.modes.any { it in concern.relevant } }
        if (candidates > 0) {
            val summary = when (concern) {
                WifiConcern.OPEN_AUTOJOIN -> "$candidates shell-only network(s) list open, OWE or WEP modes; auto-join not verified"
                WifiConcern.WEP -> "$candidates shell-only network(s) list WEP mode; enabled state not verified"
                WifiConcern.ENTERPRISE -> "$candidates shell-only enterprise or certificate Wi-Fi network(s); server validation not verified"
                else -> error("unexpected security concern")
            }
            return Outcome.unknown(summary, evidence)
        }
    }
    return Outcome.unknown(if (concern == WifiConcern.MAC && mismatch)
        "Saved network MAC settings could not be fully verified" else if (concern == WifiConcern.HIDDEN && mismatch)
        "Hidden-network settings could not be fully verified" else
        "Saved Wi-Fi inventory could not be fully verified", evidence)
}

private val CONFIG_COUNTS = setOf("Without a password or using WEP", "Hidden", "Using WEP",
    "Server validation configured", "Server validation skipped", "Auto-join risk unverified", "WEP status unverified",
    "Server validation unverified")
