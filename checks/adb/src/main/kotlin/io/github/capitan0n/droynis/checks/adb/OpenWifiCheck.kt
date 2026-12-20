package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.DevicePolicy
import io.github.capitan0n.droynis.checks.base.count
import io.github.capitan0n.droynis.checks.base.joinNames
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
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

/**
 * Reads each saved network's security types and auto-connect switch from `dumpsys wifi`, checked
 * against `WifiConfiguration.toString()` in Android 11 and Android 12L through 17:
 *
 * ```
 * WifiConfigManager - Configured networks Begin ----
 * ID: 3 SSID: "Cafe" PROVIDER-NAME: null BSSID: null FQDN: null …
 *  …
 *  not-shared trusted
 *  macRandomizationSetting: 3
 *  …
 * SecurityParams List:
 * Security Parameters:
 *  Type: 0
 *  Enabled: true
 *  …
 * Enterprise config:
 * …
 *  cuid=1000 cname=com.android.settings lcuid=1000 allowAutojoin=true mAllowedAutoJoinInAdvancedProtection=false …
 * WifiConfigManager - Configured networks End ----
 * ```
 *
 * Each network is one block from its `ID:` line to the next. Free text (network names, an
 * enterprise identity, a proxy) sits on the header, `connect choice` and `linked` lines and in the
 * enterprise and IP sections; each field is taken from outside those or must appear exactly once,
 * so a crafted name can only make the parse fail. A name with a line break breaks its own header,
 * which [WifiDump] and this parser both refuse. The one field read from the header, `HIDDEN:`, is
 * its last match there: the free text (name, provider name, FQDN) comes before it, and only numbers
 * and switches after it.
 */
object SavedNetworksDump {

    /** `WifiConfiguration.SECURITY_TYPE_*` that let anyone run a network with that name. */
    const val TYPE_OPEN = 0
    const val TYPE_WEP = 1
    const val TYPE_OWE = 6

    data class SavedNetwork(
        val networkId: Int,
        val ssid: String,
        /** Security types the network may connect with right now (`SecurityParams` that are enabled). */
        val securityTypes: Set<Int>,
        /** The user's "Automatically connect" switch (`allowAutojoin`). */
        val autojoin: Boolean?,
        /** Added by an app or the system for now, not saved by the user; Android never auto-joins these as saved networks. */
        val ephemeral: Boolean,
        /** Android 17: false keeps the network from auto-joining while Advanced Protection is on; null where not printed. */
        val autojoinWithAdvancedProtection: Boolean? = null,
        /** A hidden network (`hiddenSSID`), which the phone has to probe for by name; null where the header doesn't say. */
        val hidden: Boolean? = null,
        /** Legacy KeyMgmt NONE means either open or WEP. The dump omits the WEP key fields. */
        val openOrWep: Boolean = false,
        val securityKnown: Boolean = true,
        val enterpriseValidation: EnterpriseWifiValidation = EnterpriseWifiValidation.NOT_APPLICABLE,
    ) {
        /** No password proves who runs it: open, Enhanced Open (OWE) or WEP. */
        val insecure: Boolean get() = openOrWep || securityTypes.any { it in INSECURE }
        val usesWep: Boolean? get() = when {
            TYPE_WEP in securityTypes -> true
            openOrWep || !securityKnown -> null
            else -> false
        }
        val autojoinNote: String? get() = when (autojoin) {
            true -> "joins automatically"
            false -> "doesn't join automatically"
            null -> null
        }
    }

    sealed interface Result {
        data class Parsed(val networks: List<SavedNetwork>) : Result

        data class Failed(val reason: String) : Result
    }

    private val INSECURE = setOf(TYPE_OPEN, TYPE_WEP, TYPE_OWE)
    private const val LIST = "SecurityParams List:"
    private const val ENTERPRISE = "Enterprise config:"
    // Bracket sets, never \s, \S or \d loops: see DumpLines.kt.
    private val TYPE = Regex("""^[ \t]*Type: ([0-9]+)$""")
    private val ENABLED = Regex("""^[ \t]*Enabled: (true|false)$""")
    private val AUTOJOIN = Regex("""(?:^|\s)allowAutojoin=(true|false)(?=\s|$)""")
    private val AUTOJOIN_AAPM = Regex("""(?:^|\s)mAllowedAutoJoinInAdvancedProtection=(true|false)(?=\s|$)""")
    private val HIDDEN = Regex(""" HIDDEN: (true|false) PMF: """)
    private val NOT_USER_SAVED = setOf("ephemeral", "fromWifiNetworkSuggestion", "fromWifiNetworkSpecifier")
    private val FREE_TEXT_LINE = Regex("""^[ \t]*(?:connect choice:|linked:)""")
    private val SPACES = Regex("""[ \t]+""")
    private val LEGACY_KEY_MGMT = Regex("""^[ \t]*KeyMgmt:([ A-Z0-9_-]*) Protocols:.*$""")
    private val LEGACY_AUTOJOIN = Regex(
        """ lcuid=-?[0-9]+ allowAutojoin=(true|false) noInternetAccessExpected=(?:true|false) mostRecentlyConnected=(?:true|false)$""",
    )
    private val LEGACY_FLAGS = NOT_USER_SAVED + setOf(
        "validatedInternetAccess", "osu", "trusted", "meteredHint", "useExternalScores", "shared", "not-shared",
    )
    private val LEGACY_SECURE = setOf(
        "WPA_PSK", "WPA_EAP", "IEEE8021X", "WPA2_PSK", "OSEN", "FT_PSK", "FT_EAP",
        "SAE", "SUITE_B_192", "WPA_PSK_SHA256", "WPA_EAP_SHA256", "WAPI_PSK", "WAPI_CERT",
        "FILS_SHA256", "FILS_SHA384", "DPP",
    )

    private val lastParse = LastParse { read(it, allowLegacy = false) }
    private val lastLegacyParse = LastParse { read(it, allowLegacy = true) }

    /** Parses [text]; every check reading the same dump in a scan gets the same, single parse. */
    fun parse(text: String, sdkInt: Int = 31): Result =
        (if (sdkInt == 30) lastLegacyParse else lastParse).of(text)

    private fun read(text: String, allowLegacy: Boolean): Result {
        val lines = dumpLines(text)
        lines.firstOrNull { it.startsWith(WifiDump.NOT_STARTED) }?.let { return Result.Failed(it.trim()) }
        val begin = lines.indexOfFirst { it.trim() == WifiDump.SAVED_BEGIN }
        if (begin < 0) return Result.Failed("no saved-network section in the output")
        val end = lines.indexOfFirst { it.trim() == WifiDump.SAVED_END }
        if (end < begin) return Result.Failed("the saved-network section does not end")

        val networks = mutableListOf<SavedNetwork>()
        var header: MatchResult? = null
        var headerLine = ""
        val body = mutableListOf<String>()
        for (line in lines.subList(begin + 1, end) + null) {
            val next = line?.let { WifiDump.HEADER.find(it) }
            if (line != null && next == null) {
                // Nothing but networks belongs here: text before the first one is a name that broke its own header.
                if (header == null && line.isNotBlank()) return Result.Failed("text before the first saved network: ${WifiDump.quote(line)}")
                body += line
                continue
            }
            header?.let { head ->
                when (val network = block(head, headerLine, body, allowLegacy)) {
                    is Block.Done -> networks += network.network
                    is Block.Bad -> return Result.Failed(network.reason)
                }
            }
            header = next
            headerLine = line.orEmpty()
            body.clear()
        }
        return Result.Parsed(networks)
    }

    private sealed interface Block {
        data class Done(val network: SavedNetwork) : Block

        data class Bad(val reason: String) : Block
    }

    private fun block(head: MatchResult, headerLine: String, body: List<String>, allowLegacy: Boolean): Block {
        val id = head.groupValues[1].toInt()
        val ssid = WifiDump.unquote(head.groupValues[2])
        fun bad(reason: String) = Block.Bad("saved network $id $reason")

        val lists = body.indices.filter { body[it].trim() == LIST }
        if (lists.isEmpty() && allowLegacy) {
            return legacyBlock(id, ssid, headerLine, body)
        }
        if (lists.size != 1) return bad(if (lists.isEmpty()) "has no security parameters" else "lists its security parameters twice")
        val list = lists.single()
        val enterprise = (list + 1 until body.size).firstOrNull { body[it].trim() == ENTERPRISE }
            ?: return bad("has no enterprise section after its security parameters")

        // Flags print as bare words between the header and the security list.
        val flags = body.subList(0, list).filterNot { FREE_TEXT_LINE.containsMatchIn(it) }
            .flatMap { it.trim().split(SPACES) }.toSet()

        val types = mutableSetOf<Int>()
        val params = body.subList(list + 1, enterprise)
        for ((i, line) in params.withIndex()) {
            val type = TYPE.matchEntire(line)?.groupValues?.get(1)?.toIntOrNull() ?: continue
            val enabled = params.getOrNull(i + 1)?.let { ENABLED.matchEntire(it) }?.groupValues?.get(1)
                ?: return bad("has a security type without its state: ${WifiDump.quote(line)}")
            if (enabled == "true") types += type
        }
        if (params.none { TYPE.matches(it) }) return bad("lists no security type")

        val tail = body.subList(enterprise + 1, body.size)
        val autojoin = tail.flatMap { line -> AUTOJOIN.findAll(line).map { it.groupValues[1] }.toList() }
        if (autojoin.size != 1) return bad(if (autojoin.isEmpty()) "has no auto-connect setting" else "has its auto-connect setting twice")
        val aapm = tail.flatMap { line -> AUTOJOIN_AAPM.findAll(line).map { it.groupValues[1] }.toList() }
        if (aapm.size > 1) return bad("has its Advanced Protection auto-connect setting twice")

        return Block.Done(
            SavedNetwork(
                networkId = id,
                ssid = ssid,
                securityTypes = types,
                autojoin = autojoin.single() == "true",
                ephemeral = flags.any { it in NOT_USER_SAVED },
                autojoinWithAdvancedProtection = aapm.singleOrNull()?.toBooleanStrict(),
                hidden = HIDDEN.findAll(headerLine).lastOrNull()?.groupValues?.get(1)?.toBooleanStrict(),
                enterpriseValidation = if (types.any { it in EnterpriseWifiDump.SECURITY_TYPES }) {
                    EnterpriseWifiDump.read(tail, allowLegacy)
                } else {
                    EnterpriseWifiValidation.NOT_APPLICABLE
                },
            ),
        )
    }

    private fun legacyBlock(id: Int, ssid: String, headerLine: String, body: List<String>): Block {
        val enterprise = body.indexOfFirst { it.trim() == ENTERPRISE }
        if (enterprise < 0) return Block.Bad("saved network $id has no enterprise section")
        val before = body.subList(0, enterprise)
        val keyLines = before.filter { it.startsAfterIndent("KeyMgmt:") }
        val keyMode = keyLines.singleOrNull()?.let { LEGACY_KEY_MGMT.matchEntire(it) }
        val keys = keyMode?.groupValues?.get(1).orEmpty().trim().split(SPACES).filter { it.isNotEmpty() }.toSet()
        val openOrWep = "NONE" in keys
        val flags = before.takeWhile { !it.startsAfterIndent("macRandomizationSetting:") }
            .map { it.trim().split(SPACES) }.filter { words -> words.all { it in LEGACY_FLAGS } }.flatten()
        val autojoin = body.subList(enterprise + 1, body.size)
            .mapNotNull { line -> LEGACY_AUTOJOIN.find(line)?.groupValues?.get(1)?.toBooleanStrict() }
            .singleOrNull()

        return Block.Done(SavedNetwork(
            networkId = id,
            ssid = ssid,
            securityTypes = if ("OWE" in keys) setOf(TYPE_OWE) else emptySet(),
            autojoin = autojoin,
            ephemeral = flags.any { it in NOT_USER_SAVED },
            hidden = HIDDEN.findAll(headerLine).lastOrNull()?.groupValues?.get(1)?.toBooleanStrict(),
            openOrWep = openOrWep,
            securityKnown = keys.isNotEmpty() && keys.all { it == "NONE" || it == "OWE" || it in LEGACY_SECURE },
            enterpriseValidation = if (keys.any { it in EnterpriseWifiDump.LEGACY_KEY_MODES }) {
                EnterpriseWifiDump.read(body.subList(enterprise + 1, body.size), allowLegacy = true)
            } else {
                EnterpriseWifiValidation.NOT_APPLICABLE
            },
        ))
    }
}

internal fun Dumpsys.checkSavedNetworks(
    sdkInt: Int,
    concern: WifiConcern,
    check: (List<SavedNetworksDump.SavedNetwork>, Source) -> Outcome,
): Outcome {
    val dump = dump(WifiMacCheck.SERVICE)
    if (dump !is Reading.Value) {
        return verifyWifiInventory(null, Outcome.unknown("The Wi-Fi service could not be read",
            listOf(dump.toEvidence("Wi-Fi service"))), concern)
    }
    return when (val result = SavedNetworksDump.parse(dump.value, sdkInt)) {
        is SavedNetworksDump.Result.Failed -> verifyWifiInventory(null, Outcome.unknown(
            "The Wi-Fi service's output is in a format Droynis doesn't recognize",
            listOf(Evidence("Wi-Fi service", null, dump.source, note = "unrecognized configuration format")),
        ), concern)
        // Ephemeral networks were added by apps temporarily.
        is SavedNetworksDump.Result.Parsed -> {
            val saved = result.networks.filterNot { it.ephemeral }
            verifyWifiInventory(saved.map { it.networkId }.toSet(), check(saved, dump.source), concern)
        }
    }
}

class OpenWifiCheck(
    private val dumpsys: Dumpsys,
    private val policy: DevicePolicy,
) : Check {

    override val spec = CheckSpec(
        id = "NETW-3102",
        category = Category.NETWORK,
        title = "Open Wi-Fi networks that join automatically",
        severity = Severity.NOTICE,
        explanation = "A network without a password, open, Enhanced Open or WEP, proves nothing about who " +
            "runs it: anyone can set up one with the same name, and a phone that joins it by itself hands " +
            "that person its traffic, DNS and sign-in pages. Enhanced Open encrypts the radio link, but not " +
            "against whoever runs the access point. Android keeps the saved networks in its Wi-Fi service, " +
            "which only the ADB, Shizuku or root tier can read.",
        remediation = Remediation(
            text = "Open Settings › Network & internet › Internet (or Wi-Fi) › Saved networks, tap each network " +
                "listed and turn off \"Automatically connect\", or forget it. Join such networks by hand, " +
                "with a VPN.",
            settingsActions = listOf(SettingsActions.WIFI_SAVED_NETWORKS, SettingsActions.WIFI),
        ),
        minSdk = 30,
        requires = setOf(Grant.DUMP),
        timeout = 20.seconds,
        failsWhen = "a saved open, Enhanced Open or WEP network joins automatically",
    )

    override suspend fun run(context: ScanContext): Outcome = dumpsys.checkSavedNetworks(context.sdkInt, WifiConcern.OPEN_AUTOJOIN) { saved, source ->
        val autojoining = saved.filter { it.insecure && it.autojoin == true }
        val unread = saved.count { it.autojoin != false && (!it.securityKnown || it.insecure && it.autojoin == null) }
        // Android 17 skips these while Advanced Protection is on; only a positive reading counts.
        val protection = if (autojoining.any { it.autojoinWithAdvancedProtection == false }) policy.advancedProtection() else null
        val heldBack = if ((protection as? Reading.Value)?.value == true) {
            autojoining.filter { it.autojoinWithAdvancedProtection == false }
        } else {
            emptyList()
        }
        val counted = autojoining - heldBack.toSet()

        val evidence = buildList {
            add(Evidence("Saved Wi-Fi networks", saved.size.toString(), source))
            add(Evidence("Without a password or using WEP", saved.count { it.insecure }.toString(), source))
            if (unread > 0) add(Evidence("Auto-join risk unverified", unread.toString(), source))
            protection?.let { add(it.toEvidence("Advanced Protection")) }
            // A network's name can say where you live, work or travel.
            counted.forEach { add(Evidence("Joins automatically", it.ssid, source, note = kind(it), personal = true)) }
            heldBack.forEach {
                add(Evidence("Kept from joining by Advanced Protection", it.ssid, source, note = kind(it), personal = true))
            }
        }
        if (counted.isNotEmpty()) {
            val n = counted.size
            return@checkSavedNetworks Outcome.fail(
                "${count(n, "saved Wi-Fi network")} without a password ${if (n == 1) "joins" else "join"} " +
                    "automatically: ${counted.map { it.ssid }.joinNames()}",
                evidence,
            )
        }
        when {
            saved.isEmpty() -> Outcome.pass("No saved Wi-Fi networks", evidence)
            unread > 0 -> Outcome.unknown("Could not verify auto-connect or security for ${count(unread, "saved Wi-Fi network")}", evidence)
            saved.all { it.securityKnown && !it.insecure } -> Outcome.pass("Every saved Wi-Fi network needs a password", evidence)
            heldBack.isNotEmpty() -> Outcome.pass(
                "Advanced Protection keeps saved Wi-Fi networks without a password from joining automatically",
                evidence,
            )
            else -> Outcome.pass("Saved Wi-Fi networks without a password don't join automatically", evidence)
        }
    }

    private fun kind(network: SavedNetworksDump.SavedNetwork): String = listOfNotNull(
        "open or WEP".takeIf { network.openOrWep }
            ?: "open".takeIf { SavedNetworksDump.TYPE_OPEN in network.securityTypes },
        "Enhanced Open".takeIf { SavedNetworksDump.TYPE_OWE in network.securityTypes },
        "WEP".takeIf { SavedNetworksDump.TYPE_WEP in network.securityTypes },
    ).joinToString(" or ")
}
