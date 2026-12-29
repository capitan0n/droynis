package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.SystemSettings
import io.github.capitan0n.droynis.checks.base.UserDump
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
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class PasspointCheck(
    private val dumpsys: Dumpsys,
    private val samsungWifiSettings: SystemSettings? = null,
    private val supported: () -> Boolean,
) : Check {
    override val spec = CheckSpec(
        id = "NETW-3107",
        category = Category.NETWORK,
        title = "Hotspot 2.0 (Passpoint)",
        severity = Severity.INFO,
        informationalOnly = true,
        explanation = "Passpoint lets your phone automatically join participating Wi-Fi networks using trusted " +
            "provider profiles. Keeping it enabled allows automatic connections through those profiles. " +
            "Review the switch and any saved providers if you do not use this feature.",
        remediation = Remediation(
            "On Samsung, open Wi-Fi › More options (⋮) › Advanced › Hotspot 2.0 and turn it off if you do not use it. " +
                "On other phones, look for Passpoint in Wi-Fi preferences.",
            settingsActions = if (samsungWifiSettings != null) {
                listOf(SettingsActions.SAMSUNG_ADVANCED_WIFI, SettingsActions.WIFI)
            } else {
                listOf(SettingsActions.WIFI)
            },
            highlightKey = if (samsungWifiSettings != null) "wifi_hotspot20_enable" else null,
        ),
        requires = setOf(Grant.DUMP),
        timeout = 20.seconds,
        failsWhen = "never (reports the Hotspot 2.0 switch)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        if (!supported()) return Outcome.unsupported("This device does not advertise Hotspot 2.0 support")
        val samsung = if (context.sdkInt in 30..32) samsungWifiSettings?.secure("wifi_hotspot20_enable") else null
        // Samsung stores explicit off/on as 0/1 and carrier defaults off/on as 2/3.
        val samsungEnabled = when ((samsung as? Reading.Value)?.value?.trim()) {
            "0", "2" -> false
            "1", "3" -> true
            else -> null
        }
        val dump = dumpsys.dump(WifiMacCheck.SERVICE)
        if (dump !is Reading.Value && samsungEnabled == null) {
            val evidence = listOf(dump.toEvidence("Wi-Fi service")) + listOfNotNull(
                samsung?.toEvidence("Samsung Hotspot 2.0") { it ?: "not set" },
            )
            if (dump is Reading.Unsupported) {
                return Outcome.unsupported("Hotspot 2.0 is unavailable (${dump.reason})", evidence)
            }
            return Outcome.unknown("The Hotspot 2.0 switch could not be read", evidence)
        }
        val lines = (dump as? Reading.Value)?.let { dumpLines(it.value) }.orEmpty()
        val enabled = samsungEnabled ?: PasspointDump.enabled(lines)
        val switchSource = if (samsungEnabled != null) requireNotNull(samsung).source else dump.source
        val user = context.appUid?.div(100_000)
        val legacySingleUser = if (user == 0 && PasspointDump.needsProfileFallback(lines)) {
            val users = dumpsys.dump("user")
            val text = (users as? Reading.Value)?.value
            text != null && text.lineSequence().any { it.trim() == "Users:" } &&
                "DUMP TIMEOUT" !in text && UserDump.parse(text)?.map { it.id } == listOf(0)
        } else false
        val providers = PasspointDump.providers(lines, user, legacySingleUser)
        val evidence = buildList {
            add(Evidence("Hotspot 2.0", enabled?.let { on -> if (on) "on" else "off" }, switchSource))
            add(Evidence("Saved provider profiles", providers?.size?.toString(), dump.source,
                note = when {
                    providers == null -> "provider inventory or profile attribution unavailable; switch assessed independently"
                    legacySingleUser -> "profile corroborated by the single main user"
                    else -> null
                }))
            providers?.forEach { (domain, autoJoin) ->
                add(Evidence("Provider", domain, dump.source, personal = true, note = when (autoJoin) {
                    true -> "auto-join allowed"
                    false -> "auto-join off"
                    null -> "auto-join setting unreadable"
                }))
            }
        }
        return when (enabled) {
            null -> Outcome.unknown("The Hotspot 2.0 switch could not be read", evidence)
            true -> Outcome.pass("Hotspot 2.0 is on", evidence)
            false -> Outcome.pass("Hotspot 2.0 is off", evidence)
        }
    }
}

internal object PasspointDump {
    private const val begin = "PasspointManager - Providers Begin ---"
    private const val end = "PasspointManager - Providers End ---"
    private val domain = Regex("""(?=.{1,253}$)(?:[a-zA-Z0-9-]+\.)+[a-zA-Z0-9-]+""")
    private val autoJoin = Regex("""CarrierId:-?[0-9]+SubscriptionId:-?[0-9]+IsAutojoinEnabled:(true|false)mIsMacRandomizationEnabled:""")

    fun enabled(lines: List<String>): Boolean? {
        // The manager's runtime flag and the saved switch should agree when both are present.
        val values = mutableListOf<Boolean>()
        for (i in lines.indices) {
            if (lines[i] == "Dump of PasspointManager" && lines.getOrNull(i + 1)?.startsWith("mEnabled: ") == true) {
                values += lines[i + 1].substringAfter(": ").toBooleanStrictOrNull() ?: return null
            }
            if (lines[i] == "Dump of PasspointManager" &&
                lines.getOrNull(i + 1)?.startsWith("mRequestANQPEnabled ") == true &&
                lines.getOrNull(i + 2)?.startsWith("mIsPasspointEnabled ") == true &&
                lines.getOrNull(i + 3) == begin
            ) {
                values += lines[i + 2].substringAfter(' ').toBooleanStrictOrNull() ?: return null
            }
            if (lines[i].startsWith("WifiPasspointState ") && lines.getOrNull(i - 1)?.startsWith("WifiScoringState ") == true) {
                values += lines[i].substringAfter(' ').toBooleanStrictOrNull() ?: return null
            }
        }
        return values.distinct().singleOrNull()
    }

    fun needsProfileFallback(lines: List<String>): Boolean =
        lines.none { it.startsWith("WifiStateUser ") } && begin in lines && end in lines

    fun providers(lines: List<String>, user: Int?, legacySingleUser: Boolean = false): List<Pair<String, Boolean?>>? {
        if (user == null) return null
        val users = lines.filter { it.startsWith("WifiStateUser ") }
        if (users.singleOrNull() != "WifiStateUser $user" &&
            !(user == 0 && users.isEmpty() && legacySingleUser)) return null
        val start = lines.indices.singleOrNull { lines[it] == begin } ?: return null
        val stop = lines.indices.singleOrNull { lines[it] == end } ?: return null
        if (stop <= start) return null
        val entries = lines.subList(start + 1, stop).filter { it.isNotBlank() }
        val starts = entries.indices.filter { entries[it].startsWith("ProviderId:") }
        if (entries.isNotEmpty() && starts.firstOrNull() != 0) return null
        return starts.mapIndexed { index, offset ->
            val block = entries.subList(offset, starts.getOrNull(index + 1) ?: entries.size)
            val configStart = block.indexOf("Configuration Begin ---")
            // PasspointProvider appends "Configuration End ---" directly to the last config field.
            val configEnd = block.indexOfFirst { it.endsWith("Configuration End ---") }
            val fqdn: String
            val allowed: Boolean?
            if (configStart >= 0) {
                if (configEnd <= configStart) return null
                val config = block.subList(configStart + 1, configEnd + 1)
                val home = config.indexOf("HomeSP Begin ---")
                if (home < 0) return null
                fqdn = config.getOrNull(home + 1)?.takeIf { it.startsWith("FQDN: ") }?.substringAfter(": ") ?: return null
                allowed = autoJoin.findAll(config.last()).singleOrNull()?.groupValues?.get(1)?.toBooleanStrictOrNull()
            } else {
                fqdn = block.singleOrNull { it.startsWith("FQDN:") }?.substringAfter(':')?.trim() ?: return null
                allowed = null
            }
            if (!domain.matches(fqdn)) return null
            fqdn to allowed
        }
    }
}
