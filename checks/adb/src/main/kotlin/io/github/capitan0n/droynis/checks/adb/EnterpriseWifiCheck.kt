package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.count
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
import kotlin.time.Duration.Companion.seconds

class EnterpriseWifiCheck(private val dumpsys: Dumpsys) : Check {

    override val spec = CheckSpec(
        id = "NETW-3108",
        category = Category.NETWORK,
        title = "Enterprise Wi-Fi server validation",
        severity = Severity.WARNING,
        explanation = "Enterprise Wi-Fi, such as eduroam or a workplace network, uses an authentication server. " +
            "For methods such as PEAP, TTLS and TLS, checking the server's certificate helps the phone tell " +
            "a legitimate server from an impostor. Without it, a fake hotspot may capture your sign-in " +
            "credentials. Droynis checks the settings of saved networks without connecting to them.",
        remediation = Remediation(
            text = "Review the CA certificate and domain in the saved network's settings. If they differ from " +
                "your school or workplace's instructions, set up the network again using its official profile " +
                "or the CA certificate and server domain it specifies. For eduroam, use your institution's instructions.",
            settingsActions = listOf(SettingsActions.WIFI_SAVED_NETWORKS, SettingsActions.WIFI),
        ),
        minSdk = 30,
        requires = setOf(Grant.DUMP),
        timeout = 20.seconds,
        failsWhen = "a saved enterprise Wi-Fi network is configured to skip server certificate validation",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val dump = dumpsys.dump(WifiMacCheck.SERVICE)
        if (dump !is Reading.Value) {
            return dumpsys.verifyWifiInventory(null, Outcome.unknown("Could not read the Wi-Fi service",
                listOf(Evidence("Wi-Fi service", null, dump.source))), WifiConcern.ENTERPRISE)
        }
        val parsed = SavedNetworksDump.parse(dump.value, context.sdkInt)
        if (parsed !is SavedNetworksDump.Result.Parsed) {
            // Parser diagnostics may contain fragments of the dump, including enterprise identities.
            return dumpsys.verifyWifiInventory(null, Outcome.unknown("Could not read the saved Wi-Fi networks",
                listOf(Evidence("Wi-Fi service", null, dump.source))), WifiConcern.ENTERPRISE)
        }

        val saved = parsed.networks.filterNot { it.ephemeral }
        val bypassed = saved.filter { it.enterpriseValidation == EnterpriseWifiValidation.BYPASSED }
        val configured = saved.filter { it.enterpriseValidation == EnterpriseWifiValidation.CONFIGURED }
        val unverified = saved.mapNotNull { network ->
            val reason = if (network.securityKnown) {
                network.enterpriseValidation.unknownReason
            } else {
                "Android's output did not identify this saved network's security type."
            }
            reason?.let { network.ssid to it }
        }
        val evidence = buildList {
            add(Evidence("Server validation configured", configured.size.toString(), dump.source))
            add(Evidence("Server validation skipped", bypassed.size.toString(), dump.source))
            if (unverified.isNotEmpty()) {
                add(Evidence("Server validation unverified", unverified.size.toString(), dump.source))
            }
            configured.forEach {
                add(Evidence("Network with server validation configured", it.ssid, dump.source, personal = true))
            }
            bypassed.forEach { add(Evidence("Enterprise Wi-Fi network", it.ssid, dump.source, personal = true)) }
            unverified.forEach { (ssid, reason) ->
                add(Evidence("Unverified saved Wi-Fi network", ssid, dump.source, personal = true))
                add(Evidence("Why validation could not be verified", reason, dump.source))
            }
        }
        val result = when {
            bypassed.isNotEmpty() -> Outcome.fail(
                "${count(bypassed.size, "saved enterprise Wi-Fi network skips", "saved enterprise Wi-Fi networks skip")} " +
                    "server certificate validation",
                evidence,
            )
            unverified.size == 1 -> Outcome.unknown(unverified.single().second, evidence)
            unverified.isNotEmpty() -> Outcome.unknown(
                "Could not verify server validation for ${unverified.size} saved Wi-Fi networks",
                evidence,
            )
            configured.isNotEmpty() -> Outcome.pass("Saved enterprise Wi-Fi networks have server validation configured", evidence)
            else -> Outcome.unsupported("No saved enterprise Wi-Fi networks use certificate-based server verification", evidence)
        }
        return dumpsys.verifyWifiInventory(saved.map { it.networkId }.toSet(), result, WifiConcern.ENTERPRISE)
    }
}

enum class EnterpriseWifiValidation(val unknownReason: String? = null) {
    NOT_APPLICABLE,
    CONFIGURED,
    BYPASSED,
    UNREADABLE_CONFIG("Could not read the enterprise Wi-Fi settings in Android's output."),
    UNVERIFIED_EAP("Could not identify the enterprise authentication method."),
    TRUST_ON_FIRST_USE("This profile uses Trust on First Use. Droynis could not verify the saved server trust."),
    UNVERIFIED_FLAGS("Could not read the server validation options in Android's output."),
    CONFLICTING_CA("Android shows both a CA setting and approval to skip CA validation."),
    UNVERIFIED_BYPASS("Android shows approval to skip CA validation, but the other settings are inconclusive."),
    UNVERIFIED_CA("Android's output did not confirm a CA certificate or system CA store."),
    UNVERIFIED_SERVER_NAME("Android's output did not confirm an expected server name."),
    UNVERIFIED_CA_AND_SERVER_NAME("Android's output did not confirm a CA or an expected server name."),
}

internal object EnterpriseWifiDump {
    // WifiConfiguration security types EAP, EAP_WPA3_ENTERPRISE_192_BIT and EAP_WPA3_ENTERPRISE.
    val SECURITY_TYPES = setOf(3, 5, 9)
    val LEGACY_KEY_MODES = setOf("WPA_EAP", "IEEE8021X", "FT_EAP", "SUITE_B_192", "WPA_EAP_SHA256")
    private val SERVER_CERT_METHODS = setOf("PEAP", "TLS", "TTLS", "WFA-UNAUTH-TLS")
    private val OTHER_METHODS = setOf("PWD", "SIM", "AKA", "AKA'")
    private val FIELD = Regex("""([a-z][a-z0-9_]*)(?::)?[ \t]+(.+)""")
    private const val CA_CERT = "ca_cert"
    private const val CA_ALIAS_PREFIX = "keystore://CACERT_"

    /** The lines in WifiEnterpriseConfig.toString(), between the enterprise and IP sections. */
    fun read(tail: List<String>, allowLegacy: Boolean): EnterpriseWifiValidation {
        val end = tail.indexOfFirst { it.trim() == "IP config:" }
        if (end < 0) return EnterpriseWifiValidation.UNREADABLE_CONFIG
        val fields = mutableMapOf<String, String>()
        for (i in 0 until end) {
            val line = tail[i].trim()
            if (line.isEmpty()) continue
            val (key, value) = FIELD.matchEntire(line)?.destructured
                ?: return EnterpriseWifiValidation.UNREADABLE_CONFIG
            // A wrapped or truncated identity can look like configuration lines. Accept one complete field per line.
            if (value.startsWith('"')) {
                val quotes = value.count { it == '"' }
                // Some Android builds wrap a CA alias in another pair of quotes.
                if (!value.endsWith('"') || (quotes != 2 && !(key == CA_CERT && quotes == 4))) {
                    return EnterpriseWifiValidation.UNREADABLE_CONFIG
                }
            }
            if (fields.put(key, value) != null) return EnterpriseWifiValidation.UNREADABLE_CONFIG
        }
        val method = fields["eap_method"]
        if (method in OTHER_METHODS) return EnterpriseWifiValidation.NOT_APPLICABLE
        if (method !in SERVER_CERT_METHODS) return EnterpriseWifiValidation.UNVERIFIED_EAP

        val tofu = fields["trust_on_first_use"]
        val approvedNoCa = fields["user_approve_no_ca_cert"]
        if (tofu == "true") return EnterpriseWifiValidation.TRUST_ON_FIRST_USE
        if (tofu != null && tofu != "false" || approvedNoCa != null && approvedNoCa.toBooleanStrictOrNull() == null) {
            return EnterpriseWifiValidation.UNVERIFIED_FLAGS
        }

        val caCert = fields[CA_CERT].caCertificateConfigured()
        val caPath = fields["ca_path"].configured()
        val domain = fields["domain_suffix_match"].configured()
        val alternateSubject = fields["altsubject_match"].configured()
        val hasCa = caCert == true || caPath == true
        val hasServerName = domain == true || alternateSubject == true
        val caAbsent = caCert == false && caPath == false
        return when {
            approvedNoCa == "true" && hasCa -> EnterpriseWifiValidation.CONFLICTING_CA
            approvedNoCa == "true" && tofu == "false" && caAbsent -> EnterpriseWifiValidation.BYPASSED
            approvedNoCa == "true" -> EnterpriseWifiValidation.UNVERIFIED_BYPASS
            // Older AOSP releases had no approval flag. Require both CA fields to be explicitly empty.
            allowLegacy && approvedNoCa == null && tofu == null && caAbsent &&
                CA_CERT in fields && "ca_path" in fields -> EnterpriseWifiValidation.BYPASSED
            hasCa && hasServerName -> EnterpriseWifiValidation.CONFIGURED
            hasCa -> EnterpriseWifiValidation.UNVERIFIED_SERVER_NAME
            hasServerName -> EnterpriseWifiValidation.UNVERIFIED_CA
            else -> EnterpriseWifiValidation.UNVERIFIED_CA_AND_SERVER_NAME
        }
    }

    private fun String?.caCertificateConfigured(): Boolean? {
        if (this == null || count { it == '"' } <= 2) return configured()
        if (!startsWith('"') || !endsWith('"')) return null
        val reference = substring(1, lastIndex)
        val inner = reference.removePrefix(CA_ALIAS_PREFIX)
        val alias = when {
            inner.startsWith("\\\"") && inner.endsWith("\\\"") -> inner.drop(2).dropLast(2)
            inner.startsWith('"') && inner.endsWith('"') -> inner.drop(1).dropLast(1)
            // Android strips the outer quotes from a keystore reference. Its alias may contain
            // a quoted component followed by a suffix. Only interpret this shape with the CA prefix.
            reference.startsWith(CA_ALIAS_PREFIX) && inner.substringAfter('"', "").substringBefore('"').isNotBlank() ->
                inner.replace("\"", "")
            else -> return null
        }
        val name = alias.removePrefix(CA_ALIAS_PREFIX).trim()
        // A second quote pair around an empty or masked value does not establish a CA.
        if (name.isEmpty() || name.equals("NULL", ignoreCase = true) || '"' in name) return null
        return "\"$name\"".configured()
    }

    /** null means the field exists but uses a redacted or unrecognized representation. */
    private fun String?.configured(): Boolean? = when {
        this == null || this == "NULL" || this == "\"\"" -> false
        startsWith('"') && endsWith('"') && none { it == '<' || it == '>' || it == '*' } &&
            substring(1, lastIndex).isNotBlank() -> true
        else -> null
    }
}
