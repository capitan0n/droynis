package io.github.capitan0n.droynis.checks.root

import io.github.capitan0n.droynis.checks.base.count
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence
import java.io.IOException
import java.io.StringReader
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException
import kotlin.time.Duration.Companion.seconds
import org.w3c.dom.Element
import org.w3c.dom.Node
import org.xml.sax.InputSource
import org.xml.sax.SAXException
import org.xml.sax.helpers.DefaultHandler

class WirelessDebuggingNetworksCheck(private val root: RootShellProbe) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2303",
        category = Category.ACCESS_CONTROL,
        title = "Wi-Fi networks trusted for wireless debugging",
        severity = Severity.NOTICE,
        explanation = "When you choose \"Always allow on this network\", Android remembers the Wi-Fi access " +
            "point and skips the network confirmation when wireless debugging is enabled there again. " +
            "Computers still need ADB authorization. Android saves the access point's MAC address " +
            "(BSSID), so several access points with the same Wi-Fi name can count separately.",
        remediation = Remediation(
            text = "In Developer options tap \"Revoke USB debugging authorizations\" to clear the saved " +
                "network approvals. This also clears saved computer authorizations, so you will need to " +
                "authorize or pair your computers again.",
            settingsActions = listOf(SettingsActions.DEVELOPER_OPTIONS),
            highlightKey = "clear_adb_keys",
        ),
        minSdk = 30,
        requires = setOf(Grant.ROOT),
        // Root reads share one shell, so a check may wait for others.
        timeout = 15.seconds,
        failsWhen = "a Wi-Fi access point has a saved wireless debugging approval",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val file = root.adbWifiKeystore()
        val reading = listOf(file.toEvidence(KEYSTORE) { if (it == null) "no file" else "read" })
        return file.evaluate("The wireless debugging keystore", reading) { text ->
            val networks = if (text == null) emptySet() else parseNetworks(text)
            if (networks == null) {
                return@evaluate Outcome.unknown("The wireless debugging keystore format is unrecognized", reading)
            }

            val evidence = listOf(Evidence("Approved Wi-Fi access points", networks.size.toString(), file.source)) +
                networks.map { Evidence("Access point BSSID", it, file.source, personal = true) }
            if (networks.isEmpty()) {
                Outcome.pass("No Wi-Fi access point is trusted for wireless debugging", evidence)
            } else {
                Outcome.fail(
                    "${count(networks.size, "Wi-Fi access point is", "Wi-Fi access points are")} trusted for wireless debugging",
                    evidence,
                )
            }
        }
    }

    companion object {
        const val KEYSTORE = "/data/misc/adb/adb_temp_keys.xml"
        private val BSSID = Regex("(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}")

        private fun parseNetworks(text: String): Set<String>? {
            // The Android keystore has no document type. Reject DTDs before parsing on any runtime.
            if ("<!DOCTYPE" in text) return null
            val store = try {
                val parser = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }.newDocumentBuilder()
                parser.setErrorHandler(DefaultHandler())
                parser.parse(InputSource(StringReader(text))).documentElement
            } catch (_: SAXException) {
                return null
            } catch (_: IOException) {
                return null
            } catch (_: ParserConfigurationException) {
                return null
            }
            if (store.tagName != "keyStore" || store.namespaceURI != null || store.getAttribute("version") != "1") return null

            val networks = sortedSetOf<String>()
            val entries = store.childNodes
            for (index in 0 until entries.length) {
                val entry = entries.item(index)
                if (entry !is Element) {
                    if (entry.nodeType == Node.COMMENT_NODE || entry.textContent.isBlank()) continue
                    return null
                }
                if (entry.namespaceURI != null || entry.hasChildNodes()) return null
                when (entry.tagName) {
                    "adbKey" -> Unit
                    "wifiAP" -> {
                        val bssid = entry.getAttribute("bssid")
                        if (!BSSID.matches(bssid)) return null
                        networks.add(bssid.lowercase())
                    }
                    else -> return null
                }
            }
            return networks
        }
    }
}
