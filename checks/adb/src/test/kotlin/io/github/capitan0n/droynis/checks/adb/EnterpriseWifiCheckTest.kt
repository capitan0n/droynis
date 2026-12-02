package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.adb.OpenWifiCheckTest.Companion.PSK
import io.github.capitan0n.droynis.checks.adb.OpenWifiCheckTest.Companion.dump
import io.github.capitan0n.droynis.checks.adb.OpenWifiCheckTest.Companion.network
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.report.PersonalDetails
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class EnterpriseWifiCheckTest {

    private val source = Source("dumpsys wifi", Grant.DUMP)
    private val caPath = """ca_path "/system/etc/security/cacerts""""
    private val domain = """domain_suffix_match "auth.example.edu""""
    private val approvedNoCa = listOf("trust_on_first_use: false", "user_approve_no_ca_cert: true")

    private fun check(text: String) = EnterpriseWifiCheck(
        object : Dumpsys {
            override fun dump(service: String, vararg args: String) =
                Reading.Value(text, source).also { assertEquals("wifi", service) }
        },
    )

    private suspend fun outcome(text: String, sdkInt: Int = 37) = check(text).run(
        ScanContext(ZonedDateTime.of(2026, 12, 1, 0, 0, 0, 0, ZoneOffset.UTC), sdkInt = sdkInt),
    )

    @Test
    fun `a CA and server name constraint pass for WPA2 and WPA3 enterprise`() = runTest {
        val systemCa = enterprise(caPath, domain)
        val customCa = enterprise(
            """ca_cert "keystore://CACERT_enterprise"""",
            """altsubject_match "DNS:auth.example.edu"""",
            method = "TTLS",
            type = 9,
        )
        assertEquals(Status.PASS, outcome(dump(systemCa)).status)
        assertEquals(Status.PASS, outcome(dump(customCa)).status)
    }

    @Test
    fun `verified network names are shown as personal evidence and hidden in redacted reports`() = runTest {
        val text = dump(
            enterprise(caPath, domain),
            enterprise(caPath, domain, id = 1, ssid = "Work Wi-Fi"),
            network(2, "Home", PSK),
        )
        val result = outcome(text)
        val label = "Network with server validation configured"
        val networks = result.evidence.filter { it.label == label }
        assertEquals(Status.PASS, result.status)
        assertEquals(listOf("eduroam", "Work Wi-Fi"), networks.map { it.value })
        assertTrue(networks.all { it.personal })
        val spec = check(text).spec
        val finding = Finding(spec, result.status, spec.severity, result.summary, result.evidence, 0)
        val redacted = PersonalDetails.hide(listOf(finding)).single()
        assertEquals(result.summary, redacted.summary)
        assertEquals(listOf(PersonalDetails.HIDDEN, PersonalDetails.HIDDEN), redacted.evidence.filter { it.label == label }.map { it.value })
        assertEquals("2", redacted.evidence.single { it.label == "Server validation configured" }.value)
    }

    @Test
    fun `an extra quote pair around a CA alias still allows validation to be verified`() = runTest {
        val aliases = listOf(
            "\"\"keystore://CACERT_enterprise\"\"",
            "\"keystore://CACERT_\"enterprise\"\"",
            "\"keystore://CACERT_\\\"enterprise\\\"\"",
        )
        for (alias in aliases) {
            assertEquals(Status.PASS, outcome(dump(enterprise("ca_cert $alias", domain))).status)
        }
    }

    @Test
    fun `a CA keystore alias can include a quoted component and suffix`() = runTest {
        val cert = "ca_cert \"keystore://CACERT_\"eduroam\"_WPA_EAP_PEAP_0\""
        val result = outcome(dump(enterprise(cert, "ca_path NULL", domain)))
        assertEquals(Status.PASS, result.status)
        assertFalse(result.evidence.any { it.value?.contains("CACERT_") == true })
        assertEquals(Status.UNKNOWN, outcome(dump(enterprise(cert, "ca_path NULL"))).status)
        assertEquals(Status.UNKNOWN, outcome(dump(enterprise(cert, domain, *approvedNoCa.toTypedArray()))).status)
    }

    @Test
    fun `ambiguous extra quotes never establish a CA or a bypass`() = runTest {
        val values = listOf(
            "\"\"NULL\"\"",
            "\"\"<redacted>\"\"",
            "\"\"",
            "\"first\" \"second\"",
            "\"keystore://CACERT_first\" \"second\"",
            "\"unrecognized\"eduroam\"_suffix\"",
            "\"keystore://CACERT_\"<redacted>\"_suffix\"",
        )
        for (value in values) {
            assertEquals(Status.UNKNOWN, outcome(dump(enterprise("ca_cert $value", domain))).status)
        }
        val masked = "ca_cert \"\"<redacted>\"\""
        assertEquals(Status.UNKNOWN, outcome(dump(enterprise(masked, *approvedNoCa.toTypedArray()))).status)
        assertEquals(Status.PASS, outcome(dump(enterprise(masked, caPath, domain))).status)
    }

    @Test
    fun `explicit no-CA approval fails and keeps identifying data in personal evidence only`() = runTest {
        val result = outcome(dump(enterprise(*approvedNoCa.toTypedArray())))
        assertEquals(Status.FAIL, result.status)
        assertFalse(result.summary.contains("eduroam"))
        assertTrue(result.evidence.single { it.value == "eduroam" }.personal)
        assertFalse(result.evidence.any { it.value?.contains("student@example.edu") == true })
    }

    @Test
    fun `unverified saved networks identify the profile and explain the missing evidence`() = runTest {
        val cases = listOf(
            enterprise(caPath) to "expected server name",
            enterprise(domain) to "CA certificate or system CA store",
            enterprise("ca_cert <redacted>", *approvedNoCa.toTypedArray()) to "settings are inconclusive",
            enterprise("trust_on_first_use: true", "user_approve_no_ca_cert: true") to "Trust on First Use",
            enterprise(caPath, domain, *approvedNoCa.toTypedArray()) to "both a CA setting and approval",
            enterprise("user_approve_no_ca_cert: true") to "settings are inconclusive",
            enterprise(method = "UNRECOGNIZED") to "authentication method",
            enterprise("trust_on_first_use: <redacted>") to "server validation options",
        )
        for ((network, reason) in cases) {
            val result = outcome(dump(network))
            assertEquals(Status.UNKNOWN, result.status)
            assertTrue(result.summary.contains(reason), result.summary)
            val evidence = result.evidence.single { it.label == "Unverified saved Wi-Fi network" }
            assertEquals("eduroam", evidence.value)
            assertEquals(result.summary, result.evidence.single { it.label == "Why validation could not be verified" }.value)
            assertTrue(evidence.personal)
            assertFalse(result.summary.contains("eduroam"))
            assertFalse(result.evidence.any { it.value?.contains("student@example.edu") == true })
        }
    }

    @Test
    fun `hiding personal details keeps the reason but hides the network name`() = runTest {
        val text = dump(enterprise(caPath))
        val spec = check(text).spec
        val result = outcome(text)
        val finding = Finding(spec, result.status, spec.severity, result.summary, result.evidence, 0)
        val redacted = PersonalDetails.hide(listOf(finding)).single()

        assertEquals(result.summary, redacted.summary)
        assertEquals(PersonalDetails.HIDDEN, redacted.evidence.single { it.label == "Unverified saved Wi-Fi network" }.value)
        assertEquals(result.summary, redacted.evidence.single { it.label == "Why validation could not be verified" }.value)
    }

    @Test
    fun `personal Wi-Fi, SIM based EAP and app suggestions are outside this check`() = runTest {
        val suggestion = enterprise(*approvedNoCa.toTypedArray(), suggestion = true)
        assertEquals(Status.UNSUPPORTED, outcome(dump(network(0, "Home", PSK))).status)
        assertEquals(Status.UNSUPPORTED, outcome(dump(enterprise(method = "AKA'"))).status)
        assertEquals(Status.UNSUPPORTED, outcome(dump(suggestion)).status)
        assertEquals(Status.UNSUPPORTED, outcome(dump()).status)
    }

    @Test
    fun `legacy Android requires explicit empty CA fields before warning`() = runTest {
        fun legacy(vararg fields: String): String {
            val modern = enterprise(*fields, android17 = false)
            return modern.substringBefore("SecurityParams List:")
                .replace("KeyMgmt: WPA_PSK Protocols:", "KeyMgmt: WPA_EAP IEEE8021X Protocols:") +
                "Enterprise config:" + modern.substringAfter("Enterprise config:")
        }
        assertEquals(Status.PASS, outcome(dump(legacy(caPath, domain)), sdkInt = 30).status)
        assertEquals(Status.FAIL, outcome(dump(legacy("ca_cert NULL", "ca_path NULL")), sdkInt = 30).status)
        assertEquals(Status.UNKNOWN, outcome(dump(legacy("ca_cert NULL")), sdkInt = 30).status)
    }

    @Test
    fun `ambiguous or incomplete dump sections stay unknown`() = runTest {
        val duplicate = enterprise(caPath, domain, "domain_suffix_match NULL")
        val wrappedIdentity = enterprise(*approvedNoCa.toTypedArray())
            .replace("identity \"student@example.edu\"", "identity \"student\nca_cert NULL\n@example.edu\"")
        for (network in listOf(duplicate, wrappedIdentity)) {
            val result = outcome(dump(network))
            assertEquals(Status.UNKNOWN, result.status)
            assertEquals("Could not read the enterprise Wi-Fi settings in Android's output.", result.summary)
        }
        assertEquals(Status.UNKNOWN, outcome(dump(enterprise(caPath, domain)).substringBefore("Configured networks End")).status)
    }

    private fun enterprise(
        vararg fields: String,
        method: String = "PEAP",
        type: Int = 3,
        suggestion: Boolean = false,
        android17: Boolean = true,
        id: Int = 0,
        ssid: String = "eduroam",
    ): String = network(
        id,
        ssid,
        listOf(type to true),
        flags = if (suggestion) "not-shared ephemeral trusted fromWifiNetworkSuggestion" else "not-shared trusted",
        android17 = android17,
    ).replace(
        "Enterprise config:\n",
        (listOf("Enterprise config:", "identity \"student@example.edu\"", "password <removed>") +
            fields + listOf("eap_method: $method", " ocsp: 0")).joinToString("\n", postfix = "\n"),
    )
}
