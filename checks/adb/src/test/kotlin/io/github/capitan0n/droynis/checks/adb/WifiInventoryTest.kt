package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.AdminApp
import io.github.capitan0n.droynis.checks.base.DevicePolicy
import io.github.capitan0n.droynis.checks.base.EncryptionStatus
import io.github.capitan0n.droynis.core.*
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class WifiInventoryTest {
    private val source = Source("dumpsys wifi", Grant.SHIZUKU)
    private val listSource = Source("cmd wifi list-networks", Grant.SHIZUKU)
    private val context = ScanContext(ZonedDateTime.now(), sdkInt = 33)
    private val header = "Network Id      SSID                         Security type"
    private val list = """
        Network Id      SSID                         Security type
        0            private-test                    wpa2-psk
        0            private-test                    wpa3-sae^
        1            test-open                       open
        1            test-open                       owe^
        2            test-enterprise                 wpa2-enterprise
        2            test-enterprise                 wpa3 enterprise^
    """.trimIndent()
    private val emptyDump = """
        mWifiInfo SSID: "test", BSSID: 12:34:56:78:9a:bc, MAC: da:a1:19:3c:5e:01, IP: 0, Supplicant state: COMPLETED, Net ID: 0,
        WifiConfigManager - Configured networks Begin ----
        WifiConfigManager - Configured networks End ----
    """.trimIndent()

    private fun dumpsys(listText: String, dumpText: String = emptyDump) = object : Dumpsys {
        override fun dump(service: String, vararg args: String) = Reading.Value(dumpText, source)
        override fun wifiList() = Reading.Value(listText, listSource)
    }
    private val policy = object : DevicePolicy {
        override fun encryptionStatus(): Reading<EncryptionStatus> = error("unused")
        override fun activeAdmins(): Reading<List<AdminApp>> = error("unused")
        override fun advancedProtection(): Reading<Boolean> = Reading.Value(false, source)
    }

    @Test fun `transition rows count once and malformed lists are not empty inventories`() {
        val networks = WifiListDump.parse(list)!!.networks
        assertEquals(setOf(0, 1, 2), networks.keys)
        assertTrue(networks.values.all { it.securityKnown })
        assertEquals(setOf(WifiListMode.PERSONAL), networks.getValue(0).modes)
        assertEquals(setOf(WifiListMode.OPEN, WifiListMode.OWE), networks.getValue(1).modes)
        assertEquals(setOf(WifiListMode.ENTERPRISE), networks.getValue(2).modes)
        assertEquals(emptySet(), WifiListDump.ids(header))
        assertNull(WifiListDump.ids(list + "\nPermission denial"))
        assertNull(WifiListDump.ids("Permission denied"))
        assertFalse(networks.toString().contains("private-test"))
    }

    @Test fun `AOSP combined modes and padded maximum length SSIDs are handled without retaining names`() {
        val aosp = listOf(header,
            "%-12d %-32s %s".format(2, "private sample with spaces", "wpa2-psk/wpa3-sae^"),
            "%-12d %-32s %s".format(4, "x".repeat(32), "open/owe^"),
            "%-12d %-32s %s".format(6, "private enterprise", "passpoint r1/r2/wpa3 enterprise^"),
        ).joinToString("\n")
        val networks = WifiListDump.parse(aosp)!!.networks
        assertTrue(networks.values.all { it.securityKnown })
        assertEquals(setOf(WifiListMode.PERSONAL), networks.getValue(2).modes)
        assertEquals(setOf(WifiListMode.OPEN, WifiListMode.OWE), networks.getValue(4).modes)
        assertEquals(setOf(WifiListMode.ENTERPRISE), networks.getValue(6).modes)
        assertFalse(networks.toString().contains("private"))
    }

    @Test fun `legacy AOSP and Samsung labels classify PSK SAE and EAP without leaking SSIDs`() {
        val legacy = listOf(header,
            "%-12d %-32s %s".format(0, "private-example one", "wpa2"),
            "%-12d %-32s %s".format(1, "private-example two", "wpa3"),
            "%-12d %-32s %s".format(2, "private-example enterprise", "eap"),
            "%-12d %-32s %s".format(3, "private-example open", "open"),
            "%-12d %-32s %s".format(4, "private-example enhanced", "owe"),
            "%-12d %-32s %s".format(5, "private-example unknown", "null"),
        ).joinToString("\n")
        val networks = WifiListDump.parse(legacy)!!.networks
        assertEquals((0..5).toSet(), networks.keys)
        assertEquals(setOf(WifiListMode.PERSONAL), networks.getValue(0).modes)
        assertEquals(setOf(WifiListMode.PERSONAL), networks.getValue(1).modes)
        assertEquals(setOf(WifiListMode.ENTERPRISE), networks.getValue(2).modes)
        assertEquals(setOf(WifiListMode.OPEN), networks.getValue(3).modes)
        assertEquals(setOf(WifiListMode.OWE), networks.getValue(4).modes)
        assertTrue(networks.filterKeys { it != 5 }.values.all { it.securityKnown })
        assertFalse(networks.getValue(5).securityKnown)
        assertFalse(networks.toString().contains("private-example"))
    }

    @Test fun `Samsung seven WPA2 networks can supplement security checks but not configuration checks`() = runTest {
        val legacy = (listOf(header) + (0..6).map { "%-12d %-32s %s".format(it, "example network $it", "wpa2") })
            .joinToString("\n")
        val oldContext = context.copy(sdkInt = 30)
        val fallback = dumpsys(legacy, "Unrecognized format")
        val checks = listOf(
            WepWifiCheck(fallback) to Status.PASS,
            OpenWifiCheck(fallback, policy) to Status.PASS,
            EnterpriseWifiCheck(fallback) to Status.UNSUPPORTED,
            WifiMacCheck(fallback) to Status.UNKNOWN,
            HiddenWifiCheck(fallback) to Status.UNKNOWN,
        )
        for ((check, expected) in checks) {
            val result = check.run(oldContext)
            assertEquals(expected, result.status, check.spec.id)
            assertEquals("7", result.evidence.single { it.label == "Saved network IDs in shell list" }.value)
            assertFalse(result.evidence.any { it.label == "Listed networks with unverified security types" })
        }
        val unresolved = dumpsys("$legacy\n7            old unknown mode                null", "Unrecognized format")
        assertEquals(Status.UNKNOWN, WepWifiCheck(unresolved).run(oldContext).status)
        val enterprise = dumpsys("$legacy\n7            legacy enterprise              eap", "Unrecognized format")
        assertEquals(Status.UNKNOWN, EnterpriseWifiCheck(enterprise).run(oldContext).status)
    }

    @Test fun `ColorOS list rules out WEP but not missing configuration settings`() = runTest {
        val dumpsys = dumpsys(list)
        for (check in listOf(WifiMacCheck(dumpsys), OpenWifiCheck(dumpsys, policy),
            HiddenWifiCheck(dumpsys), WepWifiCheck(dumpsys), EnterpriseWifiCheck(dumpsys))) {
            val result = check.run(context)
            assertEquals(if (check is WepWifiCheck) Status.PASS else Status.UNKNOWN, result.status, check.spec.id)
            assertEquals("3", result.evidence.single { it.label == "Saved network IDs in shell list" }.value)
            assertFalse(result.toString().contains("private-test"))
            if (check is OpenWifiCheck) assertEquals("1", result.evidence.single { it.label == "Listed networks with open, OWE or WEP modes" }.value)
            if (check is HiddenWifiCheck) assertNull(result.evidence.single { it.label == "Hidden (readable configurations)" }.value)
            if (check is WepWifiCheck) assertEquals("0", result.evidence.single { it.label == "Listed networks with WEP mode" }.value)
            if (check is EnterpriseWifiCheck) assertEquals("1", result.evidence.single { it.label == "Listed networks with enterprise or certificate Wi-Fi modes" }.value)
        }
        assertEquals(Status.FAIL, dumpsys.verifyWifiInventory(emptySet(), Outcome.fail("known issue")).status)
        assertEquals(Status.PASS, dumpsys.verifyWifiInventory(setOf(0, 1, 2), Outcome.pass("covered")).status)
    }

    @Test fun `unrecognized type or inconsistent duplicate cannot prove absence and a WEP candidate is explicit`() = runTest {
        val unknown = list + "\n3            open is a network name          future-mode"
        assertFalse(WifiListDump.parse(unknown)!!.networks.getValue(3).securityKnown)
        assertEquals(Status.UNKNOWN, WepWifiCheck(dumpsys(unknown)).run(context).status)
        val conflicting = list + "\n0            different-name                  wpa2-psk"
        assertFalse(WifiListDump.parse(conflicting)!!.networks.getValue(0).securityKnown)
        assertEquals(Status.UNKNOWN, WepWifiCheck(dumpsys(conflicting)).run(context).status)
        val candidate = WepWifiCheck(dumpsys(list + "\n3            test-wep                        wep")).run(context)
        assertEquals(Status.UNKNOWN, candidate.status) // list does not show whether WEP mode is enabled
        assertEquals("1", candidate.evidence.single { it.label == "Listed networks with WEP mode" }.value)
        assertTrue(candidate.summary.contains("enabled state not verified"))
    }

    @Test fun `list can supplement an unreadable dump only when it has a verified relevant inventory`() = runTest {
        val safe = "$header\n1            private                         wpa2-psk/wpa3-sae^"
        val missingDump = dumpsys(safe, "Unrecognized format")
        assertEquals(Status.PASS, WepWifiCheck(missingDump).run(context).status)
        assertEquals(Status.PASS, OpenWifiCheck(missingDump, policy).run(context).status)
        assertEquals(Status.UNSUPPORTED, EnterpriseWifiCheck(missingDump).run(context).status)
        assertEquals(Status.UNKNOWN, HiddenWifiCheck(missingDump).run(context).status)
        assertEquals(Status.UNKNOWN, WifiMacCheck(missingDump).run(context).status)
        assertEquals(Status.UNKNOWN, WepWifiCheck(dumpsys("No networks", "Unrecognized format")).run(context).status)
        assertEquals(Status.PASS, WepWifiCheck(dumpsys("No networks")).run(context).status)
    }
}
