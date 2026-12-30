package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Scanner
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest

class HardeningChecksTest {
    private val ids = setOf("INTG-1061", "INTG-1062", "INTG-1063", "INTG-1064", "INTG-1065", "ACCS-2017")
    private val pixel = mapOf(
        "ro.control_privapp_permissions" to "enforce",
        "ro.crypto.metadata.enabled" to "true",
        "ro.boot.veritymode" to "enforcing",
        "odsign.verification.done" to "1",
        "odsign.verification.success" to "1",
        "ro.arm64.memtag.bootctl_supported" to "1",
        "arm64.memtag.bootctl" to "default",
        "arm64.memtag.bootctl_loaded" to "1",
        "persist.arm64.memtag.system_server" to "off",
        "persist.arm64.memtag.app.com.android.nfc" to "off",
        "persist.arm64.memtag.app.com.android.se" to "off",
        "persist.arm64.memtag.app.com.google.android.bluetooth" to "off",
    )

    private fun checks(props: SystemProperties) =
        baseChecks(FakeProbes(properties = props)).filter { it.spec.id in ids }

    @Test
    fun `Pixel 10a observations are informational with bounded evidence and the original source`() = runTest {
        val source = Source("getprop", Grant.SHIZUKU)
        val checks = checks(FakeProperties(Reading.Value(pixel + ("ro.serialno" to "private"), source)))
        assertEquals(ids, checks.map { it.spec.id }.toSet())
        assertEquals(pixel.keys, HARDENING_KEYS.toSet())
        for (check in checks) {
            assertTrue(check.spec.informationalOnly)
            assertEquals(Severity.INFO, check.spec.severity)
            val result = check.outcome()
            assertEquals(Status.PASS, result.status, check.spec.id)
            assertTrue(result.evidence.isNotEmpty())
            assertFalse(result.toString().contains("private"))
            if (check.spec.id.startsWith("INTG")) {
                assertTrue(result.evidence.all { it.source == source && it.value == pixel[it.label] })
            }
            if (check is MemoryTaggingCheck) {
                assertTrue(result.summary.contains("default"))
                assertTrue(result.summary.contains("4 selected"))
            }
        }
    }

    @Test
    fun `missing hidden blank and malformed properties never establish a mode`() = runTest {
        for (read in listOf(unavailable(), value(emptyMap()), value(pixel.mapValues { " " }), value(pixel.mapValues { "?" }))) {
            for (check in checks(FakeProperties(read)).filterNot { it is ScreenShareProtectionsCheck }) {
                assertEquals(Status.UNKNOWN, check.status(), check.spec.id)
            }
        }
        assertEquals(Status.UNSUPPORTED, VerityModeCheck(FakeProperties(unsupported())).status())
    }

    @Test
    fun `older Android only attempts checks supported at that API level`() = runTest {
        val findings = Scanner().scan(checks(FakeProperties()), scanContext(sdk = 28)).toList()
        assertEquals(setOf("INTG-1064", "INTG-1065", "ACCS-2017"),
            findings.filter { it.status == Status.UNSUPPORTED }.map { it.spec.id }.toSet())
        assertTrue(findings.all { it.status == Status.UNSUPPORTED || it.status == Status.UNKNOWN })
        assertEquals(28, MetadataEncryptionCheck(FakeProperties()).spec.minSdk)
        assertEquals(35, ScreenShareProtectionsCheck(FakeSettings()).spec.minSdk)
    }

    @Test
    fun `explicit non enforcing states are still observations on a rooted phone`() = runTest {
        val props = FakeProperties(Reading.Value(mapOf(
            "ro.control_privapp_permissions" to "log",
            "ro.crypto.metadata.enabled" to "false",
            "ro.boot.veritymode" to "disabled",
            "odsign.verification.done" to "1",
            "odsign.verification.success" to "0",
            "ro.arm64.memtag.bootctl_supported" to "0",
        ), Source("su: getprop", Grant.ROOT)))
        for (check in checks(props).filterNot { it is ScreenShareProtectionsCheck }) {
            val result = check.outcome()
            assertEquals(Status.PASS, result.status, check.spec.id)
            assertTrue(result.evidence.all { it.source.grant == Grant.ROOT })
        }
        assertTrue(CompiledCodeCheck(props).outcome().summary.contains("unsuccessful"))
        assertTrue(VerityModeCheck(props).outcome().summary.contains("disabled"))
        assertTrue(MetadataEncryptionCheck(props).outcome().summary.contains("disabled"))
    }

    @Test
    fun `odsign success needs a completed verification`() = runTest {
        suspend fun result(vararg pairs: Pair<String, String>) = CompiledCodeCheck(FakeProperties(value(mapOf(*pairs)))).outcome()
        val done = "odsign.verification.done"
        val success = "odsign.verification.success"
        assertEquals(Status.UNKNOWN, result(success to "1").status)
        assertEquals(Status.UNKNOWN, result(done to "0", success to "1").status)
        assertEquals(Status.UNKNOWN, result(done to "1").status)
        assertTrue(result(done to "0").summary.contains("not finished"))
    }

    @Test
    fun `MTE distinguishes boot request from runtime and isolated process flags`() = runTest {
        suspend fun result(key: String, raw: String) = MemoryTaggingCheck(FakeProperties(value(mapOf(key to raw)))).outcome()
        assertEquals(Status.UNKNOWN, result("persist.arm64.memtag.system_server", "off").status)
        assertEquals(Status.UNKNOWN, result("arm64.memtag.bootctl_loaded", "1").status)
        assertTrue(result("arm64.memtag.bootctl", "memtag,memtag-kernel").summary.contains("Requested"))
        assertTrue(result("arm64.memtag.bootctl", "memtag-off").summary.contains("off"))
        assertTrue(result("ro.arm64.memtag.bootctl_supported", "1").summary.contains("supported"))
    }

    @Test
    fun `only a readable unset override gets the Android screen sharing default`() = runTest {
        suspend fun result(read: Reading<String?>) = ScreenShareProtectionsCheck(FakeSettings(
            global = mapOf("disable_screen_share_protections_for_apps_and_notifications" to read),
        )).outcome()
        assertTrue(result(value(null)).summary.contains("defaults"))
        assertTrue(result(value("1")).summary.contains("options disable"))
        assertTrue(result(value("0")).summary.contains("is off"))
        assertEquals(Status.UNKNOWN, result(unavailable("denied")).status)
        assertEquals(Status.UNKNOWN, result(value("null")).status)
        assertEquals(Status.UNKNOWN, result(value("")).status)
        assertEquals(Status.UNSUPPORTED, result(unsupported()).status)
    }
}
