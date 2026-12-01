package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class DefaultUsbConfigurationCheckTest {
    private val source = Source("dumpsys usb", Grant.DUMP)
    private val context = ScanContext(ZonedDateTime.of(2026, 11, 29, 12, 0, 0, 0, ZoneOffset.UTC), sdkInt = 37)

    @Test
    fun `the AOSP zero mask passes even when a temporary file transfer is active`() = runTest {
        for (saved in listOf("", "screen_unlocked_functions=NONE", "screen_unlocked_functions=0")) {
            val outcome = check(Reading.Value(dump(saved, active = "MTP"), source)).run(context)
            assertEquals(Status.PASS, outcome.status)
            assertEquals("Charging only / No data transfer", outcome.evidence.single().value)
        }
    }

    @Test
    fun `the saved modes are reported even with no cable connected`() = runTest {
        val modes = mapOf(
            "MTP" to "File transfer (MTP)",
            "PTP" to "Photo transfer (PTP)",
            "RNDIS" to "USB tethering",
            "NCM" to "USB tethering",
            "MIDI" to "MIDI",
        )
        for ((key, label) in modes) {
            val outcome = check(Reading.Value(dump("screen_unlocked_functions=$key"), source)).run(context)
            assertEquals(Status.FAIL, outcome.status, key)
            assertEquals(label, outcome.evidence.single().value)
        }
    }

    @Test
    fun `a combined saved default reports both modes`() = runTest {
        val saved = "screen_unlocked_functions=[\n MTP\n MIDI\n]"
        val outcome = check(Reading.Value(dump(saved), source)).run(context)

        assertEquals(Status.FAIL, outcome.status)
        assertEquals("File transfer (MTP) + MIDI", outcome.evidence.single().value)
    }

    @Test
    fun `incomplete or unrecognized dumps never pass`() = runTest {
        val outputs = listOf(
            dump().dropLast(1),
            dump().replace("screen_locked=true", "screen_locked=unknown"),
            dump("screen_unlocked_functions=unknown"),
            dump("screen_unlocked_functions=[\n PTP"),
        )
        for (text in outputs) {
            val outcome = check(Reading.Value(text, source)).run(context)
            assertEquals(Status.UNKNOWN, outcome.status)
            assertNull(outcome.evidence.single().value)
        }
        val denied = check(Reading.Unavailable("Permission Denial", source)).run(context)
        assertEquals(Status.UNKNOWN, denied.status)
    }

    @Test
    fun `root reads the saved configuration if the USB dump cannot be parsed`() = runTest {
        val rooted = context.copy(capabilities = Capabilities(setOf(Grant.ROOT)))
        val fallback = Source("USB saved functions", Grant.ROOT)
        val unrecognized = Reading.Value("Unrecognized USB dump", source)

        for ((value, status) in listOf("none" to Status.PASS, "mtp" to Status.FAIL, "unknown" to Status.UNKNOWN)) {
            val outcome = check(unrecognized, Reading.Value(value, fallback)).run(rooted)
            assertEquals(status, outcome.status)
            assertEquals(fallback, outcome.evidence.single().source)
        }
        assertEquals(Status.UNKNOWN, check(unrecognized, Reading.Value("none", fallback)).run(context).status)
    }

    @Test
    fun `Samsung USB host preamble preserves the saved default`() = runTest {
        for ((saved, verdict) in listOf("" to Status.PASS, "screen_unlocked_functions=PTP" to Status.FAIL)) {
            val samsung = dump(saved).replace("usb):\n{", "usb):\n mIsHostConnected=false\n{")
            assertEquals(verdict, check(Reading.Value(samsung, source)).run(context).status)
        }
    }

    @Test
    fun `Shizuku can read the saved configuration after an unrecognized dump`() = runTest {
        val shell = Source("USB saved functions", Grant.SHIZUKU)
        val shizuku = context.copy(capabilities = Capabilities(setOf(Grant.SHIZUKU)))
        val unread = Reading.Value("Unrecognized USB dump", source)
        val outcome = check(unread, fromShizuku = Reading.Value("PTP", shell)).run(shizuku)
        assertEquals(Status.FAIL, outcome.status)
        assertEquals(shell, outcome.evidence.single().source)
    }

    private fun check(
        reading: Reading<String>,
        fallback: Reading<String> = Reading.Unavailable("no root", source),
        fromShizuku: Reading<String> = Reading.Unavailable("no Shizuku", source),
    ) = DefaultUsbConfigurationCheck(object : Dumpsys {
        override fun dump(service: String, vararg args: String): Reading<String> {
            assertEquals("usb", service)
            assertEquals(0, args.size)
            return reading
        }
    }, { fallback }, { fromShizuku })

    private fun dump(saved: String = "", active: String? = null): String = """
        USB MANAGER STATE (dumpsys usb):
        {
         device_manager={
          handler={
           ${active?.let { "current_functions=$it" }.orEmpty()}
           current_functions_applied=true
           SAVED_DEFAULT
           screen_locked=${active == null}
           connected=${active != null}
           configured=${active != null}
           host_connected=false
          }
         }
        }
    """.trimIndent().replace("   SAVED_DEFAULT", saved.prependIndent("   "))
}
