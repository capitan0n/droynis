package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.InstalledApp
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class DoNotDisturbAccessCheckTest {
    private val source = Source("dumpsys notification --zen", Grant.DUMP)
    private val context = ScanContext(ZonedDateTime.now(ZoneOffset.UTC), sdkInt = 37, appUid = 1_012_345)

    private fun check(reading: Reading<String>): DoNotDisturbAccessCheck = DoNotDisturbAccessCheck(
        dumpsys = object : Dumpsys {
            override fun dump(service: String, vararg args: String): Reading<String> {
                assertEquals("notification", service)
                assertEquals(listOf("--zen"), args.toList())
                return reading
            }
        },
        packages = object : PackageInventory {
            override fun installedApps(): Reading<List<InstalledApp>> = error("uses only the label lookup")
            override fun label(packageName: String) = if (packageName == "org.example.watch") "Watch" else packageName
        },
    )

    @Test
    fun `reports direct grants for the scanned profile with no score impact`() = runTest {
        val check = check(Reading.Value(HEADER + """
            org.example.personal (user: 0 isPrimary: true)
            org.example.watch:org.example.clock (user: 10 isPrimary: true isUserChanged: true)
            org.example.listener/.Service (user: 10 isPrimary: false)
          Has user set:
            userId=10 value=[org.example.revoked]
          All condition providers (0) enabled for current profiles:
        """.trimIndent(), source))
        val result = check.run(context)
        assertEquals(Severity.INFO, check.spec.severity)
        assertEquals(setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS), check.spec.requires)
        assertEquals(SettingsActions.DO_NOT_DISTURB_ACCESS, check.spec.remediation.settingsActions.first())
        assertEquals(Status.PASS, result.status)
        assertEquals(listOf("org.example.clock", "org.example.watch"), result.evidence.mapNotNull { it.packageName })
        assertEquals("Watch (org.example.watch)", result.evidence.last().value)
    }

    @Test
    fun `recognizes an empty grant row in the older format`() = runTest {
        val result = check(Reading.Value(HEADER + """
            (user: 10 isPrimary: true)
          All condition providers (0) enabled for current profiles:
        """.trimIndent(), source)).run(context)
        assertEquals(Status.PASS, result.status)
        assertEquals("0", result.evidence.single().value)
    }

    @Test
    fun `unrecognized and incomplete lists are unknown without exposing dump data`() = runTest {
        for (output in listOf(
            HEADER + "org.example.watch (user: 10 isPrimary: true)",
            HEADER + "other.user (user: 0 isPrimary: true)\nHas user set:",
            HEADER + "unexpected content\nHas user set:",
            HEADER.replace("(filtered to zen)", "(unfiltered)") + "Has user set:",
        )) {
            val result = check(Reading.Value(output, source)).run(context)
            assertEquals(Status.UNKNOWN, result.status)
            assertTrue(result.evidence.all { it.value == null && it.packageName == null })
        }
    }

    @Test
    fun `unreadable data or an unavailable profile cannot report zero grants`() = runTest {
        assertEquals(Status.UNKNOWN, check(Reading.Unavailable("permission denied", source)).run(context).status)
        val check = check(Reading.Value(HEADER + "Has user set:", source))
        assertEquals(Status.UNKNOWN, check.run(context.copy(appUid = null)).status)
    }

    @Test
    fun `general notification output must include an actual policy section`() = runTest {
        val general = "Current Notification Manager state:\nNotification listeners:\n" +
            "Allowed notification listeners:\nprivate.listener/.Service (user: 10 isPrimary: true)\nHas user set:\n"
        val missing = check(Reading.Value(general, source)).run(context)
        assertEquals(Status.UNKNOWN, missing.status)
        assertTrue("private.listener" !in missing.toString())
        val complete = general + HEADER.substringAfter('\n') + "example.clock (user: 10 isPrimary: true)\n" +
            "Approved uids for user 10: [1012345]\nHas user set:\n"
        val result = check(Reading.Value(complete, source)).run(context)
        assertEquals(listOf("example.clock"), result.evidence.mapNotNull { it.packageName })
    }

    private companion object {
        val HEADER = """
            Current Notification Manager state (filtered to zen):
              Condition providers:
                Allowed condition providers:
        """.trimIndent() + "\n"
    }
}
