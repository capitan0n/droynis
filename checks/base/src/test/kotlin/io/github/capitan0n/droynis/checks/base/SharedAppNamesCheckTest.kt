package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

class SharedAppNamesCheckTest {
    @Test
    fun `lists matching system and user apps together with their package and origin`() = runTest {
        val check = SharedAppNamesCheck(
            FakePackages(
                value(listOf(app("example.files", installer = "org.fdroid.fdroid"), app("android.files", system = true, enabled = false))),
                mapOf("example.files" to " files\u200B ", "android.files" to "Files"),
            ),
        )
        val result = check.outcome()
        val apps = result.evidence.filter { it.packageName != null }

        assertEquals(Severity.INFO, check.spec.severity)
        assertEquals(Status.PASS, result.status)
        assertNull(result.escalation)
        assertEquals("2 apps share names in 1 group", result.summary)
        assertEquals(listOf("android.files", "example.files"), apps.map { it.packageName })
        assertEquals(listOf("Shared name · Files", "Shared name · Files"), apps.map { it.label })
        assertEquals("Files (android.files)", apps.first().value)
        assertEquals(listOf("System app · Disabled", "Installed by org.fdroid.fdroid"), apps.map { it.note })
    }

    @Test
    fun `shows user-only and system-only matches with user groups first`() = runTest {
        val apps = listOf(app("android.first", system = true), app("android.second", system = true), app("example.first"), app("example.second"))
        val labels = mapOf("android.first" to "Android", "android.second" to "Android", "example.first" to "Reader", "example.second" to "Reader")
        val result = SharedAppNamesCheck(FakePackages(value(apps), labels)).outcome()

        assertEquals("4 apps share names in 2 groups", result.summary)
        assertEquals(
            listOf("example.first", "example.second", "android.first", "android.second"),
            result.evidence.mapNotNull { it.packageName },
        )
        assertEquals("Installer unknown", result.evidence.first { it.packageName == "example.first" }.note)
    }

    @Test
    fun `skips blank labels and package name fallbacks`() = runTest {
        val apps = listOf(app("example.first"), app("example.second"), app("example.third"), app("example.fourth"))
        val labels = mapOf("example.second" to "example.first", "example.third" to "\u200B", "example.fourth" to " ")
        val result = SharedAppNamesCheck(FakePackages(value(apps), labels)).outcome()

        assertEquals(Status.PASS, result.status)
        assertEquals("No installed apps share a name", result.summary)
        assertEquals("4", result.evidence.single().value)
    }

    @Test
    fun `unreadable inventory stays unknown`() = runTest {
        val check = SharedAppNamesCheck(FakePackages(unavailable("no package visibility")))
        assertEquals(Status.UNKNOWN, check.status())
    }

    private fun app(pkg: String, system: Boolean = false, installer: String? = null, enabled: Boolean = true) =
        InstalledApp(pkg, isSystem = system, isDebuggable = false, installer = installer, targetSdk = 35, isEnabled = enabled)
}
