package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

class LinkToWindowsCheckTest {
    private val setting = NotificationAccessCheck.ENABLED_NOTIFICATION_LISTENERS

    private fun app(pkg: String, enabled: Boolean = true) =
        InstalledApp(pkg, isSystem = false, isDebuggable = false, installer = null, targetSdk = 36, isEnabled = enabled)

    @Test
    fun `reports disabled Samsung component and enabled Microsoft listener separately`() = runTest {
        val packages = FakePackages(value(listOf(
            app("com.samsung.android.mdx", enabled = false),
            app("com.microsoft.appmanager"),
            app("com.microsoft.appmanager.other"),
        )))
        val settings = FakeSettings(secure = mapOf(setting to value("com.microsoft.appmanager/.Listener:org.other/.Service")))
        val check = LinkToWindowsCheck(packages, settings)
        val outcome = check.outcome()
        assertEquals(Severity.INFO, check.spec.severity)
        assertEquals(Status.PASS, outcome.status)
        assertEquals(mapOf("com.microsoft.appmanager" to "Enabled", "com.samsung.android.mdx" to "Disabled"),
            outcome.evidence.filter { it.label == "Installed package" }.associate { requireNotNull(it.packageName) to requireNotNull(it.note) })
        assertEquals(mapOf("com.microsoft.appmanager" to "Listed", "com.samsung.android.mdx" to "Not listed"),
            outcome.evidence.filter { it.label == "Notification access" }.associate { requireNotNull(it.packageName) to requireNotNull(it.value) })
    }

    @Test
    fun `unreadable notification settings do not hide the known install or imply access is off`() = runTest {
        val packages = FakePackages(value(listOf(app("com.microsoft.appmanager"))))
        val result = LinkToWindowsCheck(packages, FakeSettings(secure = mapOf(setting to unavailable()))).outcome()
        assertEquals(Status.PASS, result.status)
        assertNull(result.evidence.single { it.label == "Notification access" }.value)
        assertEquals(Status.UNKNOWN, LinkToWindowsCheck(FakePackages(unavailable()), FakeSettings()).status())
    }
}
