package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class AppPrivacyChecksTest {
    private val all = "android.permission.QUERY_ALL_PACKAGES"
    private val sensors = "android.permission.HIGH_SAMPLING_RATE_SENSORS"
    private val network = "android.permission.ACCESS_LOCAL_NETWORK"
    private val internet = "android.permission.INTERNET"

    private fun app(name: String, target: Int = 36, system: Boolean = false) =
        InstalledApp(name, system, isDebuggable = false, installer = null, targetSdk = target)

    @Test
    fun `privacy checks are informational and gated by Android version`() {
        val checks = baseChecks(FakeProbes()).associateBy { it.spec.id }
        for ((id, sdk) in mapOf("APPS-4027" to 30, "APPS-4028" to 31, "APPS-4029" to 37)) {
            val spec = checks.getValue(id).spec
            assertEquals(sdk, spec.minSdk)
            assertEquals(Severity.INFO, spec.severity)
        }
    }

    @Test
    fun `explicit permission and broad intent are reported separately and only once per app`() = runTest {
        val apps = FakePackages(value(listOf(app("a", system = true), app("b"), app("c"), app("d"))))
        val permissions = FakePermissions(requesters = value(mapOf("a" to setOf(all), "d" to setOf(all))))
        val parsed = mutableListOf<String>()
        val result = AppVisibilityCheck(permissions, apps) { name ->
            parsed += name
            value(name == "b")
        }.outcome()
        assertEquals(Status.PASS, result.status)
        assertEquals(listOf("b", "c"), parsed)
        assertEquals(listOf("b", "d", "a"), result.evidence.mapNotNull { it.packageName })
        assertEquals("Broad MAIN query", result.evidence[1].label)
        assertEquals("QUERY_ALL_PACKAGES", result.evidence[2].label)
    }

    @Test
    fun `partial manifest scan retains known matches without a false pass`() = runTest {
        val apps = FakePackages(value(listOf(app("one"), app("two"))))
        val result = AppVisibilityCheck(FakePermissions(), apps) {
            if (it == "one") unavailable() else value(true)
        }.outcome()
        assertEquals(Status.UNKNOWN, result.status)
        assertEquals("two", result.evidence.single { it.label == "Broad MAIN query" }.packageName)
        assertEquals("one", result.evidence.single { it.label == "Manifest unavailable" }.packageName)
        assertTrue(result.summary.contains("Unreadable manifests: 1"))
    }

    @Test
    fun `high sampling rate check lists declarations even when usage is unknown`() = runTest {
        val requests = FakePermissions(requesters = value(mapOf("motion" to setOf(sensors))))
        val result = HighRateSensorsCheck(requests, FakePackages()).outcome()
        assertEquals(Status.PASS, result.status)
        assertEquals("motion", result.evidence.last().packageName)
        assertEquals(sensors, result.evidence.last().note)
    }

    @Test
    fun `only older user apps with both network grants qualify`() = runTest {
        val both = setOf(internet, network)
        val apps = FakePackages(value(listOf(app("legacy"), app("new", 37), app("system", system = true),
            app("denied"), app("offline"))))
        val permissions = FakePermissions(holders = value(mapOf(
            "legacy" to both, "new" to both, "system" to both, "denied" to setOf(internet), "offline" to setOf(network),
        )))
        val result = LocalNetworkCheck(permissions, apps).outcome()
        assertEquals(Status.PASS, result.status)
        assertEquals(listOf("legacy"), result.evidence.mapNotNull { it.packageName })
        assertTrue("API 36" in result.evidence.last().note.orEmpty())
    }

    @Test
    fun `unreadable inventories never look empty`() = runTest {
        val denied = FakePermissions(holders = unavailable(), requesters = unavailable())
        val apps = FakePackages()
        assertEquals(Status.UNKNOWN, AppVisibilityCheck(denied, apps) { value(false) }.status())
        assertEquals(Status.UNKNOWN, HighRateSensorsCheck(denied, apps).status())
        assertEquals(Status.UNKNOWN, LocalNetworkCheck(denied, apps).status())
        assertEquals(Status.UNKNOWN, LocalNetworkCheck(FakePermissions(), FakePackages(unavailable())).status())
    }
}
