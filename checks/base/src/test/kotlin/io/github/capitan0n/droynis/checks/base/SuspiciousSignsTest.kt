package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.checks.base.AppFootprintProbe.Companion.READ_SMS
import io.github.capitan0n.droynis.checks.base.AppFootprintProbe.Companion.RECEIVE_SMS
import io.github.capitan0n.droynis.checks.base.AppFootprintProbe.Companion.SYSTEM_ALERT_WINDOW
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Trust
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/**
 * Hiding apps with powerful access (SUSP-5001), apps installed by another app (SUSP-5004),
 * banking-trojan permissions (SUSP-5005) and debug or test keys (SUSP-5006).
 */
class SuspiciousSignsTest {

    private val store = "org.fdroid.fdroid"
    private val packageInstaller = "com.google.android.packageinstaller"

    private fun app(pkg: String, installer: String? = store, system: Boolean = false, debuggable: Boolean = false) =
        InstalledApp(pkg, isSystem = system, isDebuggable = debuggable, installer = installer, targetSdk = 35)

    private fun footprint(
        pkg: String,
        hidden: Boolean = false,
        accessibility: Boolean = false,
        requested: Set<String> = emptySet(),
        signers: List<String> = listOf("CN=Some Developer,O=Example,C=DE"),
    ): AppFootprint {
        val label = pkg.substringAfterLast('.').replaceFirstChar { it.uppercase() }
        val entry = LauncherEntry(".Main", label, enabled = !hidden, turnedOff = hidden, iconCoverage = if (hidden) null else 0.8)
        return AppFootprint(pkg, label, listOf(entry), startsAtBoot = false, requested, accessibility, signers)
    }

    private fun footprints(vararg apps: AppFootprint) = FakeFootprints(value(apps.toList()))

    private fun inventory(vararg apps: InstalledApp) = FakePackages(value(apps.toList()))

    // SUSP-5001: a hiding app with powerful access

    private fun hidden(
        accessibility: AccessibilityProbe = FakeAccessibility(),
        policy: DevicePolicy = FakePolicy(),
        settings: SystemSettings = FakeSettings(),
    ) = HiddenAppsCheck(footprints(footprint("com.flash.light", hidden = true)), inventory(app("com.flash.light")), accessibility, policy, settings)

    @Test
    fun `a hiding app from a store is a warning until it holds powerful access`() = runTest {
        assertNull(hidden().outcome().escalation)

        val withAccessibility = hidden(accessibility = FakeAccessibility(value(listOf(AppRef("com.flash.light", "Light"))))).outcome()
        assertEquals(Severity.CRITICAL, withAccessibility.escalation)
        assertEquals(
            "has accessibility access; turned its app drawer icon off after it was installed; from an app store",
            withAccessibility.evidence.last().note,
        )

        val admin = AdminApp(AppRef("com.flash.light", "Light"), isDeviceOwner = false, isProfileOwner = false)
        assertEquals(Severity.CRITICAL, hidden(policy = FakePolicy(admins = value(listOf(admin)))).outcome().escalation)

        val listeners = FakeSettings(secure = mapOf(NotificationAccessCheck.ENABLED_NOTIFICATION_LISTENERS to value("com.flash.light/.L")))
        val reader = hidden(settings = listeners).outcome()
        assertEquals(Severity.CRITICAL, reader.escalation)
        assertTrue(reader.evidence.last().note!!.startsWith("can read your notifications;"))
    }

    @Test
    fun `an unreadable access never escalates, and is noted`() = runTest {
        val outcome = hidden(accessibility = FakeAccessibility(unavailable("binder died"))).outcome()
        assertEquals(Status.FAIL, outcome.status)
        assertNull(outcome.escalation)
        assertTrue(outcome.evidence.any { it.label == "Access" && it.value == null })
    }

    @Test
    fun `a trusted hiding app with accessibility is listed, not counted`() = runTest {
        val outcome = hidden(accessibility = FakeAccessibility(value(listOf(AppRef("com.flash.light", "Light")))))
            .run(scanContext().copy(trustedApps = setOf("com.flash.light")))
        assertEquals(Status.PASS, outcome.status)
        assertEquals("Only apps you trust hide from the app drawer: Light", outcome.summary)
    }

    // SUSP-5004 Apps installed by another app

    private fun installedBy(vararg apps: InstalledApp) = InstalledByAppCheck(FakePackages(value(apps.toList())))

    @Test
    fun `stores, the package installer, installer tools and self-updates don't count`() = runTest {
        val outcome = installedBy(
            app("org.signal", installer = store),
            app("com.example.sideloaded", installer = packageInstaller),
            app(packageInstaller, installer = null, system = true),
            app("com.example.split", installer = "com.aefyr.sai"),
            app("com.aefyr.sai", installer = store),
            app("org.thoughtcrime.securesms", installer = "org.thoughtcrime.securesms"),
            app("com.example.adb", installer = null),
        ).outcome()
        assertEquals(Status.PASS, outcome.status)
        assertEquals(InstalledByAppCheck.NONE, outcome.summary)
    }

    @Test
    fun `store-installed Skit is an installer tool but its apps are still sideloaded`() = runTest {
        for (skit in listOf("com.pavelrekun.skit", "com.pavelrekun.skit.premium")) {
            val payload = app("org.example.chosen", installer = skit)
            val apps = listOf(app(store, installer = null, system = true), app(skit, installer = store), payload)
            assertEquals(Status.PASS, installedBy(*apps.toTypedArray()).outcome().status)
            assertEquals(AppOrigin.SIDELOADED, originOf(payload.packageName, apps.associateBy { it.packageName }))
            assertEquals(Status.FAIL, installedBy(payload, app(skit, installer = null)).outcome().status)
        }
    }

    @Test
    fun `an app installed by another app counts, even when the installer is gone`() = runTest {
        val outcome = installedBy(
            app("com.flash.light", installer = store),
            app("com.bank.payload", installer = "com.flash.light"),
            app("com.other.payload", installer = "com.gone.dropper"),
        ).outcome()

        assertEquals(Status.FAIL, outcome.status)
        assertNull(outcome.escalation)
        assertEquals("2 apps installed by another app: com.bank.payload and com.other.payload", outcome.summary)
        assertEquals("installed by com.flash.light (com.flash.light)", outcome.evidence[1].note)
        assertEquals("installed by com.gone.dropper, which is no longer installed", outcome.evidence[2].note)
        assertEquals(Trust.COUNTED, outcome.evidence[1].trust)
    }

    @Test
    fun `trusting the installed app or its installer stops counting it`() = runTest {
        val check = installedBy(app("org.unknown.store", installer = store), app("com.example.app", installer = "org.unknown.store"))

        val byInstaller = check.run(scanContext().copy(trustedApps = setOf("org.unknown.store")))
        assertEquals(Status.PASS, byInstaller.status)
        assertEquals(Trust.TRUSTED, byInstaller.evidence.last().trust)

        assertEquals(Status.PASS, check.run(scanContext().copy(trustedApps = setOf("com.example.app"))).status)
    }

    @Test
    fun `an unreadable app list is unknown`() = runTest {
        assertEquals(Status.UNKNOWN, InstalledByAppCheck(FakePackages(unavailable())).status())
    }

    // SUSP-5005 Apps with banking-trojan permissions

    private val trojanPermissions = setOf(RECEIVE_SMS, SYSTEM_ALERT_WINDOW)

    private fun trojan(
        installer: String? = store,
        enabled: List<AppRef> = emptyList(),
        requested: Set<String> = trojanPermissions,
        accessibility: AccessibilityProbe = FakeAccessibility(value(enabled)),
        permissions: PermissionProbe = FakePermissions(),
    ) =
        TrojanPermissionsCheck(
            footprints(footprint("com.bank.helper", accessibility = true, requested = requested)),
            inventory(app("com.bank.helper", installer)),
            accessibility, permissions,
        )

    @Test
    fun `accessibility, SMS and overlay together fail`() = runTest {
        val outcome = trojan().outcome()
        assertEquals(Status.FAIL, outcome.status)
        assertNull(outcome.escalation)
        assertEquals("1 app requesting accessibility, SMS and overlays: Helper", outcome.summary)
        assertEquals("accessibility service off, SMS access not granted, overlay requested; from an app store", outcome.evidence.last().note)
    }

    @Test
    fun `critical needs all three on the same sideloaded app`() = runTest {
        val enabled = listOf(AppRef("com.bank.helper", "Helper"))
        val permissions = FakePermissions(value(mapOf("com.bank.helper" to setOf(READ_SMS))))
        assertNull(trojan(installer = packageInstaller).outcome().escalation)
        assertNull(trojan(packageInstaller, enabled).outcome().escalation)
        assertNull(trojan(enabled = enabled, permissions = permissions).outcome().escalation)
        assertEquals(Severity.CRITICAL, trojan(packageInstaller, enabled, permissions = permissions).outcome().escalation)
        val other = FakePermissions(value(mapOf("org.other" to setOf(RECEIVE_SMS))))
        assertNull(trojan(packageInstaller, enabled, permissions = other).outcome().escalation)
    }

    @Test
    fun `unreadable grants stay unknown even though the declarations are visible`() = runTest {
        val result = trojan(
            installer = packageInstaller,
            accessibility = FakeAccessibility(unavailable()),
            permissions = FakePermissions(unavailable()),
        ).outcome()
        assertTrue("accessibility service unknown, SMS access unknown" in result.evidence.last().note.orEmpty())
        assertNull(result.escalation)
    }

    @Test
    fun `two of the three are not enough`() = runTest {
        assertEquals(Status.PASS, trojan(requested = setOf(READ_SMS)).status())
        assertEquals(Status.PASS, trojan(requested = setOf(SYSTEM_ALERT_WINDOW)).status())
        val noService = TrojanPermissionsCheck(
            footprints(footprint("com.bank.helper", requested = trojanPermissions)),
            inventory(app("com.bank.helper")),
            FakeAccessibility(), FakePermissions(),
        )
        assertEquals(Status.PASS, noService.status())
    }

    @Test
    fun `a trusted automation app passes, named`() = runTest {
        val outcome = trojan().run(scanContext().copy(trustedApps = setOf("com.bank.helper")))
        assertEquals(Status.PASS, outcome.status)
        assertEquals("Only apps you trust ask for all three: Helper", outcome.summary)
    }

    // SUSP-5006 Apps signed with a debug or test key

    private val debugKey = "C=US,O=Android,CN=Android Debug"
    private val testKey = "1.2.840.113549.1.9.1=#1613616e64726f696440616e64726f69642e636f6d,CN=Android,OU=Android,O=Android," +
        "L=Mountain View,ST=California,C=US"

    private val aosp = "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"

    private fun signed(subject: String, debuggable: Boolean, digests: Set<String> = setOf("0".repeat(64))) =
        TestKeyAppsCheck(
            footprints(footprint("com.mod.app", signers = listOf(subject)).copy(signerSha256 = digests)),
            inventory(app("com.mod.app", installer = packageInstaller, debuggable = debuggable)),
        )

    @Test
    fun `a copied subject does not prove a public test certificate or a debug build`() = runTest {
        assertEquals(Status.PASS, signed(testKey, false).status())
        assertEquals(Status.PASS, signed(debugKey, false).status())
        assertEquals(Status.PASS, signed("CN=Some Developer,O=Example,C=DE", false).status())
        assertEquals(Status.UNKNOWN, signed(testKey, false, emptySet()).status())
    }

    @Test
    fun `public test certificates use exact SHA256 and debug requires independent evidence`() = runTest {
        val test = signed("CN=Other", false, setOf("a".repeat(64), aosp)).outcome()
        assertEquals(Severity.WARNING, test.escalation)
        assertTrue(aosp in test.evidence.last().note.orEmpty())
        val devBuild = signed(debugKey, true).outcome()
        assertEquals(Status.FAIL, devBuild.status)
        assertNull(devBuild.escalation)
        assertTrue("certificate name" in devBuild.evidence.last().note.orEmpty())
        assertEquals(mapOf("CN" to "Foo, Inc", "C" to "US"), TestKeyAppsCheck.attributes("CN=Foo\\, Inc,C=US"))
    }

    @Test
    fun `the new checks belong to suspicious apps`() {
        val probes = FakeProbes()
        listOf(
            InstalledByAppCheck(probes.packages),
            TrojanPermissionsCheck(probes.footprints, probes.packages, probes.accessibility, probes.permissions),
            TestKeyAppsCheck(probes.footprints, probes.packages),
        ).forEach { assertEquals(Category.SUSPICIOUS_APPS, it.spec.category, it.spec.id) }
    }
}
