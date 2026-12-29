package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class PrivacySettingsChecksTest {
    @Test
    fun `advertising ID permission inventory uses declarations even without grants`() = runTest {
        val permission = AdvertisingIdAppsCheck.AD_ID
        val permissions = FakePermissions(
            holders = value(mapOf("org.example.granted" to setOf(permission))),
            requesters = value(mapOf("org.example.requester" to setOf(permission))),
        )
        val probes = FakeProbes(
            permissions = permissions,
            packages = FakePackages(labels = mapOf("org.example.requester" to "Example")),
        )
        val result = baseChecks(probes).single { it.spec.id == "APPS-4023" }.outcome()

        assertEquals(Status.FAIL, result.status)
        assertEquals("1 app requests the Advertising ID: Example", result.summary)
        assertEquals(listOf("org.example.requester"), result.evidence.mapNotNull { it.packageName })
        assertEquals(Status.PASS, AdvertisingIdAppsCheck(FakePermissions(), FakePackages()).status())
        assertEquals(Status.UNKNOWN, AdvertisingIdAppsCheck(FakePermissions(requesters = unavailable()), FakePackages()).status())
    }

    @Test
    fun `advertising ID settings need manual review when the provider is enabled`() = runTest {
        val play = InstalledApp("com.google.android.gms", isSystem = true, isDebuggable = false, installer = null, targetSdk = 35)
        val probes = FakeProbes(packages = FakePackages(value(listOf(play))))
        val check = baseChecks(probes).single { it.spec.id == "APPS-4024" }
        val result = check.outcome()
        assertEquals(Status.MANUAL_REVIEW, result.status)
        assertEquals("Check the Advertising ID setting in Privacy › Ads", result.summary)
        assertEquals("Google Play services package", result.evidence.single().label)
        assertEquals("enabled in this profile", result.evidence.single().value)
        assertEquals(listOf(SettingsActions.PRIVACY), check.spec.remediation.settingsActions)
        assertEquals(Status.UNSUPPORTED, AdvertisingIdSettingsCheck(FakePackages(value(listOf(play.copy(isEnabled = false))))).status())
        assertEquals(Status.UNSUPPORTED, AdvertisingIdSettingsCheck(FakePackages()).status())
        assertEquals(Status.UNKNOWN, AdvertisingIdSettingsCheck(FakePackages(unavailable())).status())
    }

    @Test
    fun `pinning only scores when enabled and uses the secure lock default`() = runTest {
        suspend fun status(pinning: String?, exit: String?, secure: Reading<Boolean>) = AppPinningCheck(
            FakeSettings(system = mapOf("lock_to_app_enabled" to value(pinning)),
                secure = mapOf("lock_to_app_exit_locked" to value(exit))),
            FakeKeyguard(secure),
        ).status()

        assertEquals(Status.UNSUPPORTED, status(null, null, value(false)))
        assertEquals(Status.UNSUPPORTED, status("0", "0", value(false)))
        assertEquals(Status.FAIL, status("1", "0", value(true)))
        assertEquals(Status.PASS, status("1", "1", value(true)))
        assertEquals(Status.PASS, status("1", null, value(true)))
        assertEquals(Status.FAIL, status("1", null, value(false)))
        assertEquals(Status.UNKNOWN, status("1", null, unavailable()))
    }

    @Test
    fun `lock screen user creation honors restrictions and the user switcher`() = runTest {
        suspend fun status(allowed: Reading<Boolean>, add: String?, switcher: String? = "1") = LockScreenUsersCheck(
            FakeSettings(global = mapOf("add_users_when_locked" to value(add), "user_switcher_enabled" to value(switcher))),
        ) { allowed }.status()

        assertEquals(Status.FAIL, status(value(true), "1"))
        assertEquals(Status.PASS, status(value(true), "0"))
        assertEquals(Status.UNKNOWN, status(value(true), null))
        assertEquals(Status.UNKNOWN, status(unavailable(), "0"))
        assertEquals(Status.UNSUPPORTED, status(value(false), "1"))
        assertEquals(Status.UNSUPPORTED, status(value(true), "1", switcher = "0"))
    }

    @Test
    fun `spell checking off ignores a saved component and on requires a valid service`() = runTest {
        val saved = "com.google.android.inputmethod.latin/.SpellChecker"
        val provider = InstalledApp(saved.substringBefore('/'), isSystem = true, isDebuggable = false, installer = null, targetSdk = 35)
        fun check(enabled: String?, available: () -> Reading<Boolean>, app: InstalledApp = provider) = SpellCheckerCheck(
            FakeSettings(secure = mapOf("spell_checker_enabled" to value(enabled), "selected_spell_checker" to value(saved))),
            FakePackages(value(listOf(app)), mapOf(app.packageName to "Gboard")),
        ) { component ->
            assertEquals(saved, component)
            available()
        }

        assertEquals("Android spell checking is off", check("0", { error("disabled switch wins") }).outcome().summary)
        assertEquals("Spell checker: Gboard (built-in)", check(null, { value(true) }).outcome().summary)
        assertEquals(Status.UNKNOWN, check("1", { value(false) }).status())
        assertEquals(Status.UNKNOWN, check("1", { unavailable() }).status())

        val thirdParty = check("1", { value(true) }, provider.copy(isSystem = false))
        assertEquals(Status.PASS, thirdParty.status())
        assertEquals(Severity.INFO, thirdParty.spec.severity)
    }

    @Test
    fun `backup switch off is informational and missing data stays unknown`() = runTest {
        suspend fun check(setting: Reading<String?>) =
            BackupStatusCheck(FakeSettings(secure = mapOf("backup_enabled" to setting))).outcome()

        val off = check(value("0"))
        assertEquals(Status.PASS, off.status)
        assertEquals("Android backup is off", off.summary)
        assertEquals("Android backup is on", check(value("1")).summary)
        assertEquals(Status.UNKNOWN, check(value(null)).status)
        assertEquals(Status.UNKNOWN, check(unavailable()).status)
    }

    private val play = InstalledApp("com.google.android.gms", isSystem = true, isDebuggable = false, installer = null, targetSdk = 35)

    private fun theft(support: Reading<String?>, setting: Reading<String?>): TheftProtectionCheck =
        TheftProtectionCheck(
            FakePackages(value(listOf(play))),
            FakeSettings(secure = mapOf(TheftProtectionCheck.SUPPORTED to support, TheftProtectionCheck.ENABLED to setting)),
        )

    @Test
    fun `Play services alone never proves that theft detection is enabled`() = runTest {
        val probes = FakeProbes(packages = FakePackages(value(listOf(play))))
        val result = baseChecks(probes).single { it.spec.id == "ACCS-2021" }.outcome()
        assertEquals(Status.UNKNOWN, result.status)
        assertEquals("enabled in this profile", result.evidence.first().value)
        val disabled = FakePackages(value(listOf(play.copy(isEnabled = false))))
        assertEquals(Status.UNSUPPORTED, TheftProtectionCheck(disabled, FakeSettings()).status())
        assertEquals(Status.UNSUPPORTED, TheftProtectionCheck(FakePackages(), FakeSettings()).status())
        assertEquals(Status.UNKNOWN, TheftProtectionCheck(FakePackages(unavailable()), FakeSettings()).status())
    }

    @Test
    fun `only explicit supported theft detection states give an on or off result`() = runTest {
        val enabled = theft(value("1"), value("1"))
        assertEquals(Severity.INFO, enabled.spec.severity)
        val result = enabled.outcome()
        assertEquals(Status.PASS, result.status)
        assertEquals("Theft Detection Lock is reported on", result.summary)
        assertEquals(listOf("1", "1"), result.evidence.drop(1).map { it.value })
        assertEquals(Status.FAIL, theft(value("1"), value("0")).status())
        assertEquals(Status.UNSUPPORTED, theft(value("0"), value("0")).status())
        assertEquals(Status.UNKNOWN, theft(value("0"), value("1")).status())
        assertEquals(Status.UNKNOWN, theft(value(null), value("1")).status())
        assertEquals(Status.UNKNOWN, theft(value("1"), unavailable()).status())
        assertEquals(Status.UNKNOWN, theft(value("1"), value("2")).status())
        assertEquals(Status.UNKNOWN, theft(value("1"), value("")).status())
    }
}
