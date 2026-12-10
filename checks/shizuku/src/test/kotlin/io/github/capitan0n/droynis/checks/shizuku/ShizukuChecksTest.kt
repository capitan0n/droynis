package io.github.capitan0n.droynis.checks.shizuku

import io.github.capitan0n.droynis.checks.base.AttestationProbe
import io.github.capitan0n.droynis.checks.base.KeyAttestation
import io.github.capitan0n.droynis.checks.base.RootOfTrust
import io.github.capitan0n.droynis.checks.base.SecurityLevel
import io.github.capitan0n.droynis.checks.base.VerifiedBootState
import io.github.capitan0n.droynis.checks.base.CellularProbe
import io.github.capitan0n.droynis.checks.base.CellularSecurity
import io.github.capitan0n.droynis.checks.base.InstalledApp
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.PrivilegedSwitch
import io.github.capitan0n.droynis.checks.base.SimCard
import io.github.capitan0n.droynis.checks.base.SimTelephony
import io.github.capitan0n.droynis.checks.base.SystemProperties
import io.github.capitan0n.droynis.checks.base.SystemSettings
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Tier
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class ShizukuChecksTest {

    private val shellSource = Source("settings get secure", Grant.SHIZUKU)
    private val context = ScanContext(ZonedDateTime.of(2026, 10, 5, 12, 0, 0, 0, ZoneOffset.UTC), sdkInt = 37)

    private fun value(raw: String?): Reading<String?> = Reading.Value(raw, shellSource)

    private val inventory = object : PackageInventory {
        override fun installedApps(): Reading<List<InstalledApp>> = Reading.Value(emptyList(), shellSource)
        override fun label(packageName: String) = if (packageName == "org.example.vpn") "Example VPN" else packageName
    }

    private fun shell(
        selinux: Reading<String> = Reading.Value("Enforcing", shellSource),
        cmdline: Reading<String> = Reading.Value("", shellSource),
    ) = object : PrivilegedShell {
        override fun selinuxMode() = selinux
        override fun kernelCmdline() = cmdline
    }

    private fun props(map: Map<String, String>): SystemProperties = object : SystemProperties {
        override fun all() = Reading.Value(map, shellSource)
    }

    private val noAttestation = object : AttestationProbe {
        override fun attest() = Reading.Unavailable("Keystore unavailable", shellSource)
    }

    private fun bootProps(
        cmdline: Reading<String>,
        getprop: Reading<Map<String, String>>,
        keystore: AttestationProbe = noAttestation,
    ) =
        BootPropertiesCheck(
            object : PrivilegedShell {
                override fun selinuxMode() = Reading.Value("Enforcing", shellSource)
                override fun kernelCmdline() = cmdline
            },
            object : SystemProperties {
                override fun all() = getprop
            },
            keystore,
        )

    private fun settings(
        app: Reading<String?>,
        lockdown: Reading<String?>,
        exceptions: Reading<String?> = value(null),
    ) = object : SystemSettings {
        override fun global(key: String) = value(null)
        override fun secure(key: String) = when (key) {
            AlwaysOnVpnCheck.ALWAYS_ON_VPN_APP -> app
            AlwaysOnVpnCheck.ALWAYS_ON_VPN_LOCKDOWN -> lockdown
            AlwaysOnVpnCheck.ALWAYS_ON_VPN_LOCKDOWN_ALLOWLIST -> exceptions
            else -> value(null)
        }
        override fun system(key: String) = value(null)
    }

    private fun selinux(reading: Reading<String>) = SelinuxCheck(shell(reading))

    private fun vpn(app: Reading<String?>, lockdown: Reading<String?> = value(null)) =
        AlwaysOnVpnCheck(settings(app, lockdown), inventory)

    private fun cellular(
        sims: Reading<List<SimCard>> = Reading.Value(listOf(SimCard(0, 1)), shellSource),
        privileged: Reading<List<SimTelephony>> = Reading.Value(emptyList(), shellSource),
        security: Reading<CellularSecurity> = Reading.Unavailable("neither Shizuku nor root is connected", shellSource),
    ) = object : CellularProbe {
        override fun sims() = sims
        override fun twoGDisallowed() = Reading.Unsupported("needs Android 14", shellSource)
        override fun privileged() = privileged
        override fun security() = security
    }

    private val unsupported = PrivilegedSwitch(null, "UnsupportedOperationException")

    private fun security(
        nullCipherAllowed: PrivilegedSwitch = PrivilegedSwitch(true),
        nullCipherAlerts: PrivilegedSwitch = PrivilegedSwitch(false),
        identifierAlerts: PrivilegedSwitch = PrivilegedSwitch(false),
    ) = cellular(security = Reading.Value(CellularSecurity(nullCipherAllowed, nullCipherAlerts, identifierAlerts), shellSource))

    private suspend fun simPin(vararg sims: SimTelephony, inUse: List<SimCard> = listOf(SimCard(0, 1))) =
        SimPinCheck(cellular(Reading.Value(inUse, shellSource), Reading.Value(sims.toList(), shellSource))).run(context)

    @Test
    fun `every check needs the Shizuku tier`() {
        val probes = object : ShizukuProbes {
            override fun companionPackages() = Reading.Value(emptySet<String>(), shellSource)
            override val settings = settings(value(null), value(null))
            override val packages = inventory
            override val shell = shell(Reading.Value("Enforcing", shellSource))
            override val cellular = cellular(privileged = Reading.Value(emptyList(), shellSource))
            override val properties = props(emptyMap())
            override val attestation = noAttestation
        }
        val specs = shizukuChecks(probes).map { it.spec }

        assertEquals(
            listOf("INTG-1201", "INTG-1202", "ACCS-2201", "ACCS-2202", "APPS-4201", "APPS-4203", "APPS-4202", "NETW-3201", "NETW-3202", "NETW-3203"),
            specs.map { it.id },
        )
        assertEquals(setOf(Tier.SHIZUKU), specs.map { it.requiredTier }.toSet())
    }

    @Test
    fun `boot properties that disagree with the kernel command line fail, with both values`() = runTest {
        val cmdline = Reading.Value(
            "console=ttyMSM0,115200n8 androidboot.verifiedbootstate=orange androidboot.warranty_bit=1",
            shellSource,
        )
        val getprop = Reading.Value(
            mapOf("ro.boot.verifiedbootstate" to "green", "ro.boot.warranty_bit" to "0"),
            shellSource,
        )
        val outcome = bootProps(cmdline, getprop).run(context)

        assertEquals(Status.FAIL, outcome.status)
        assertTrue(outcome.summary.contains("Verified boot state shows green but the kernel says orange"), outcome.summary)
        assertTrue(outcome.summary.contains("Knox warranty bit shows 0 but the kernel says 1"), outcome.summary)
        assertEquals(Grant.SHIZUKU, bootProps(cmdline, getprop).spec.requires.single())
    }

    @Test
    fun `boot properties that match the kernel command line pass`() = runTest {
        val cmdline = Reading.Value("androidboot.verifiedbootstate=green androidboot.flash.locked=1", shellSource)
        val getprop = Reading.Value(
            mapOf("ro.boot.verifiedbootstate" to "green", "ro.boot.flash.locked" to "1"),
            shellSource,
        )
        assertEquals(Status.PASS, bootProps(cmdline, getprop).run(context).status)
    }

    @Test
    fun `the boot-property check never passes on what it could not compare`() = runTest {
        val props = Reading.Value(mapOf("ro.boot.verifiedbootstate" to "green"), shellSource)
        // Command line read, but holding none of the boot keys (some phones keep them in /proc/bootconfig).
        assertEquals(Status.UNKNOWN, bootProps(Reading.Value("console=tty quiet", shellSource), props).run(context).status)
        // Command line unreadable.
        assertEquals(Status.UNKNOWN, bootProps(Reading.Unavailable("the shell is not open", shellSource), props).run(context).status)
        // No command line on this kernel.
        assertEquals(Status.UNSUPPORTED, bootProps(Reading.Unsupported("no /proc/cmdline", shellSource), props).run(context).status)
        // Properties unreadable though the command line is fine.
        val cmdline = Reading.Value("androidboot.verifiedbootstate=orange", shellSource)
        assertEquals(Status.UNKNOWN, bootProps(cmdline, Reading.Unavailable("getprop failed", shellSource)).run(context).status)
    }

    @Test
    fun `Keystore compares bootloader lock and verified boot when Shizuku cannot read the kernel`() = runTest {
        val cmdline = Reading.Unavailable("Permission denied", shellSource)
        val keystoreSource = Source("Android Keystore")
        val keystore = object : AttestationProbe {
            override fun attest() = Reading.Value(
                KeyAttestation(4, SecurityLevel.TRUSTED_ENVIRONMENT, RootOfTrust(true, VerifiedBootState.VERIFIED), null),
                keystoreSource,
            )
        }
        val reported = mapOf(
            "ro.boot.verifiedbootstate" to "green",
            "ro.boot.flash.locked" to "1",
            "ro.boot.vbmeta.device_state" to "locked",
        )
        val match = bootProps(cmdline, Reading.Value(reported, shellSource), keystore).run(context)
        assertEquals(Status.PASS, match.status)
        assertTrue(match.summary.contains("Android Keystore"))
        assertTrue(match.evidence.any { it.source == keystoreSource && it.value == "locked, verified (green)" })

        val inconsistent = reported + ("ro.boot.vbmeta.device_state" to "unlocked")
        val mismatch = bootProps(cmdline, Reading.Value(inconsistent, shellSource), keystore).run(context)
        assertEquals(Status.FAIL, mismatch.status)
        assertTrue(mismatch.evidence.any { it.value == "ro.boot.vbmeta.device_state=unlocked, Android Keystore=locked" })

        val partial = Reading.Value(mapOf("ro.boot.verifiedbootstate" to "green"), shellSource)
        assertEquals(Status.UNKNOWN, bootProps(cmdline, partial, keystore).run(context).status)
    }

    @Test
    fun `the kernel command line parses into its tokens`() {
        val map = KernelCmdline.parse("  a=1   b=two  flag androidboot.x=y\n")
        assertEquals("1", map["a"])
        assertEquals("two", map["b"])
        assertEquals("", map["flag"])
        assertEquals("y", map["androidboot.x"])
    }

    @Test
    fun `selinux enforcing passes, anything weaker fails critically`() = runTest {
        assertEquals(Status.PASS, selinux(Reading.Value("Enforcing\n", shellSource)).run(context).status)

        val permissive = selinux(Reading.Value("Permissive", shellSource))
        assertEquals(Status.FAIL, permissive.run(context).status)
        assertEquals(Severity.CRITICAL, permissive.spec.severity)
        assertEquals(Status.FAIL, selinux(Reading.Value("Disabled", shellSource)).run(context).status)
    }

    @Test
    fun `an error or an unknown selinux answer is unknown, never a pass`() = runTest {
        val denied = "getenforce: Couldn't get enforcing status: Permission denied"
        assertEquals(Status.UNKNOWN, selinux(Reading.Value(denied, shellSource)).run(context).status)
        assertEquals(Status.UNKNOWN, selinux(Reading.Unavailable("Shizuku stopped", shellSource)).run(context).status)
    }

    @Test
    fun `always-on vpn with lockdown passes`() = runTest {
        val outcome = vpn(value("org.example.vpn"), value("1")).run(context)

        assertEquals(Status.PASS, outcome.status)
        assertEquals("Example VPN is always on with lockdown enabled and no configured app exceptions", outcome.summary)
        assertEquals("Example VPN (org.example.vpn)", outcome.evidence.first().value)
    }

    @Test
    fun `lockdown lists installed exceptions and handles missing evidence`() = runTest {
        suspend fun check(exceptions: Reading<String?>) =
            AlwaysOnVpnCheck(settings(value("org.example.vpn"), value("1"), exceptions), inventory)
                .run(context.copy(appPackage = "org.example.audit"))
        val result = check(value("org.example.audit,org.example.removed"))
        assertEquals(Status.FAIL, result.status)
        assertTrue(result.evidence.any { it.packageName == "org.example.audit" })
        assertEquals(Status.PASS, check(value("org.example.removed")).status)
        assertEquals(Status.UNKNOWN, check(Reading.Unavailable("access denied", shellSource)).status)
        assertEquals(Status.UNKNOWN, check(value("unexpected output")).status)
    }

    @Test
    fun `companion associations report package names and keep unavailable reads unknown`() = runTest {
        val check = CompanionAssociationsCheck({ Reading.Value(setOf("example.watch"), shellSource) }, inventory)
        val result = check.run(context)
        assertEquals(Status.PASS, result.status)
        assertEquals("example.watch", result.evidence.single { it.label == "Associated app" }.packageName)
        val empty = CompanionAssociationsCheck({ Reading.Value(emptySet(), shellSource) }, inventory)
        assertEquals("No companion-device associations in this profile", empty.run(context).summary)
        val denied = CompanionAssociationsCheck({ Reading.Unavailable("denied", shellSource) }, inventory)
        assertEquals(Status.UNKNOWN, denied.run(context).status)
    }

    @Test
    fun `always-on vpn without lockdown fails`() = runTest {
        assertEquals(Status.FAIL, vpn(value("org.example.vpn"), value("0")).run(context).status)
        assertEquals(Status.FAIL, vpn(value("org.example.vpn"), value(null)).run(context).status)
        assertEquals(Status.UNKNOWN, vpn(value("org.example.vpn"), value("yes")).run(context).status)
    }

    @Test
    fun `verified absence of an always-on VPN passes and an unreadable setting is unknown`() = runTest {
        val absent = vpn(value(null)).run(context)
        assertEquals(Status.PASS, absent.status)
        assertEquals("No always-on VPN is set", absent.summary)
        assertEquals(Status.PASS, vpn(value("")).run(context).status)
        assertEquals(Status.UNKNOWN, vpn(Reading.Unavailable("access denied", shellSource)).run(context).status)
    }

    @Test
    fun `SIM PIN remediation opens SIM card lock before general security settings`() {
        val remediation = SimPinCheck(cellular()).spec.remediation
        val route = SettingsActions.route(remediation.settingsActions, sdkInt = 30)
        assertEquals(SettingsActions.SIM_CARD_LOCK, route.targets.first().target)
        assertTrue(route.targets.first().isComponent)
        assertEquals(SettingsActions.SECURITY, route.targets[1].target)
        assertTrue("Other security settings › Set up SIM card lock › Lock SIM card" in remediation.text)
    }

    @Test
    fun `a SIM without its PIN fails, every SIM locked passes`() = runTest {
        assertEquals(Status.PASS, simPin(SimTelephony(1, 0, pinLocked = true)).status)

        val open = simPin(SimTelephony(1, 0, pinLocked = false))
        assertEquals(Status.FAIL, open.status)
        assertEquals("SIM 1 has no PIN: taken out, it works in any other phone", open.summary)
        assertEquals("off", open.evidence.single { it.label == "SIM 1 PIN" }.value)

        val dual = simPin(
            SimTelephony(1, 0, pinLocked = true),
            SimTelephony(2, 1, pinLocked = false),
            inUse = listOf(SimCard(0, 1), SimCard(1, 2)),
        )
        assertEquals("SIM 2 has no PIN: taken out, it works in any other phone", dual.summary)
    }

    @Test
    fun `the SIM PIN check never passes on what it could not read`() = runTest {
        assertEquals(Status.UNKNOWN, simPin(SimTelephony(1, 0, pinLocked = null)).status)
        assertEquals(Status.UNKNOWN, simPin().status)
        // An inactive subscription the shell also lists does not count.
        assertEquals(Status.UNKNOWN, simPin(SimTelephony(9, null, pinLocked = true)).status)
        val unreadable = SimPinCheck(cellular(privileged = Reading.Unavailable("Shizuku stopped", shellSource))).run(context)
        assertEquals(Status.UNKNOWN, unreadable.status)

        val noSim = SimPinCheck(
            cellular(Reading.Value(emptyList(), shellSource), Reading.Value(emptyList(), shellSource)),
        ).run(context)
        assertEquals(Status.UNSUPPORTED, noSim.status)
        val noRadio = SimPinCheck(
            cellular(Reading.Unsupported("no telephony", shellSource), Reading.Value(emptyList(), shellSource)),
        ).run(context)
        assertEquals(Status.UNSUPPORTED, noRadio.status)
    }

    @Test
    fun `accepting connections without encryption fails, requiring encryption passes`() = runTest {
        val allowed = CellularEncryptionCheck(security(nullCipherAllowed = PrivilegedSwitch(true))).run(context)
        assertEquals(Status.FAIL, allowed.status)
        assertEquals("The phone accepts mobile connections without encryption: Require encryption is off", allowed.summary)
        // Evidence shows the switch the way Settings names it.
        assertEquals("off", allowed.evidence.single { it.label == "Require encryption" }.value)
        assertEquals(Grant.SHIZUKU, allowed.evidence.single().source.grant)

        val required = CellularEncryptionCheck(security(nullCipherAllowed = PrivilegedSwitch(false))).run(context)
        assertEquals(Status.PASS, required.status)
        assertEquals("on", required.evidence.single().value)
    }

    @Test
    fun `a modem without the encryption switch is not applicable, an unread one unknown`() = runTest {
        val result = CellularEncryptionCheck(security(nullCipherAllowed = unsupported)).run(context)
        assertEquals(Status.UNSUPPORTED, result.status)
        assertEquals("Android’s telephony service reports this encryption control as unsupported", result.summary)
        assertEquals("reported as unsupported by Android’s telephony service (UnsupportedOperationException)",
            result.evidence.single().note)
        assertEquals(
            Status.UNKNOWN,
            CellularEncryptionCheck(security(nullCipherAllowed = PrivilegedSwitch(null, "SecurityException"))).run(context).status,
        )
        assertEquals(Status.UNKNOWN, CellularEncryptionCheck(cellular()).run(context).status)
        val noRadio = cellular(sims = Reading.Unsupported("no mobile network hardware", shellSource))
        assertEquals(Status.UNSUPPORTED, CellularEncryptionCheck(noRadio).run(context).status)
    }

    @Test
    fun `fake cell tower alerts fail when off and pass when every supported one is on`() = runTest {
        val off = CellularAlertsCheck(security(nullCipherAlerts = PrivilegedSwitch(false), identifierAlerts = PrivilegedSwitch(true))).run(context)
        assertEquals(Status.FAIL, off.status)
        assertEquals("The phone doesn't warn about connections without encryption, signs of a fake cell tower", off.summary)

        val on = CellularAlertsCheck(security(nullCipherAlerts = PrivilegedSwitch(true), identifierAlerts = PrivilegedSwitch(true))).run(context)
        assertEquals(Status.PASS, on.status)

        // A modem with only one of the two alerts is judged on that one.
        val partial = CellularAlertsCheck(security(nullCipherAlerts = unsupported, identifierAlerts = PrivilegedSwitch(true))).run(context)
        assertEquals(Status.PASS, partial.status)
        val unavailable = CellularAlertsCheck(security(nullCipherAlerts = unsupported, identifierAlerts = unsupported))
            .run(context)
        assertEquals(Status.UNSUPPORTED, unavailable.status)
        assertEquals("Android’s telephony service reports these network alerts as unsupported", unavailable.summary)
        assertEquals(
            Status.UNKNOWN,
            CellularAlertsCheck(security(nullCipherAlerts = PrivilegedSwitch(true), identifierAlerts = PrivilegedSwitch(null, "SecurityException")))
                .run(context).status,
        )
    }
}
