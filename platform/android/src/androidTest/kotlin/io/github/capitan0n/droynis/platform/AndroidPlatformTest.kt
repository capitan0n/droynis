package io.github.capitan0n.droynis.platform

import android.os.Build
import android.util.Xml
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import io.github.capitan0n.droynis.checks.adb.AppOpsDump
import io.github.capitan0n.droynis.checks.adb.Dumpsys
import io.github.capitan0n.droynis.checks.adb.RunningService
import io.github.capitan0n.droynis.checks.adb.ServicesDump
import io.github.capitan0n.droynis.checks.adb.adbChecks
import io.github.capitan0n.droynis.checks.base.SafetyCenterDump
import io.github.capitan0n.droynis.checks.base.baseChecks
import io.github.capitan0n.droynis.checks.root.rootChecks
import io.github.capitan0n.droynis.checks.shizuku.shizukuChecks
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Scanner
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import kotlinx.coroutines.flow.toList
import io.github.capitan0n.droynis.platform.root.RootState
import io.github.capitan0n.droynis.platform.shizuku.ShizukuState
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Runs the real probes and checks on an emulator or device, from API 26 to the latest. */
@RunWith(AndroidJUnit4::class)
class AndroidPlatformTest {

    private val platform = AndroidPlatform(InstrumentationRegistry.getInstrumentation().targetContext)

    @After
    fun close() = platform.close()

    @Test
    fun appVisibilityReadsCompiledBaseManifest() {
        val target = InstrumentationRegistry.getInstrumentation().targetContext
        assertValue(platform.hasBroadAppQuery(target.packageName))
    }

    @Test
    fun broadQueriesAreSeparateFromLauncherEntriesAndNarrowIntegrations() {
        val main = """<action android:name="android.intent.action.MAIN"/>"""
        val launcher = """<category android:name="android.intent.category.LAUNCHER"/>"""
        fun matches(body: String): Boolean {
            val xml = Xml.newPullParser()
            xml.setInput("""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.app">$body</manifest>""".reader())
            return xml.hasBroadAppQuery("test.app")
        }
        assertTrue(matches("<queries><intent>$main</intent></queries>"))
        assertTrue(matches("<queries><intent>$launcher$main</intent></queries>"))
        assertFalse(matches("<application><activity><intent-filter>$main$launcher</intent-filter></activity></application>"))
        assertFalse(matches("""<queries><package android:name="other.app"/></queries>"""))
        assertFalse(matches("""<queries><intent>$main<data android:scheme="test"/></intent></queries>"""))
        assertFalse(matches("""<queries><intent>$main<category android:name="specific.app"/></intent></queries>"""))
        assertFalse(matches("""<queries><intent><action android:name="android.intent.action.VIEW"/></intent></queries>"""))
    }

    @Test
    fun probesReadRealValues() {
        assertValue(platform.keyguard.isDeviceSecure())
        assertValue(platform.build.securityPatch())
        assertValue(platform.settings.global("adb_enabled"))
        assertValue(platform.settings.system("screen_off_timeout"))
        assertValue(platform.policy.encryptionStatus())
        assertValue(platform.policy.activeAdmins())
        assertValue(platform.accessibility.enabledServices())
        assertValue(platform.network.activeNetwork())
        assertValue(platform.certificates.userCertificates())
        assertValue(platform.inputMethods.enabledKeyboards())
        assertValue(platform.permissionAudit.overview())
        // Hidden but @Readable: the assistant check reads them as Droynis, without Shizuku.
        assertValue(platform.settings.secure("assistant"))
        assertValue(platform.settings.secure("voice_interaction_service"))

        assertValue(platform.radios.locationEnabled())

        val nfc = platform.radios.nfcEnabled()
        assertTrue("$nfc", nfc is Reading.Value || nfc is Reading.Unsupported) // emulators have no NFC

        val props = platform.properties.all()
        assertValue(props)
        assertTrue("getprop should list ro.build.version.sdk", "ro.build.version.sdk" in (props as Reading.Value).value)
        assertEquals(listOf("/system/bin/sh"), (platform.files.existing(listOf("/system/bin/sh", "/no/such/file")) as Reading.Value).value)
        assertValue(platform.webView.provider())
        // Emulators attest in software or not at all; either way the probe must not throw.
        platform.attestation.attest()

        val apps = platform.packages.installedApps()
        assertValue(apps)
        assertTrue("expected more than a handful of apps", (apps as Reading.Value).value.size > 5)

        // Any app may ask about its own profile group; the emulator's user 0 is the system user.
        val profiles = platform.profiles.state()
        assertValue(profiles)
        assertTrue("$profiles", (profiles as Reading.Value).value.profiles >= 1)
        val organization = platform.profiles.organizationOwned()
        val modules = platform.modules.metadata()
        if (Build.VERSION.SDK_INT >= 30) assertValue(organization) else assertUnsupported(organization)
        if (Build.VERSION.SDK_INT >= 29) assertValue(modules) else assertUnsupported(modules)

        val complexity = platform.keyguard.passwordComplexity()
        val advancedProtection = platform.policy.advancedProtection()
        if (Build.VERSION.SDK_INT >= 29) assertValue(complexity) else assertUnsupported(complexity)
        if (Build.VERSION.SDK_INT >= 36) assertValue(advancedProtection) else assertUnsupported(advancedProtection)

        // Some low-RAM images ship without the autofill feature.
        val autofill = platform.autofill.state()
        if (Build.VERSION.SDK_INT >= 28) {
            assertTrue("$autofill", autofill is Reading.Value || autofill is Reading.Unsupported)
        } else {
            assertUnsupported(autofill)
        }
    }

    @Test
    fun bulkInventoryLabelsMatchIndividualLookups() {
        val pm = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        val apps = platform.packages.installedApps() as Reading.Value
        for (app in apps.value) {
            @Suppress("DEPRECATION")
            val label = pm.getApplicationLabel(pm.getApplicationInfo(app.packageName, 0)).toString()
            assertEquals(app.packageName, label, platform.packages.installedLabel(app.packageName))
        }
        val missing = "io.github.capitan0n.droynis.nonexistent"
        assertEquals(missing, platform.packages.installedLabel(missing))
    }

    @Test
    fun aPlatformSignedListenerNeedsNoShellEvidence() {
        val pm = InstrumentationRegistry.getInstrumentation().targetContext.packageManager
        val dumpsys = object : Dumpsys {
            override fun dump(service: String, vararg args: String): Reading<String> = error("unexpected dump")
        }
        val row = notificationCodeEvidence(pm, listOf("android"), dumpsys) { error("unexpected companion read") }.single()
        assertEquals("android", row.packageName)
        assertEquals(Source("PackageManager.checkPermission / checkSignatures"), row.source)
    }

    @Test
    fun missingSettingIsNullOrUnavailableRatherThanAnException() {
        val reading = platform.settings.global("droynis_no_such_setting")

        // Below API 31 an unknown key reads as unset; from API 31 a hidden key is access-denied.
        assertTrue("$reading", reading is Reading.Unavailable || (reading as? Reading.Value)?.value == null)
    }

    @Test
    fun deviceSummaryHasNoEmptyBasics() {
        val device = platform.build.device()

        assertFalse(device.model.isBlank())
        assertEquals(Build.VERSION.SDK_INT, device.sdkInt)
    }

    @Test
    fun noCheckCrashesOrTimesOutOnARealDevice(): Unit = runBlocking {
        val checks = baseChecks(platform) + adbChecks(platform) + shizukuChecks(platform) + rootChecks(platform)

        val findings = Scanner().scan(checks, platform.newScanContext()).toList()

        assertEquals(checks.size, findings.size)
        for (finding in findings) {
            val crashed = finding.status == Status.UNKNOWN &&
                (finding.summary.startsWith("Check failed") || finding.summary.startsWith("Timed out"))
            assertFalse("${finding.spec.id}: ${finding.summary}", crashed)
        }
    }

    @Test
    fun footprintsListOnlyUserAppsAndDrawTheirIcons() {
        val footprints = platform.footprints.userApps()
        assertValue(footprints)
        val apps = platform.packages.installedApps() as Reading.Value
        val system = apps.value.filter { it.isSystem }.mapTo(HashSet()) { it.packageName }
        for (app in (footprints as Reading.Value).value) {
            assertFalse("${app.packageName} is a system app", app.packageName in system)
            // Every installed app is signed, so its certificate's subject must be readable.
            assertTrue("${app.packageName} has no signer", app.signerSubjects.isNotEmpty())
            assertTrue(app.signerSha256.isNotEmpty() && app.signerSha256.all { it.matches(Regex("[0-9a-f]{64}")) })
            for (entry in app.launcherEntries) {
                // Enabled entries get their icon drawn; disabled ones never do.
                if (!entry.enabled) assertEquals(null, entry.iconCoverage)
                entry.iconCoverage?.let { assertTrue("${app.packageName}: $it", it in 0.0..1.0) }
            }
        }
    }

    @Test
    fun safetyCenterSourceKeysParseOnAndroid() {
        val dump = """
            SafetyCenterService{mDeviceSupportsSafetyCenter=true, mConfigAvailable=true}
            safety_center_is_enabled=true
            SOURCE DATA (1)
              [10] SafetySourceKey{mSourceId='AndroidLockScreen', mUserId=0} -> SafetySourceData{mStatus=SafetySourceStatus{mTitle=Screen lock, mSummary=PIN, mSeverityLevel=200, mPendingIntent=null, mIconAction=null, mEnabled=true}, mIssues=[]}
        """.trimIndent()
        val result = SafetyCenterDump.parse(Reading.Value(dump, Source("dumpsys safety_center")), uid = 10123)
        assertTrue(result is Reading.Value)
        assertEquals("PIN", (result as Reading.Value).value.lockType)
    }

    /** The parsers' patterns compile on Android's regex engine (ICU), which is stricter than the JVM's. */
    @Test
    fun dumpsysParsersRunOnAndroidsRegexEngine() {
        val services = ServicesDump.parse(
            "ACTIVITY MANAGER SERVICES (dumpsys activity services)\n" +
                "  User 0 active services:\n" +
                "  * ServiceRecord{a1b2c3 u0 org.example/.Svc c:org.example}\n" +
                "    isForeground=true foregroundId=1 types=0x00000000 foregroundNoti=null\n" +
                "    startRequested=true delayedStop=false stopIfKilled=false callStart=true lastStartId=1\n",
        )
        assertEquals(
            ServicesDump.Result.Parsed(listOf(RunningService(0, "org.example", ".Svc", foreground = true, started = true))),
            services,
        )
        val appOps = AppOpsDump.parse(
            "AppOps Uid Op State\n  Uid u0a1:\n    Package org.example:\n      CAMERA (allow):\n        null=[\n" +
                "          Access: [bg-s] 2026-10-05 12:00:00.000 (-1h2m3s4ms) duration=+5s0ms\n        ]\n",
        )
        assertTrue("$appOps", appOps is AppOpsDump.Result.Parsed)
    }

    @Test
    fun usageHistoryAnswersWithOrWithoutAccess() {
        val access = platform.usageHistory.hasAccess()
        assertValue(access)
        // Without access Android returns an empty history; the probe must not throw either way.
        val shown = platform.usageHistory.screensShown(setOf("com.android.settings"), java.time.Instant.now().minusSeconds(3600))
        assertValue(shown)
        assertTrue("only asked packages may come back", (shown as Reading.Value).value.keys.all { it == "com.android.settings" })
    }

    @Test
    fun withoutAdbGrantsDumpsysIsRefusedRatherThanParsed() {
        // A test install has no adb grants unless someone gave them by hand.
        if (platform.detectGrants().isNotEmpty()) return

        val dump = platform.dumpsys.dump("appops")
        assertTrue("expected a refusal, got $dump", dump is Reading.Unavailable)
    }

    @Test
    fun withoutShizukuItsShellIsUnavailableRatherThanAnException() {
        // Test devices rarely run Shizuku; with it allowed, the scan above covers the shell instead.
        if (platform.shizuku.status().state == ShizukuState.CONNECTED) return

        assertFalse(Grant.SHIZUKU in platform.detectGrants())
        assertTrue(platform.shizuku.selinuxMode() is Reading.Unavailable)
        assertTrue(platform.shizuku.readSetting("global", "adb_enabled") is Reading.Unavailable)
    }

    @Test
    fun rootIsOffByDefaultAndNeverRunsSu() {
        assertEquals(RootState.OFF, platform.root.status().state)
        assertFalse(platform.root.open())
        assertFalse(Grant.ROOT in platform.detectGrants())
        assertTrue(platform.root.adbKeys() is Reading.Unavailable)
        assertTrue(platform.root.adbWifiKeystore() is Reading.Unavailable)
    }

    private fun assertValue(reading: Reading<*>) {
        assertTrue("expected a value, got $reading", reading is Reading.Value)
    }

    private fun assertUnsupported(reading: Reading<*>) {
        assertTrue("expected unsupported, got $reading", reading is Reading.Unsupported)
    }
}
