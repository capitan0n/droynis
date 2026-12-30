package io.github.capitan0n.droynis.platform

import android.Manifest
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.SensorPrivacyManager
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.service.textservice.SpellCheckerService
import android.view.textservice.SpellCheckerSession
import android.printservice.PrintService
import io.github.capitan0n.droynis.checks.adb.AdbProbes
import io.github.capitan0n.droynis.checks.adb.Dumpsys
import io.github.capitan0n.droynis.checks.adb.HotspotDump
import io.github.capitan0n.droynis.checks.adb.PrivacySensor
import io.github.capitan0n.droynis.checks.base.AccessibilityProbe
import io.github.capitan0n.droynis.checks.base.AppFootprintProbe
import io.github.capitan0n.droynis.checks.base.AttestationProbe
import io.github.capitan0n.droynis.checks.base.AutofillProbe
import io.github.capitan0n.droynis.checks.base.BaseProbes
import io.github.capitan0n.droynis.checks.base.BatteryProbe
import io.github.capitan0n.droynis.checks.base.BiometricProbe
import io.github.capitan0n.droynis.checks.base.BuildInfo
import io.github.capitan0n.droynis.checks.base.CellularProbe
import io.github.capitan0n.droynis.checks.base.CertificateStore
import io.github.capitan0n.droynis.checks.base.DefaultAppsProbe
import io.github.capitan0n.droynis.checks.base.DevicePolicy
import io.github.capitan0n.droynis.checks.base.FileProbe
import io.github.capitan0n.droynis.checks.base.InputMethodProbe
import io.github.capitan0n.droynis.checks.base.Keyguard
import io.github.capitan0n.droynis.checks.base.ModuleProbe
import io.github.capitan0n.droynis.checks.base.NetworkProbe
import io.github.capitan0n.droynis.checks.base.PackageDetailsProbe
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.PermissionProbe
import io.github.capitan0n.droynis.checks.base.ProfileProbe
import io.github.capitan0n.droynis.checks.base.RadioProbe
import io.github.capitan0n.droynis.checks.base.SafetyCenterDump
import io.github.capitan0n.droynis.checks.base.SafetyCenterSnapshot
import io.github.capitan0n.droynis.checks.base.ShizukuServerProbe
import io.github.capitan0n.droynis.checks.base.StorageLayout
import io.github.capitan0n.droynis.checks.base.StorageProbe
import io.github.capitan0n.droynis.checks.base.StrongBoxProbe
import io.github.capitan0n.droynis.checks.base.SystemProperties
import io.github.capitan0n.droynis.checks.base.SystemSettings
import io.github.capitan0n.droynis.checks.base.TetheringProbe
import io.github.capitan0n.droynis.checks.base.UsageHistoryProbe
import io.github.capitan0n.droynis.checks.base.UptimeProbe
import io.github.capitan0n.droynis.checks.base.UsbProbe
import io.github.capitan0n.droynis.checks.base.WebViewProbe
import io.github.capitan0n.droynis.checks.root.RootProbes
import io.github.capitan0n.droynis.checks.shizuku.PrivilegedShell
import io.github.capitan0n.droynis.checks.shizuku.ShizukuProbes
import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.platform.root.RootShell
import io.github.capitan0n.droynis.platform.shizuku.AndroidShizukuServer
import io.github.capitan0n.droynis.platform.shizuku.ShizukuShell
import java.time.ZonedDateTime

/** Android implementations of the probes: the only code checks reach the framework through. */
class AndroidPlatform(context: Context) : BaseProbes, AdbProbes, ShizukuProbes, RootProbes, AutoCloseable {
    private val app = context.applicationContext
    private val grants = AndroidGrants(app)

    /** Shizuku's state, its permission request, and Droynis' read-only shell through it. */
    val shizuku = ShizukuShell(app)

    /** The opt-in root tier: a read-only root shell, opened only while a scan runs. */
    override val root = RootShell(app)

    private val shells = ShellRouter(shizuku, root)

    override val settings: SystemSettings = ShellBackedSettings(AndroidSettings(app.contentResolver), shells)
    override val keyguard: Keyguard = AndroidKeyguard(app)
    override val build: BuildInfo = AndroidBuildInfo
    private val androidPackages = AndroidPackages(app)
    override val packages: PackageInventory = androidPackages
    override fun hasBroadAppQuery(packageName: String) = app.packageManager.broadAppQuery(packageName)
    private val devicePolicy = AndroidDevicePolicy(app, packages::label)
    override val policy: DevicePolicy = devicePolicy
    override fun familyLinkProfileOwner(): Reading<Boolean> = devicePolicy.familyLinkProfileOwner()
    override val accessibility: AccessibilityProbe = AndroidAccessibility(app, packages::label)
    override val network: NetworkProbe = AndroidNetwork(app)
    override val certificates: CertificateStore = AndroidCertificates
    private val androidRadios = AndroidRadios(app)
    override val radios: RadioProbe = androidRadios
    override fun connectedGattPeers(): Reading<Int> = androidRadios.connectedGattPeers()
    override val inputMethods: InputMethodProbe = AndroidInputMethods(app, packages::label)
    override val autofill: AutofillProbe = AndroidAutofill(app)
    override val properties: SystemProperties = AndroidSystemProperties
    private val storageLayoutCache = ScanCache<StorageLayout>()
    override fun rootStorageLayout(): Reading<StorageLayout>? =
        if (root.isReady) storageLayoutCache.get(root::storageLayout) else null
    private val hardening = HardeningProperties(properties, shells::active)
    override val hardeningProperties: SystemProperties get() = hardening
    override fun privilegedOemUnlockSwitch(): Reading<String?> = shells.oemUnlockSwitch()
    override val files: FileProbe = AndroidFiles
    override val attestation: AttestationProbe = AndroidAttestation
    override val strongBox: StrongBoxProbe = AndroidStrongBox(app)
    override val webView: WebViewProbe = AndroidWebView
    private val androidPermissions = AndroidPermissions(app)
    override val permissions: PermissionProbe = androidPermissions
    override val defaultApps: DefaultAppsProbe = AndroidDefaultApps(app)
    override val cellular: CellularProbe = AndroidCellular(app, shells)
    override val uptime: UptimeProbe = AndroidUptime
    override val storage: StorageProbe = AndroidStorage(app)
    override val battery: BatteryProbe = AndroidBattery(app)
    override val usb: UsbProbe = AndroidUsb(app)
    override val biometrics: BiometricProbe = AndroidBiometrics(app)
    override val packageDetails: PackageDetailsProbe = AndroidPackageDetails(app)
    private val appFootprints = AndroidAppFootprint(app)
    override val footprints: AppFootprintProbe = appFootprints
    override val usageHistory: UsageHistoryProbe = AndroidUsageHistory(app, shells)
    override val modules: ModuleProbe = AndroidModules(app)
    override val shizukuServer: ShizukuServerProbe = AndroidShizukuServer(shizuku)
    private val routedDumpsys = RoutedDumpsys(grants, shells)
    override val dumpsys: Dumpsys = routedDumpsys
    private val safetyCache = ScanCache<SafetyCenterSnapshot>()
    override fun safetyCenter(): Reading<SafetyCenterSnapshot> = safetyCache.get {
        val source = Source("dumpsys safety_center")
        probe(source) {
            val dump = routedDumpsys.dump("safety_center")
            try {
                SafetyCenterDump.parse(dump, Process.myUid())
            } catch (e: LinkageError) {
                // A failed reader says nothing about the device's support for Safety Center.
                Reading.Unavailable("Safety Center reader failed to load (${e.javaClass.simpleName})", dump.source)
            }
        }
    }

    override fun androidSupervisionDump(): Reading<String> = routedDumpsys.dump("supervision")
    override val samsungWifiSettings = settings.takeIf { Build.MANUFACTURER.equals("samsung", ignoreCase = true) }
    override fun supportsPasspoint() = app.packageManager.hasSystemFeature(android.content.pm.PackageManager.FEATURE_WIFI_PASSPOINT)
    override fun usbDefaultFromShizuku(): Reading<String> = shizuku.usbDefault()
    override fun usbDefaultFromRoot(): Reading<String> = root.usbDefault()
    override fun hotspotConfigurationFromRoot(): Reading<HotspotDump.Hotspot> = root.hotspotConfiguration()
    override fun canAddUsers(): Reading<Boolean> {
        val source = Source("UserManager.supportsMultipleUsers() and DISALLOW_ADD_USER")
        return probe(source) {
            val users = app.getSystemService(UserManager::class.java)
                ?: return@probe Reading.Unavailable("user service unavailable", source)
            Reading.Value(UserManager.supportsMultipleUsers() && !users.hasUserRestriction(UserManager.DISALLOW_ADD_USER), source)
        }
    }

    override fun isSpellCheckerAvailable(component: String): Reading<Boolean> {
        val source = Source("PackageManager.queryIntentServices() for spell checkers")
        return probe(source) {
            val selected = ComponentName.unflattenFromString(component)
                ?: return@probe Reading.Unavailable("invalid spell checker component", source)
            val candidates = app.packageManager.queryIntentServices(
                Intent(SpellCheckerService.SERVICE_INTERFACE).setPackage(selected.packageName),
                PackageManager.GET_META_DATA,
            )
            Reading.Value(candidates.any { result ->
                val service = result.serviceInfo
                service != null && service.permission == Manifest.permission.BIND_TEXT_SERVICE &&
                    service.metaData?.containsKey(SpellCheckerSession.SERVICE_META_DATA) == true &&
                    ComponentName(service.packageName, service.name) == selected
            }, source)
        }
    }

    override fun supportedPrivacySensors(): Reading<Set<PrivacySensor>> {
        val source = Source("SensorPrivacyManager.supportsSensorToggle()")
        if (Build.VERSION.SDK_INT < 31) return Reading.Unsupported("requires Android 12", source)
        return probe(source) {
            val privacy = app.getSystemService(SensorPrivacyManager::class.java)
                ?: return@probe Reading.Unsupported("sensor privacy service absent", source)
            Reading.Value(PrivacySensor.entries.filterTo(mutableSetOf()) { privacy.supportsSensorToggle(it.id) }, source)
        }
    }

    private val companionCache = ScanCache<Set<String>>()
    override fun companionPackages(): Reading<Set<String>> = companionCache.get(shells::companionPackages)

    override fun notificationCodeEvidence(listeners: List<String>): List<Evidence> {
        val shell = shells.active()
        val dumpsys = routedDumpsys.takeIf {
            shell != null || grants.detect().containsAll(setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS))
        }
        return notificationCodeEvidence(app.packageManager, listeners, dumpsys, ::companionPackages)
    }

    override fun hasPrintServices(): Reading<Boolean> {
        val source = Source("PackageManager.queryIntentServices() for print plugins")
        return probe(source) {
            // QUERY_ALL_PACKAGES lets this see print plugins across the scanned profile.
            val services = app.packageManager.queryIntentServices(
                Intent(PrintService.SERVICE_INTERFACE),
                PackageManager.MATCH_DIRECT_BOOT_AWARE or PackageManager.MATCH_DIRECT_BOOT_UNAWARE or
                    PackageManager.MATCH_DISABLED_COMPONENTS,
            )
            Reading.Value(services.any { it.serviceInfo?.permission == Manifest.permission.BIND_PRINT_SERVICE }, source)
        }
    }

    override val tethering: TetheringProbe = AndroidTethering(app, routedDumpsys)
    override val profiles: ProfileProbe = AndroidProfiles(app, routedDumpsys)
    override val shell: PrivilegedShell = shells

    /** Not a check: feeds the permission overview on the Tools screen. */
    val permissionAudit = AndroidPermissionAudit(app)

    /**
     * What adb granted right now, plus Shizuku while its shell is connected, plus root while it is
     * on and the root manager allowed the last shell.
     */
    fun detectGrants(): Set<Grant> = grants.detect() + listOfNotNull(
        Grant.SHIZUKU.takeIf { shizuku.isConnected },
        Grant.ROOT.takeIf { root.granted },
    )

    /**
     * Starts the Shizuku shell when Shizuku allows it, and the root shell when root is on, so a scan
     * uses every tier available. Blocks while they start, up to half a minute while the root manager
     * asks the user: call it off the main thread, and [scanFinished] after the scan.
     */
    fun newScanContext(): ScanContext {
        shizuku.connect()
        androidPackages.magiskManager = if (root.open()) root.hiddenManagerPackage() else null
        return ScanContext(
            startedAt = ZonedDateTime.now(),
            sdkInt = Build.VERSION.SDK_INT,
            capabilities = Capabilities(detectGrants().let { if (root.isReady) it else it - Grant.ROOT }),
            appPackage = app.packageName,
            appUid = Process.myUid(),
        )
    }

    /** Ends the root shell, which is open only while a scan runs, and drops what the scan kept. */
    fun scanFinished() {
        routedDumpsys.clear()
        androidPackages.clearCache()
        appFootprints.clearCache()
        androidPermissions.clearCache()
        devicePolicy.clearCache()
        companionCache.clear()
        safetyCache.clear()
        hardening.clear()
        storageLayoutCache.clear()
        root.close()
    }

    /** Stops the Shizuku and root shells. */
    override fun close() {
        shizuku.close()
        root.close()
    }
}

/** Runs one framework call and turns any failure into a [Reading] instead of an exception. */
internal inline fun <T> probe(source: Source, call: () -> Reading<T>): Reading<T> =
    try {
        call()
    } catch (e: SecurityException) {
        // e.g. a hidden Settings key read by an app targeting API 31+
        Reading.Unavailable("access denied: ${e.message}", source)
    } catch (e: LinkageError) {
        // the method is missing from this device's framework build
        Reading.Unsupported("${e.javaClass.simpleName}: ${e.message}", source)
    } catch (e: Exception) {
        Reading.Unavailable("${e.javaClass.simpleName}: ${e.message}", source)
    }
