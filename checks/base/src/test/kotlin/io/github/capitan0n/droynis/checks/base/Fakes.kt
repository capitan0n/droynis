package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import java.time.Instant
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours

private val FAKE = Source("fake")

fun <T> value(value: T): Reading<T> = Reading.Value(value, FAKE)

fun unavailable(reason: String = "not set"): Reading<Nothing> = Reading.Unavailable(reason, FAKE)

fun unsupported(reason: String = "needs API 29"): Reading<Nothing> = Reading.Unsupported(reason, FAKE)

fun scanContext(year: Int = 2026, month: Int = 10, day: Int = 1, sdk: Int = 37) = ScanContext(
    startedAt = ZonedDateTime.of(year, month, day, 12, 0, 0, 0, ZoneOffset.UTC),
    sdkInt = sdk,
)

suspend fun Check.outcome(): Outcome = run(scanContext())

suspend fun Check.status(): Status = outcome().status

/** Unset keys read as `Value(null)`, like a readable key that was never written. */
class FakeSettings(
    private val global: Map<String, Reading<String?>> = emptyMap(),
    private val secure: Map<String, Reading<String?>> = emptyMap(),
    private val system: Map<String, Reading<String?>> = emptyMap(),
) : SystemSettings {
    override fun global(key: String): Reading<String?> = global[key] ?: value(null)
    override fun secure(key: String): Reading<String?> = secure[key] ?: value(null)
    override fun system(key: String): Reading<String?> = system[key] ?: value(null)
}

class FakeKeyguard(
    private val secure: Reading<Boolean>,
    private val complexity: Reading<PasswordComplexity> = unsupported(),
) : Keyguard {
    override fun isDeviceSecure() = secure
    override fun passwordComplexity() = complexity
}

class FakeBuildInfo(
    private val patch: Reading<String>,
    private val type: String = "user",
    private val tags: String = "release-keys",
    private val built: Reading<Instant> = value(Instant.parse("2026-09-01T00:00:00Z")),
    private val chip: ChipInfo = ChipInfo("QTI", "QCM6490", "qcom", "FP6"),
    private val manufacturer: String = "Fairphone",
    private val model: String = "FP6",
) : BuildInfo {
    override fun securityPatch() = patch
    override fun builtAt() = built
    override fun device() = DeviceSummary(manufacturer, model, "17", 37, "2026-09-05", "TEST.1", "6.6.0", type, tags)
    override fun chip() = chip
}

class FakePolicy(
    private val encryption: Reading<EncryptionStatus> = value(EncryptionStatus.ACTIVE_PER_USER),
    private val admins: Reading<List<AdminApp>> = value(emptyList()),
    private val advancedProtection: Reading<Boolean> = value(false),
) : DevicePolicy {
    override fun encryptionStatus() = encryption
    override fun activeAdmins() = admins
    override fun advancedProtection() = advancedProtection
}

class FakeAccessibility(private val services: Reading<List<AppRef>> = value(emptyList())) : AccessibilityProbe {
    override fun enabledServiceDetails() = services.map { apps ->
        apps.map { EnabledAccessibilityService(it, "${it.packageName}/.Service", false, false, null) }
    }
}

class FakePackages(
    private val apps: Reading<List<InstalledApp>> = value(emptyList()),
    private val labels: Map<String, String> = emptyMap(),
) : PackageInventory {
    /** Packages whose label a check asked for: loading a label is slow on a phone. */
    val labelled = mutableListOf<String>()

    override fun installedApps() = apps
    override fun label(packageName: String) = (labels[packageName] ?: packageName).also { labelled += packageName }
}

/** By default [allNetworks] is just the active network, as on a phone with mobile data off. */
class FakeNetwork(
    private val snapshot: Reading<NetworkSnapshot?>,
    private val all: Reading<List<NetworkSnapshot>> = when (snapshot) {
        is Reading.Value -> value(listOfNotNull(snapshot.value))
        is Reading.Unsupported -> snapshot
        is Reading.Unavailable -> snapshot
    },
) : NetworkProbe {
    override fun activeNetwork() = snapshot
    override fun allNetworks() = all
}

fun wifi(
    privateDns: Boolean? = false,
    server: String? = null,
    vpn: Boolean = false,
    security: WifiSecurity? = WifiSecurity.WPA_PERSONAL,
) = NetworkSnapshot(
    transports = if (vpn) setOf(Transport.WIFI, Transport.VPN) else setOf(Transport.WIFI),
    validated = true,
    metered = false,
    privateDnsActive = privateDns,
    privateDnsServer = server,
    dnsServers = listOf("192.168.1.1"),
    interfaceName = "wlan0",
    wifiSecurity = security,
)

fun cellular() = NetworkSnapshot(
    transports = setOf(Transport.CELLULAR),
    validated = true,
    metered = true,
    privateDnsActive = true,
    privateDnsServer = null,
    dnsServers = listOf("10.0.0.1"),
    interfaceName = "rmnet0",
)

class FakeCertificates(
    private val certs: Reading<List<UserCertificate>> = value(emptyList()),
    private val system: Reading<List<SystemCertificate>> = value(emptyList()),
    private val mounts: Reading<String> = value(""),
    private val directories: Map<String, Reading<Set<String>>> = emptyMap(),
) : CertificateStore {
    override fun userCertificates() = certs
    override fun systemCertificates() = system
    override fun mountInfo() = mounts
    override fun fileNames(directory: String) = directories[directory] ?: unavailable("no such directory")
}

class FakeRadios(
    private val nfc: Reading<Boolean> = value(false),
    private val location: Reading<Boolean> = value(false),
    private val secureNfc: Reading<Boolean> = unsupported("no Secure NFC option"),
) : RadioProbe {
    override fun nfcEnabled() = nfc
    override fun locationEnabled() = location
    override fun secureNfcEnabled() = secureNfc
}

class FakeUptime(private val sinceBoot: Reading<Duration> = value(5.hours)) : UptimeProbe {
    override fun sinceBoot() = sinceBoot
}

/** By default a 128 GB phone with 64 GB free and no SD card. */
class FakeStorage(
    private val space: Reading<StorageSpace> = value(StorageSpace(totalBytes = 128_000_000_000, freeBytes = 64_000_000_000)),
    private val removable: Reading<List<RemovableVolume>> = value(emptyList()),
) : StorageProbe {
    override fun internal() = space
    override fun removableVolumes() = removable
}

/** By default Shizuku isn't running. */
class FakeShizukuServer(private val server: Reading<ShizukuServer?> = value(null)) : ShizukuServerProbe {
    override fun server() = server
}

class FakeInputMethods(private val keyboards: Reading<List<Keyboard>> = value(emptyList())) : InputMethodProbe {
    override fun enabledKeyboards() = keyboards
}

class FakeAutofill(private val state: Reading<AutofillState> = value(AutofillState(null))) : AutofillProbe {
    override fun state() = state
}

class FakeProperties(private val props: Reading<Map<String, String>> = value(emptyMap())) : SystemProperties {
    constructor(vararg pairs: Pair<String, String>) : this(value(mapOf(*pairs)))

    override fun all() = props
}

class FakeFiles(private val present: Reading<List<String>> = value(emptyList())) : FileProbe {
    override fun existing(paths: List<String>): Reading<List<String>> = when (present) {
        is Reading.Value -> value(paths.filter { it in present.value })
        else -> present
    }
}

class FakeAttestation(private val attestation: Reading<KeyAttestation> = unsupported("no attestation")) : AttestationProbe {
    override fun attest() = attestation
}

fun attested(
    locked: Boolean,
    state: VerifiedBootState = VerifiedBootState.VERIFIED,
    level: SecurityLevel = SecurityLevel.TRUSTED_ENVIRONMENT,
) = value(KeyAttestation(300, level, RootOfTrust(locked, state), osPatchLevel = 202609))

/** By default a phone without StrongBox. */
class FakeStrongBox(
    private val feature: Reading<Int?> = value(null),
    private val attestation: Reading<KeyAttestation> = unsupported("this phone has no StrongBox"),
) : StrongBoxProbe {
    /** How often a check asked for a StrongBox key: making one is slow. */
    var attested = 0
        private set

    override fun feature() = feature
    override fun attest() = attestation.also { attested++ }
}

class FakeWebView(private val info: Reading<WebViewInfo?> = value(null)) : WebViewProbe {
    override fun provider() = info
}

class FakeProbes(
    override val settings: SystemSettings = FakeSettings(),
    override val keyguard: Keyguard = FakeKeyguard(unavailable()),
    override val build: BuildInfo = FakeBuildInfo(unavailable()),
    override val policy: DevicePolicy = FakePolicy(),
    override val accessibility: AccessibilityProbe = FakeAccessibility(),
    override val packages: PackageInventory = FakePackages(),
    override val network: NetworkProbe = FakeNetwork(value(null)),
    override val tethering: TetheringProbe = TetheringProbe { value(emptySet()) },
    override val certificates: CertificateStore = FakeCertificates(),
    override val radios: RadioProbe = FakeRadios(),
    override val inputMethods: InputMethodProbe = FakeInputMethods(),
    override val autofill: AutofillProbe = FakeAutofill(),
    override val properties: SystemProperties = FakeProperties(),
    override val files: FileProbe = FakeFiles(),
    override val attestation: AttestationProbe = FakeAttestation(),
    override val strongBox: StrongBoxProbe = FakeStrongBox(),
    override val webView: WebViewProbe = FakeWebView(),
    override val permissions: PermissionProbe = FakePermissions(),
    override val defaultApps: DefaultAppsProbe = FakeDefaultApps(),
    override val cellular: CellularProbe = FakeCellular(),
    override val uptime: UptimeProbe = FakeUptime(),
    override val storage: StorageProbe = FakeStorage(),
    override val battery: BatteryProbe = FakeBattery(),
    override val usb: UsbProbe = FakeUsb(),
    override val biometrics: BiometricProbe = FakeBiometrics(),
    override val packageDetails: PackageDetailsProbe = FakePackageDetails(),
    override val footprints: AppFootprintProbe = FakeFootprints(),
    override val usageHistory: UsageHistoryProbe = FakeUsageHistory(),
    override val modules: ModuleProbe = FakeModules(),
    override val profiles: ProfileProbe = FakeProfiles(),
    override val shizukuServer: ShizukuServerProbe = FakeShizukuServer(),
) : BaseProbes {
    override fun privilegedOemUnlockSwitch() = value(null)
    override fun canAddUsers() = value(false)
    override fun isSpellCheckerAvailable(component: String) = value(false)
    override fun hasBroadAppQuery(packageName: String) = value(false)
    override fun familyLinkProfileOwner() = value(false)
    override fun androidSupervisionDump() = unavailable("supervision service unavailable")
}

/** By default the phone has no module metadata package, like a ROM without Google's modules. */
class FakeModules(private val metadata: Reading<ModuleMetadata?> = value(null)) : ModuleProbe {
    override fun metadata() = metadata
}

/** By default Droynis runs in the main user, which has no other profile and no organization behind it. */
class FakeProfiles(
    private val state: Reading<ProfileState> = value(ProfileState(profiles = 1, isSystemUser = true)),
    private val organizationOwned: Reading<Boolean> = value(false),
    private val users: Reading<String> = unavailable("Permission Denial"),
) : ProfileProbe {
    override fun state() = state
    override fun usersDump() = users
    override fun organizationOwned() = organizationOwned
}

/** [exempt] lists the allowlisted packages; [asked] records which packages a check asked about. */
class FakeBattery(private val exempt: Reading<Set<String>> = value(emptySet())) : BatteryProbe {
    val asked = mutableListOf<String>()

    override fun unrestricted(packages: List<String>): Reading<Set<String>> {
        asked += packages
        return when (exempt) {
            is Reading.Value -> Reading.Value(exempt.value.filterTo(linkedSetOf()) { it in packages }, exempt.source)
            else -> exempt
        }
    }
}

class FakePermissions(
    private val holders: Reading<Map<String, Set<String>>> = value(emptyMap()),
    private val requesters: Reading<Map<String, Set<String>>> = value(emptyMap()),
) : PermissionProbe {
    override fun holders(permissions: Set<String>) = holders
    override fun requesters(permissions: Set<String>) = requesters
}

class FakeDefaultApps(
    private val sms: Reading<String?> = value(null),
    private val phone: Reading<String?> = value(null),
) : DefaultAppsProbe {
    override fun smsApp() = sms
    override fun phoneApp() = phone
}

class FakeCellular(
    private val sims: Reading<List<SimCard>> = value(listOf(SimCard(slot = 0, subId = 1))),
    private val policy: Reading<Boolean> = unsupported("needs Android 14"),
    private val privileged: Reading<List<SimTelephony>> = unavailable("neither Shizuku nor root is connected"),
    private val security: Reading<CellularSecurity> = unavailable("neither Shizuku nor root is connected"),
) : CellularProbe {
    override fun sims() = sims
    override fun twoGDisallowed() = policy
    override fun privileged() = privileged
    override fun security() = security
}

/** By default the phone has had no USB connection since boot. */
class FakeUsb(private val state: Reading<UsbState?> = value(null)) : UsbProbe {
    override fun state() = state
}

class FakeBiometrics(private val state: Reading<BiometricState> = unsupported("needs Android 11")) : BiometricProbe {
    override fun state() = state
}

fun biometrics(
    weak: BiometricAvailability,
    strong: BiometricAvailability,
    vararg hardware: BiometricModality,
) = value(BiometricState(weak, strong, weakCode = weak.ordinal, strongCode = strong.ordinal, hardware = hardware.toSet()))

/** Packages missing from [packages] aren't installed. */
class FakePackageDetails(private val packages: Map<String, Reading<PackageDetails?>> = emptyMap()) : PackageDetailsProbe {
    override fun details(packageName: String) = packages[packageName] ?: value(null)
}

class FakeFootprints(private val apps: Reading<List<AppFootprint>> = value(emptyList())) : AppFootprintProbe {
    override fun userApps() = apps
}

/** By default Droynis has no usage access. [asked] records the packages and start time a check asked about. */
class FakeUsageHistory(
    private val access: Reading<Boolean> = value(false),
    private val screens: Reading<Map<String, ScreenUse>> = value(emptyMap()),
) : UsageHistoryProbe {
    val asked = mutableListOf<Pair<Set<String>, Instant>>()

    override fun hasAccess() = access

    override fun screensShown(packages: Set<String>, since: Instant): Reading<Map<String, ScreenUse>> {
        asked += packages to since
        return when (screens) {
            is Reading.Value -> Reading.Value(screens.value.filterKeys { it in packages }, screens.source)
            else -> screens
        }
    }
}
