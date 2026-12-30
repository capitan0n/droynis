package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.AppFootprintProbe
import io.github.capitan0n.droynis.checks.base.CellularProbe
import io.github.capitan0n.droynis.checks.base.DefaultAppsProbe
import io.github.capitan0n.droynis.checks.base.DevicePolicy
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.PermissionProbe
import io.github.capitan0n.droynis.checks.base.RadioProbe
import io.github.capitan0n.droynis.checks.base.SafetyCenterProbe
import io.github.capitan0n.droynis.checks.base.SystemSettings
import io.github.capitan0n.droynis.core.Reading

/**
 * Runs `dumpsys` for one system service and returns what it printed. The output is unversioned,
 * OEM-specific text: checks parse it narrowly and turn anything unexpected into UNKNOWN.
 */
interface Dumpsys {
    /**
     * `Unavailable` when the service refused (for example "Permission Denial") or printed nothing,
     * `Unsupported` when the device has no such service.
     */
    fun dump(service: String, vararg args: String): Reading<String>

    /** Independent saved-network inventory for a shell on the main profile. Null if no such route. */
    fun wifiList(): Reading<String>? = null
}

/** Everything the ADB-tier checks read. Implemented by :platform-android. */
interface AdbProbes : SafetyCenterProbe {
    val radios: RadioProbe
    fun supportsPasspoint(): Boolean
    fun hasPrintServices(): Reading<Boolean>
    fun supportedPrivacySensors(): Reading<Set<PrivacySensor>>
    fun connectedGattPeers(): Reading<Int>
    fun usbDefaultFromShizuku(): Reading<String>
    fun usbDefaultFromRoot(): Reading<String>
    fun hotspotConfigurationFromRoot(): Reading<HotspotDump.Hotspot>

    val dumpsys: Dumpsys
    val packages: PackageInventory
    val permissions: PermissionProbe
    /** Samsung's Wi-Fi preferences are stored separately from the Android Wi-Fi dump. */
    val samsungWifiSettings: SystemSettings?

    /** Advanced Protection changes which saved networks Android 17 joins by itself. */
    val policy: DevicePolicy

    /** Which apps have no visible app drawer icon, for SUSP-5101. */
    val footprints: AppFootprintProbe

    /** The SMS and phone apps, whose role explains their SMS and call log use (SUSP-5104). */
    val defaultApps: DefaultAppsProbe

    /** The SIMs in use, whose slots NETW-3106 reads call forwarding for. */
    val cellular: CellularProbe
}
