package io.github.capitan0n.droynis.platform

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import io.github.capitan0n.droynis.checks.base.InstalledApp
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.StoreKeys
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import java.util.concurrent.ConcurrentHashMap

/**
 * Needs QUERY_ALL_PACKAGES; without it Android 11+ hides most apps and checks would pass falsely.
 * Reads the signing keys of the user apps in [StoreKeys.PACKAGES] only (app stores): one more call each.
 */
internal class AndroidPackages(private val context: Context) : PackageInventory {

    private val packageManager: PackageManager = context.packageManager

    private class Scan {
        val apps = ScanCache<List<InstalledApp>>()
        val labels = ConcurrentHashMap<String, Lazy<String>>()
    }

    @Volatile private var scan = Scan()

    override fun installedApps(): Reading<List<InstalledApp>> {
        val current = scan
        return current.apps.get { readApps(current) }
    }

    /** Drops the app list and labels kept for one scan. */
    fun clearCache() {
        scan = Scan()
        magiskManager = null
    }

    private fun readApps(current: Scan): Reading<List<InstalledApp>> {
        val source = Source("PackageManager.getInstalledApplications()")
        return probe(source) {
            val apps = installedApplications().asSequence()
                .filter { it.packageName != context.packageName }
                .map { info ->
                    // Use the bulk query's ApplicationInfo until the label is first needed.
                    current.labels.computeIfAbsent(info.packageName) { pkg -> lazy { loadLabel(pkg, info) } }
                    val system = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    InstalledApp(
                        packageName = info.packageName,
                        isSystem = system,
                        isDebuggable = (info.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0,
                        // One binder call per app: hundreds on a phone, while only user apps' installers count.
                        installer = if (system) null else installerOf(info.packageName),
                        targetSdk = info.targetSdkVersion,
                        isEnabled = info.enabled,
                        uid = info.uid,
                        usesCleartextTraffic = (info.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0,
                        signerSha256 = if (!system && info.packageName in StoreKeys.PACKAGES) signerSha256(info.packageName) else null,
                    )
                }.toList()
            Reading.Value(apps, source)
        }
    }

    /** Package identified by Magisk for this scan. Cleared when the scan ends. */
    @Volatile
    var magiskManager: String? = null

    override fun installedLabel(packageName: String): String =
        scan.labels.computeIfAbsent(packageName) { pkg -> lazy { loadLabel(pkg, null) } }.value

    override fun label(packageName: String): String {
        val name = installedLabel(packageName)
        return if (packageName == magiskManager) "Magisk manager (shown as $name)" else name
    }

    private fun loadLabel(packageName: String, info: ApplicationInfo?): String =
        try {
            packageManager.getApplicationLabel(info ?: applicationInfo(packageName)).toString()
        } catch (e: PackageManager.NameNotFoundException) {
            packageName
        }

    private fun installerOf(packageName: String): String? =
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(packageName).installingPackageName
            } else {
                legacyInstaller(packageName)
            }
        } catch (e: PackageManager.NameNotFoundException) {
            null
        } catch (e: IllegalArgumentException) {
            null
        }

    /** SHA-256 of every signer, past keys included where the app rotated its key (API 28+); empty when unreadable. */
    @Suppress("DEPRECATION")
    private fun signerSha256(packageName: String): Set<String> =
        try {
            packageManager.getPackageInfo(packageName, SIGNING_FLAGS).signersWithHistory().mapTo(sortedSetOf()) { it.certificateSha256() }
        } catch (e: PackageManager.NameNotFoundException) {
            emptySet()
        }

    @Suppress("DEPRECATION") // the replacements need API 30 / 33
    private fun legacyInstaller(packageName: String): String? = packageManager.getInstallerPackageName(packageName)

    @Suppress("DEPRECATION")
    private fun installedApplications(): List<ApplicationInfo> = packageManager.getInstalledApplications(0)

    @Suppress("DEPRECATION")
    private fun applicationInfo(packageName: String): ApplicationInfo = packageManager.getApplicationInfo(packageName, 0)
}
