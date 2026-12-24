package io.github.capitan0n.droynis.platform

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Telephony
import android.telecom.TelecomManager
import io.github.capitan0n.droynis.checks.base.DefaultAppsProbe
import io.github.capitan0n.droynis.checks.base.PermissionProbe
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source

/** Which apps declare or hold a permission. Needs QUERY_ALL_PACKAGES to see every app. */
internal class AndroidPermissions(private val context: Context) : PermissionProbe {

    private data class AppPermissions(val requested: Set<String>, val granted: Set<String>)

    // Read PackageManager once per scan for all the checks that ask.
    private val cache = ScanCache<Map<String, AppPermissions>>()

    override fun holders(permissions: Set<String>): Reading<Map<String, Set<String>>> =
        matching(permissions, AppPermissions::granted)

    override fun requesters(permissions: Set<String>): Reading<Map<String, Set<String>>> =
        matching(permissions, AppPermissions::requested)

    private fun matching(
        permissions: Set<String>,
        select: (AppPermissions) -> Set<String>,
    ): Reading<Map<String, Set<String>>> =
        when (val all = cache.get(::readPermissions)) {
            is Reading.Value -> Reading.Value(
                buildMap {
                    for ((pkg, app) in all.value) {
                        val available = select(app)
                        if (permissions.any { it in available }) put(pkg, available.filterTo(mutableSetOf()) { it in permissions })
                    }
                },
                all.source,
            )
            is Reading.Unsupported -> all
            is Reading.Unavailable -> all
        }

    /** Drops the permissions kept for one scan. */
    fun clearCache() = cache.clear()

    private fun readPermissions(): Reading<Map<String, AppPermissions>> = probe(INSTALLED_PERMISSIONS_SOURCE) {
        val apps = context.packageManager.installedPackagesWithPermissions().asSequence()
            .filter { it.packageName != context.packageName }
            .associate { it.packageName to AppPermissions(it.requestedPermissions.orEmpty().toSet(), it.grantedPermissions()) }
        Reading.Value(apps, INSTALLED_PERMISSIONS_SOURCE)
    }
}

internal val INSTALLED_PERMISSIONS_SOURCE = Source("PackageManager.getInstalledPackages(GET_PERMISSIONS)")

@Suppress("DEPRECATION") // the replacement needs API 33
internal fun PackageManager.installedPackagesWithPermissions(extraFlags: Int = 0): List<PackageInfo> {
    val flags = PackageManager.GET_PERMISSIONS or extraFlags
    return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
    } else {
        getInstalledPackages(flags)
    }
}

internal fun PackageInfo.grantedPermissions(): Set<String> {
    val requested = requestedPermissions ?: return emptySet()
    val flags = requestedPermissionsFlags ?: return emptySet()
    return buildSet {
        for (i in 0 until minOf(requested.size, flags.size)) {
            if (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0) add(requested[i])
        }
    }
}

/** The SMS and phone apps the user chose; both public APIs that need no permission. */
internal class AndroidDefaultApps(private val context: Context) : DefaultAppsProbe {

    override fun smsApp(): Reading<String?> {
        val source = Source("Telephony.Sms.getDefaultSmsPackage()")
        return probe(source) { Reading.Value(Telephony.Sms.getDefaultSmsPackage(context), source) }
    }

    override fun phoneApp(): Reading<String?> {
        val source = Source("TelecomManager.getDefaultDialerPackage()")
        return probe(source) {
            Reading.Value(context.getSystemService(TelecomManager::class.java)?.defaultDialerPackage, source)
        }
    }
}
