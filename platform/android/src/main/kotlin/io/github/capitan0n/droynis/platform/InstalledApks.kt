package io.github.capitan0n.droynis.platform

import android.content.Context
import android.content.pm.ApplicationInfo
import io.github.capitan0n.droynis.core.InstalledApk
import java.io.FileInputStream
import java.io.IOException

/** User-installed apps in this profile, including disabled ones. Open each APK only when needed. */
@Suppress("DEPRECATION")
fun installedBaseApks(context: Context): List<InstalledApk> {
    val pm = context.packageManager
    return pm.getInstalledApplications(0)
        .filter { it.packageName != context.packageName && it.flags and ApplicationInfo.FLAG_SYSTEM == 0 }
        .map { app ->
            InstalledApk(
                pkg = app.packageName,
                label = {
                    try {
                        pm.getApplicationLabel(app).toString()
                    } catch (_: RuntimeException) {
                        app.packageName
                    }
                },
                open = { FileInputStream(app.sourceDir ?: throw IOException("Missing APK path")) },
            )
        }
}
