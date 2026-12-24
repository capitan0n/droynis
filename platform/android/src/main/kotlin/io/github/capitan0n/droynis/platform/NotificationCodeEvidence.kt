package io.github.capitan0n.droynis.platform

import android.content.pm.PackageManager
import io.github.capitan0n.droynis.checks.adb.AppOpModes
import io.github.capitan0n.droynis.checks.adb.Dumpsys
import io.github.capitan0n.droynis.checks.adb.OpGrant
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source

private const val OP = "RECEIVE_SENSITIVE_NOTIFICATIONS"
private val packageSource = Source("PackageManager.checkPermission / checkSignatures")

/** The caller supplies only this profile's enabled listeners, and only on Android 15+. */
internal fun notificationCodeEvidence(
    pm: PackageManager,
    listeners: List<String>,
    dumpsys: Dumpsys?,
    readAssociations: () -> Reading<Set<String>>,
): List<Evidence> {
    val associations by lazy(LazyThreadSafetyMode.NONE, readAssociations)
    val allowed by lazy(LazyThreadSafetyMode.NONE) {
        val ops = dumpsys?.dump("appops") as? Reading.Value ?: return@lazy null
        val parsed = AppOpModes.inModes(ops.value, setOf(OP), setOf("allow")) as? AppOpModes.Result.Parsed
        parsed?.let { Reading.Value(it.grants, ops.source) }
    }
    return listeners.map { pkg ->
        fun row(reason: String, source: Source) =
            Evidence("Login-code notification access", reason, source, packageName = pkg, note = pkg)
        val uid = try {
            if (pm.checkPermission("android.permission.$OP", pkg) == PackageManager.PERMISSION_GRANTED) {
                return@map row("Eligible through the sensitive-notifications permission", packageSource)
            }
            if (pm.checkSignatures("android", pkg) == PackageManager.SIGNATURE_MATCH) {
                return@map row("Eligible through the Android platform signature", packageSource)
            }
            pm.getPackageUid(pkg, 0)
        } catch (_: PackageManager.NameNotFoundException) {
            return@map row("Unknown: listener package unavailable", packageSource)
        } catch (_: SecurityException) {
            return@map row("Unknown: access to package details denied", packageSource)
        }
        val modes = allowed
        if (modes != null && modes.value.any { it.allowsSensitiveNotifications(uid, pkg) }) {
            return@map row("Eligible through an explicit sensitive-notifications app-op", modes.source)
        }
        val companionApps = (associations as? Reading.Value)?.value
        when {
            companionApps != null && pkg in companionApps ->
                row("Companion association for this listener: Android may deliver detected login codes", associations.source)
            companionApps == null || modes == null -> row("Could not verify every exception for this listener", packageSource)
            else -> row("No checked exception found for this listener", Source("PackageManager, companion associations and app-ops"))
        }
    }
}

internal fun OpGrant.allowsSensitiveNotifications(targetUid: Int, pkg: String): Boolean =
    op == OP && mode == "allow" && (AppOpModes.uidOf(uid) ?: uid.toIntOrNull()) == targetUid &&
        (uidWide || packageName == pkg)

/** Only package names leave the parser. Unknown formats cannot establish absence. */
internal fun activeCompanionPackages(raw: String): Set<String>? {
    val lines = raw.lineSequence().map(String::trim).filter(String::isNotEmpty).iterator()
    if (!lines.hasNext() || !lines.next().matches(Regex("""Max ID: [0-9]+"""))) return null
    if (!lines.hasNext() || lines.next() != "Association ID | Package Name | Mac Address") return null
    val packages = mutableSetOf<String>()
    for (line in lines) {
        val cells = line.split(" | ")
        if (cells.size != 3 || cells[0].toIntOrNull() == null || !cells[1].matches(Regex("""[\w.]+"""))) return null
        packages.add(cells[1])
    }
    return packages
}
