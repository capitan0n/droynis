package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.toEvidence

/**
 * Android doesn't let apps read whether Google's or the phone maker's find-my-device service is on,
 * so a PASS needs a known find-my-device service registered as a device admin with both policies.
 * A generic device admin or device owner may have local lock and wipe powers without remote access.
 */
class RemoteLockCheck(
    private val policy: DevicePolicy,
    private val packages: PackageInventory,
    private val safety: SafetyCenterProbe? = null,
) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2020",
        category = Category.ACCESS_CONTROL,
        title = "Remote lock and erase",
        severity = Severity.NOTICE,
        explanation = "If the phone is lost or stolen, a find-my-device service lets you locate, lock and " +
            "erase it from another device. Android doesn't let apps see whether Google's or the phone " +
            "maker's service is turned on, so Droynis looks for an app allowed to lock and erase the " +
            "phone, and for known recovery services. A regular device admin's lock and erase permissions " +
            "do not establish that you can reach it remotely.",
        remediation = Remediation(
            text = "In Settings › Google › All services, check Find Hub. Separately, open Theft protection › " +
                "Remote Lock to check phone number setup. On Samsung, also check Find My Mobile. " +
                "Without Google services, the open-source FMD app (on F-Droid) can locate, lock and erase " +
                "the phone. Once you have seen it turned on, you can mute this check.",
            settingsActions = listOf(SettingsActions.SECURITY),
        ),
        failsWhen = "no known remote recovery service or device admin with lock and erase permissions is detected",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val admins = policy.activeAdmins()
        val apps = packages.installedApps()
        val evidence = mutableListOf<Evidence>()

        if (admins !is Reading.Value) {
            evidence += admins.toEvidence("Device admins")
            return Outcome.unknown("The list of device admins could not be read", evidence)
        }
        // A profile owner's "erase" removes only the work profile, not the phone's data.
        val capable = admins.value.filter { it.canLock == true && it.canWipe == true && (it.isDeviceOwner || !it.isProfileOwner) }
        val recovery = capable.filter {
            it.app.packageName in KNOWN_SERVICES &&
                !(it.app.packageName == PLAY_SERVICES && it.app.label.contains("microG", ignoreCase = true))
        }
        val unclear = capable - recovery.toSet()
        evidence += if (admins.value.isEmpty()) {
            listOf(Evidence("Device admins", "none", admins.source))
        } else {
            admins.value.map { admin ->
                val remote = if (admin in unclear) "; remote access unverified" else ""
                Evidence(
                    "Device admin",
                    "${admin.app.label} (${admin.app.packageName})",
                    admins.source,
                    note = admin.abilities() + remote,
                    packageName = admin.app.packageName,
                )
            }
        }
        val center = if (recovery.any { it.app.packageName == PLAY_SERVICES } ||
            (apps as? Reading.Value)?.value?.any { it.packageName == PLAY_SERVICES && it.isEnabled } == true
        ) safety.availableCenter(context) else null
        val warning = center?.value?.findHubWarning
        if (center != null && warning != null) evidence += Evidence("Find Hub", warning, center.source)
        if (recovery.isNotEmpty()) {
            return Outcome.pass("${recovery.map { it.app.label }.joinNames()} can lock and erase this phone", evidence)
        }

        if (apps !is Reading.Value) {
            evidence += apps.toEvidence("Installed apps") { "${it.size} apps" }
            return Outcome.unknown("The app list could not be read to look for find-my-device services", evidence)
        }
        val enabled = KNOWN_SERVICES.filterKeys { pkg -> apps.value.any { it.packageName == pkg && it.isEnabled } }
        // microG (/e/OS, CalyxOS, LineageOS for microG) takes Play services' package name but has no Find Hub.
        val playLabel = if (PLAY_SERVICES in enabled) packages.label(PLAY_SERVICES) else null
        val microG = playLabel?.contains("microG", ignoreCase = true) == true
        if (microG) {
            evidence += Evidence(
                "Google Play services",
                "$playLabel ($PLAY_SERVICES)",
                apps.source,
                note = "microG, which has no find-my-device service",
                packageName = PLAY_SERVICES,
            )
        }
        val services = if (microG) enabled - PLAY_SERVICES else enabled
        services.forEach { (pkg, name) -> evidence += Evidence("Find-my-device service", "$name ($pkg)", apps.source, packageName = pkg) }
        if (services.isNotEmpty()) {
            val summary = if (PLAY_SERVICES in services) {
                val status = warning ?: "Google Play services is installed"
                "$status. Check Find Hub and Remote Lock setup separately."
            } else {
                "Check whether ${services.values.toList().joinNames()} is set up for remote recovery."
            }
            return Outcome.manualReview(summary, evidence)
        }
        if (unclear.isNotEmpty()) {
            return Outcome.unknown(
                "${unclear.map { it.app.label }.joinNames()} can lock and erase this phone locally; remote access is unverified",
                evidence,
            )
        }
        val unreadable = admins.value.filter { it.canLock == null || it.canWipe == null }
        if (unreadable.isNotEmpty()) {
            return Outcome.unknown(
                "Could not read what ${unreadable.map { it.app.label }.joinNames()} may do as a device admin",
                evidence,
            )
        }
        return Outcome.fail("No known remote recovery service was found", evidence)
    }

    private fun AdminApp.abilities(): String = when {
        canLock == null || canWipe == null -> "its policies could not be read"
        canLock && canWipe -> "may lock and erase the phone"
        canLock -> "may lock the phone"
        canWipe -> "may erase the phone"
        else -> "may neither lock nor erase the phone"
    }

    companion object {
        private const val PLAY_SERVICES = "com.google.android.gms"

        /**
         * Find-my-device services that may lock and erase a lost phone without showing up as a
         * device admin, so activation needs manual review. A service missing here counts as absent.
         */
        val KNOWN_SERVICES = linkedMapOf(
            PLAY_SERVICES to "Find Hub (Google Play services)",
            "com.samsung.android.fmm" to "Samsung Find My Mobile",
            "com.xiaomi.finddevice" to "Xiaomi Find device",
            "de.nulide.findmydevice" to "FMD",
        )
    }
}
