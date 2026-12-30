package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence

class TheftProtectionCheck(
    private val packages: PackageInventory,
    private val settings: SystemSettings,
) : Check {
    override val spec = CheckSpec(
        id = "ACCS-2021",
        category = Category.ACCESS_CONTROL,
        title = "Theft Detection Lock",
        severity = Severity.INFO,
        explanation = "On supported devices, Theft Detection Lock can lock the screen when it detects a snatch. " +
            "This reads the reported switch for the current profile. Offline Device Lock, Failed Authentication Lock, " +
            "Identity Check and Remote Lock have separate settings.",
        remediation = Remediation(
            "Open Settings › Google › All services › Theft protection and review Theft Detection Lock.",
        ),
        minSdk = 29,
        failsWhen = "a supported device explicitly reports Theft Detection Lock off",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val installed = packages.installedApps()
        return installed.evaluate("The app inventory", listOf(installed.toEvidence("Visible apps") { it.size.toString() })) { apps ->
            val provider = apps.firstOrNull { it.packageName == "com.google.android.gms" }
            val state = when {
                provider == null -> "not found in this profile"
                !provider.isEnabled -> "disabled in this profile"
                else -> "enabled in this profile"
            }
            val providerRow = Evidence("Google Play services", state, installed.source)
            if (provider?.isEnabled != true) {
                return@evaluate Outcome.unsupported("Google Play services is unavailable in this profile", listOf(providerRow))
            }
            // These are optional per-user settings. A missing key cannot establish a disabled switch.
            val supported = settings.secure(SUPPORTED)
            val enabled = settings.secure(ENABLED)
            val evidence = listOf(providerRow, supported.settingEvidence(SUPPORTED), enabled.settingEvidence(ENABLED))
            val support = (supported as? Reading.Value)?.value?.trim()
            val setting = (enabled as? Reading.Value)?.value?.trim()
            when {
                support == "1" && setting == "1" -> Outcome.pass("Theft Detection Lock is reported on", evidence)
                support == "1" && setting == "0" -> Outcome.fail("Theft Detection Lock is reported off", evidence)
                support == "0" && setting == "1" -> Outcome.unknown("Conflicting Theft Detection Lock settings", evidence)
                support == "0" -> Outcome.unsupported("Android reports Theft Detection Lock is unsupported", evidence)
                else -> Outcome.unknown("Theft Detection Lock could not be verified", evidence)
            }
        }
    }

    companion object {
        const val SUPPORTED = "theft_detection_lock_supported"
        const val ENABLED = "theft_detection_lock_setting"
    }
}
