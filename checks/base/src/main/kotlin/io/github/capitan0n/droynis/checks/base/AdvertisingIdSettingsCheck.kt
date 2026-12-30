package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence

class AdvertisingIdSettingsCheck(private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4024",
        category = Category.PRIVACY,
        title = "Advertising ID settings",
        severity = Severity.INFO,
        explanation = "Google Play services provides a resettable identifier that apps can use for advertising. " +
            "Deleting it stops apps from receiving that identifier. Resetting it gives apps a new identifier. " +
            "Droynis cannot currently verify the Advertising ID setting.",
        remediation = Remediation(
            text = "Open Settings › Privacy › Ads or Settings › Google › All services › Ads. " +
                "Choose \"Delete advertising ID\" to remove it. Some older versions offer " +
                "\"Opt out of Ads Personalization\" instead.",
            settingsActions = listOf(SettingsActions.PRIVACY),
        ),
        failsWhen = "never (Advertising ID state cannot currently be verified)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = packages.installedApps()
        return read.evaluate("The app inventory", listOf(read.toEvidence("Visible apps") { it.size.toString() })) { apps ->
            val provider = apps.firstOrNull { it.packageName == PlayServicesCheck.GMS }
            val state = when {
                provider == null -> "not found in this profile"
                !provider.isEnabled -> "disabled in this profile"
                else -> "enabled in this profile"
            }
            val evidence = listOf(Evidence("Google Play services package", state, read.source))
            if (provider?.isEnabled == true) {
                Outcome.manualReview("Check the Advertising ID setting in Privacy › Ads", evidence)
            } else {
                Outcome.unsupported("Google Play services is unavailable in this profile", evidence)
            }
        }
    }
}
