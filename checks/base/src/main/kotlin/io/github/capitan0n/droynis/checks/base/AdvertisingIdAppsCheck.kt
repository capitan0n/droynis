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
import kotlin.time.Duration.Companion.seconds

class AdvertisingIdAppsCheck(
    private val permissions: PermissionProbe,
    private val packages: PackageInventory,
) : Check {
    override val spec = CheckSpec(
        id = "APPS-4023",
        category = Category.PRIVACY,
        title = "Apps that request the Advertising ID",
        severity = Severity.INFO,
        explanation = "On Android 13 and later, apps targeting Android 13 or higher must declare AD_ID " +
            "to get the advertising ID from Google Play services. An app or a bundled library can add " +
            "the declaration, and apps targeting older Android versions may access the ID without it. " +
            "This check lists declarations in this profile. Actual use depends on the app and your Ads settings.",
        remediation = Remediation(
            text = "Tap a listed app to review it in App info. To manage the ID for this profile, review " +
                "the Advertising ID settings check (APPS-4024).",
            settingsActions = listOf(SettingsActions.PRIVACY),
        ),
        timeout = 15.seconds,
        failsWhen = "an app declares the Advertising ID permission (information only)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = permissions.requesters(setOf(AD_ID))
        val countEvidence = read.toEvidence("Apps declaring AD_ID") { it.size.toString() }
        return read.evaluate("Advertising ID permission declarations", listOf(countEvidence)) { declarations ->
            val apps = declarations.keys.map { AppRef(it, packages.label(it)) }
                .sortedWith(compareBy({ it.label.lowercase() }, { it.packageName }))
            val (trusted, counted) = context.splitTrusted(apps) { it.packageName }
            val evidence = listOf(countEvidence) + apps.map { app ->
                Evidence(
                    "Requests Advertising ID",
                    "${app.label} (${app.packageName})",
                    read.source,
                    note = withTrustNote(AD_ID, trusted = app in trusted),
                    packageName = app.packageName,
                    trust = trustOf(counted = true, trusted = app in trusted),
                )
            }
            when {
                counted.isNotEmpty() -> Outcome.fail(
                    "${count(counted.size, "app requests", "apps request")} the Advertising ID: " +
                        counted.map { it.label }.joinNames(),
                    evidence,
                )
                trusted.isNotEmpty() -> Outcome.pass(
                    onlyTrusted("request the Advertising ID", trusted.map { it.label }),
                    evidence,
                )
                else -> Outcome.pass("No app in this profile declares the Advertising ID permission", evidence)
            }
        }
    }

    companion object {
        const val AD_ID = "com.google.android.gms.permission.AD_ID"
    }
}
