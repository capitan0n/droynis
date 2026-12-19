package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.checks.base.AppFootprintProbe.Companion.READ_SMS
import io.github.capitan0n.droynis.checks.base.AppFootprintProbe.Companion.RECEIVE_SMS
import io.github.capitan0n.droynis.checks.base.AppFootprintProbe.Companion.SYSTEM_ALERT_WINDOW
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

/** A declaration is a review signal. Only confirmed grants on the same app can escalate it. */
class TrojanPermissionsCheck(
    private val footprints: AppFootprintProbe,
    private val packages: PackageInventory,
    private val accessibility: AccessibilityProbe,
    private val permissions: PermissionProbe,
) : Check {

    override val spec = CheckSpec(
        id = "SUSP-5005",
        category = Category.SUSPICIOUS_APPS,
        title = "Apps requesting accessibility, SMS and overlays",
        severity = Severity.WARNING,
        explanation = "Some banking trojans and legitimate automation apps request this combination. " +
            "Declaring a service or requesting a permission does not mean it is active. Droynis checks " +
            "whether accessibility is enabled and whether Android granted SMS read or receive access. " +
            "The overlay declaration alone cannot establish overlay access.",
        remediation = Remediation(
            text = "Uninstall apps listed here that you don't recognize. For one you keep, turn its accessibility " +
                "service off while you don't need it (Settings › Accessibility) and remove its SMS permission.",
            settingsActions = listOf(SettingsActions.ACCESSIBILITY, SettingsActions.APPS),
        ),
        timeout = 30.seconds,
        failsWhen = "an installed app declares an accessibility service and asks for SMS and to draw over other apps " +
            "(critical when it came from outside an app store and has both enabled accessibility and an SMS grant)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val apps = readSightings(footprints, packages) { return it }
        val evidence = mutableListOf(apps.inspected())
        val found = apps.all.filter { matches(it.footprint) }
        if (found.isEmpty()) return Outcome.pass(NONE, evidence)

        val enabled = accessibility.enabledServices()
        if (enabled !is Reading.Value) evidence += enabled.toEvidence("Accessibility services")
        val on = (enabled as? Reading.Value)?.value?.mapTo(HashSet()) { it.packageName }
        val sms = permissions.holders(setOf(READ_SMS, RECEIVE_SMS))
        if (sms !is Reading.Value) evidence += sms.toEvidence("SMS grants")
        val grants = (sms as? Reading.Value)?.value
        fun hasSms(pkg: String) = grants?.get(pkg).orEmpty().any { it == READ_SMS || it == RECEIVE_SMS }

        val (trusted, counted) = context.splitTrusted(found) { it.packageName }
        evidence += found.map { app ->
            val service = when {
                on == null -> "unknown"
                app.packageName in on -> "on"
                else -> "off"
            }
            val access = when {
                grants == null -> "unknown"
                hasSms(app.packageName) -> "granted"
                else -> "not granted"
            }
            val details = "accessibility service $service, SMS access $access, overlay requested"
            app.evidence("Permission combination", apps.source, details, app in trusted, counted = true, showVisibility = false)
        }
        if (counted.isEmpty()) {
            return Outcome.pass(onlyTrusted("ask for all three", trusted.map { it.name }), evidence)
        }
        val critical = counted.any {
            it.origin == AppOrigin.SIDELOADED && on?.contains(it.packageName) == true && hasSms(it.packageName)
        }
        return Outcome.fail(
            "${count(counted.size, "app")} requesting accessibility, SMS and overlays: ${counted.names()}",
            evidence,
            escalation = Severity.CRITICAL.takeIf { critical },
        )
    }

    internal companion object {
        const val NONE = "No installed app asks for accessibility, SMS and drawing over other apps together"

        fun matches(footprint: AppFootprint): Boolean =
            footprint.accessibilityService &&
                (READ_SMS in footprint.requested || RECEIVE_SMS in footprint.requested) &&
                SYSTEM_ALERT_WINDOW in footprint.requested
    }
}
