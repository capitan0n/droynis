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
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence

class AccessibilityServicesCheck(
    private val accessibility: AccessibilityProbe,
    private val packages: PackageInventory,
) : Check {

    override val spec = CheckSpec(
        id = "APPS-4001",
        category = Category.APPS,
        title = "Accessibility services",
        severity = Severity.NOTICE,
        explanation = "Each enabled accessibility service lists the capabilities Android reports for it. " +
            "A service may be able to read screen content, perform gestures, or take screenshots. " +
            "These capabilities can be useful for assistive tools. An enabled service from an app " +
            "installed outside an app store raises a warning.",
        remediation = Remediation(
            text = "Keep only services you recognize and still use; turn the others off under " +
                "Settings › Accessibility.",
            settingsActions = listOf(SettingsActions.ACCESSIBILITY),
        ),
        failsWhen = "any accessibility service is enabled (a warning when its app came from outside an app store)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val services = accessibility.enabledServiceDetails()
        val inventory = services.toEvidence("Enabled services") { if (it.isEmpty()) "none" else it.size.toString() }
        return services.evaluate("Accessibility services", listOf(inventory)) { entries ->
            if (entries.isEmpty()) {
                return@evaluate Outcome.pass("No accessibility services are enabled", listOf(inventory))
            }
            val byApp = entries.groupBy { it.app }
            val enabled = holders(byApp.keys.toList(), packages.byPackage())
            val (trusted, counted) = context.splitTrusted(enabled) { it.app.packageName }
            val evidence = enabled.flatMap { holder ->
                val row = holder.evidence("Enabled service", services.source, trusted = holder in trusted)
                byApp.getValue(holder.app).map { service ->
                    row.copy(value = "${holder.app.label} (${service.component})", note = "${row.note}. ${service.capabilitySummary()}")
                }
            }
            if (counted.isEmpty()) {
                return@evaluate Outcome.pass(onlyTrusted("are enabled", trusted.labels(), subject = "accessibility services"), evidence)
            }
            val serviceCount = counted.sumOf { byApp.getValue(it.app).size }
            Outcome.fail(
                "${count(serviceCount, "accessibility service")} enabled: ${counted.labels().joinNames()}" +
                    sideloadedSuffix(counted),
                evidence,
                escalation = sideloadedEscalation(counted),
            )
        }
    }
}

private fun EnabledAccessibilityService.capabilitySummary(): String {
    val screen = if (canReadWindowContent) "yes" else "no"
    val gestures = if (canPerformGestures) "yes" else "no"
    val screenshots = when (canTakeScreenshots) {
        true -> "yes"
        false -> "no"
        null -> "requires Android 11+"
    }
    return "Read screen content: $screen · Perform gestures: $gestures · Take screenshots: $screenshots"
}

/** One evidence line per app (label and package), or the reading's failure. */
internal fun appEvidence(label: String, apps: Reading<List<AppRef>>): List<Evidence> = when (apps) {
    is Reading.Value ->
        if (apps.value.isEmpty()) {
            listOf(Evidence(label, "none", apps.source))
        } else {
            apps.value.map { Evidence(label, "${it.label} (${it.packageName})", apps.source, packageName = it.packageName) }
        }
    else -> listOf(apps.toEvidence(label))
}
