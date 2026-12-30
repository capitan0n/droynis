package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.RadioProbe
import io.github.capitan0n.droynis.checks.base.SafetyCenterProbe
import io.github.capitan0n.droynis.checks.base.TrackerSwitch
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence

class SafetyCenterCheck(private val probe: SafetyCenterProbe) : Check {
    override val spec = CheckSpec(
        id = "INTG-1101",
        category = Category.DEVICE_INTEGRITY,
        title = "Android Safety Center",
        severity = Severity.INFO,
        informationalOnly = true,
        explanation = "Safety Center collects security and privacy reports from Android and installed services. " +
            "Availability depends on the system software. Droynis can still run its other checks without it.",
        remediation = Remediation(
            "Open Security and privacy in Settings to review any recommendations.",
            settingsActions = listOf(SettingsActions.SECURITY),
        ),
        minSdk = 33,
        requires = setOf(Grant.DUMP),
        failsWhen = "never (reports Safety Center availability)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = probe.safetyCenter() ?: return Outcome.unknown("Safety Center could not be read")
        val evidence = listOf(read.toEvidence("Safety Center") { if (it.enabled) "on" else "off" })
        return read.evaluate("Safety Center", evidence) {
            Outcome.pass(if (it.enabled) "Safety Center is on" else "Safety Center is off", evidence)
        }
    }
}

class TrackerAlertsCheck(private val probe: SafetyCenterProbe, private val radios: RadioProbe) : Check {
    override val spec = CheckSpec(
        id = "APPS-4117",
        category = Category.PRIVACY,
        title = "Unknown tracker alerts",
        severity = Severity.INFO,
        informationalOnly = true,
        explanation = "Android can warn you about a Bluetooth tracker moving with you. Automatic alerts need " +
            "Location. An empty alert history cannot confirm that alerts are enabled.",
        remediation = Remediation(
            "Search Settings for Unknown tracker alerts. Check Allow alerts and review recent alerts. " +
                "You can also run a manual scan there.",
            settingsActions = listOf(SettingsActions.SECURITY, SettingsActions.LOCATION),
        ),
        minSdk = 33,
        requires = setOf(Grant.DUMP),
        failsWhen = "never (reports tracker alerts and the switch when available)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = probe.safetyCenter()
        val snapshot = (read as? Reading.Value)?.value
        val location = radios.locationEnabled()
        val locationOff = location is Reading.Value && !location.value
        val evidence = mutableListOf(location.toEvidence("Location") { if (it) "on" else "off" })
        val source = read?.source
        val report = snapshot?.trackerReport
        if (report != null && source != null) evidence += Evidence("Tracker report", report, source)
        val state = snapshot?.trackerSwitch ?: TrackerSwitch.UNVERIFIED
        if (source != null) {
            evidence += Evidence(
                "Allow alerts",
                when (state) {
                    TrackerSwitch.ON -> "on"
                    TrackerSwitch.OFF -> "off"
                    TrackerSwitch.UNVERIFIED -> null
                },
                source,
                note = when {
                    read is Reading.Unsupported -> "Safety Center is unsupported on this device"
                    read is Reading.Unavailable -> "Safety Center could not be read"
                    snapshot?.enabled == false -> "Safety Center is off"
                    state == TrackerSwitch.UNVERIFIED -> "No explicit switch value for this profile"
                    else -> null
                },
            )
        }
        val text = listOfNotNull(
            report,
            when (state) {
                TrackerSwitch.ON -> "Tracker alerts are on"
                TrackerSwitch.OFF -> "Tracker alerts are off"
                TrackerSwitch.UNVERIFIED -> "Check Allow alerts in Settings"
            },
            if (locationOff && state != TrackerSwitch.OFF) "Automatic alerts need Location, which is off" else null,
        ).joinToString(". ")
        return if (state == TrackerSwitch.UNVERIFIED) Outcome.manualReview(text, evidence)
        else Outcome.pass(text, evidence)
    }
}
