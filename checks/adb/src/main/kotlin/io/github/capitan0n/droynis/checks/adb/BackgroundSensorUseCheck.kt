package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.count
import io.github.capitan0n.droynis.checks.base.joinNames
import io.github.capitan0n.droynis.checks.base.onlyTrusted
import io.github.capitan0n.droynis.checks.base.splitTrusted
import io.github.capitan0n.droynis.checks.base.trustOf
import io.github.capitan0n.droynis.checks.base.withTrustNote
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
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

class BackgroundSensorUseCheck(
    private val dumpsys: Dumpsys,
    private val packages: PackageInventory,
) : Check {

    override val spec = CheckSpec(
        // APPS-4101 until it moved to Suspicious apps: it reports what apps did, not what they may do.
        id = "SUSP-5102",
        category = Category.SUSPICIOUS_APPS,
        title = "Background camera, microphone and location use",
        severity = Severity.NOTICE,
        explanation = "Lists historical AppOps access records for user-installed apps with a camera, microphone or location " +
            "operation recorded in a background-classified UID state within the last ${WINDOW.inWholeDays} days. " +
            "A cached or other background-classified state does not establish that the app was secretly recording, " +
            "that the screen was not in use, or that access is still active. Review whether the recorded activity was expected. " +
            "Android may retain only part of this history; a clean result does not prove no access occurred.",
        remediation = Remediation(
            text = "For each app listed, open Settings › Apps › the app › Permissions. Set Location to " +
                "\"Allow only while using the app\" or \"Don't allow\", and remove Camera and Microphone " +
                "from apps that don't need them. Uninstall apps you don't recognize.",
            settingsActions = listOf(SettingsActions.PRIVACY, SettingsActions.APPS),
        ),
        // The "Access: [state-flags]" format exists from Android 10; older output is not parsed.
        minSdk = 29,
        requires = setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS),
        timeout = 15.seconds,
        failsWhen = "available AppOps records contain camera, microphone or location access by a user app in a background-classified UID state within the last 7 days " +
            "(warning for camera or microphone)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val dump = when (val reading = dumpsys.dump(SERVICE)) {
            is Reading.Value -> reading
            is Reading.Unsupported -> return Outcome.unsupported(
                "The app-ops service is not available (${reading.reason})",
                listOf(reading.toEvidence("App-op history")),
            )
            is Reading.Unavailable -> return Outcome.unknown(
                "App-op history could not be read (${reading.reason})",
                listOf(reading.toEvidence("App-op history")),
            )
        }
        val source = dump.source
        val parsed = when (val result = AppOpsDump.parse(dump.value)) {
            is AppOpsDump.Result.Failed -> return Outcome.unknown(
                "App-op history is in a format Droynis doesn't recognize (${result.reason})",
                listOf(Evidence("App-op history", null, source, note = result.reason)),
            )
            is AppOpsDump.Result.Parsed -> result
        }

        val relevant = parsed.accesses.filter { it.op in SENSORS && it.ago <= WINDOW }
        val hits = relevant.filter { it.uidState in BACKGROUND }
        val unclassified = relevant.filter { it.uidState !in FOREGROUND && it.uidState !in BACKGROUND }
        val checked = Evidence(
            "Records read",
            "${count(parsed.accesses.size, "access record")} from ${count(parsed.packages, "app")}",
            source,
            note = "Historical AppOps state at attribution; not a live sensor capture test",
        )
        // A state that this Android version or OEM emits but we cannot classify is not proof
        // of background access. A confirmed match may still fail; otherwise keep the uncertainty.
        if (hits.isEmpty() && unclassified.isEmpty()) return Outcome.pass(
            "No matching background camera, microphone or location use in available AppOps records within the last ${WINDOW.inWholeDays} days",
            listOf(checked),
        )

        val apps = when (val installed = packages.installedApps()) {
            is Reading.Value -> installed.value.associateBy { it.packageName }
            else -> return Outcome.unknown(
                "Relevant AppOps sensor records found, but the app list could not be read",
                listOf(checked, installed.toEvidence("Installed apps") { "${it.size} apps" }),
            )
        }
        val uncertainRecords = unclassified.filter { apps[it.packageName]?.isSystem != true }
        val uncertain = uncertainRecords.isNotEmpty()
        val uncertainEvidence = uncertainRecords.map { access ->
            Evidence("Unclassified UID state", access.packageName, source,
                note = "${access.op}; " + describeState(access.uidState) + "; recorded " + describe(access.ago),
                packageName = access.packageName)
        }.distinct()
        val observed = listOf(checked) + uncertainEvidence
        fun noConfirmedAccess(summary: String, evidence: List<Evidence> = observed): Outcome =
            if (uncertain) Outcome.unknown("Some relevant AppOps records have an unclassified UID state", evidence)
            else Outcome.pass(summary, evidence)

        // Unknown packages (another user's apps, for example) count as user-installed: never hide them.
        val userHits = hits.filter { apps[it.packageName]?.isSystem != true }
        if (userHits.isEmpty()) {
            return noConfirmedAccess(
                if (hits.isEmpty()) "No matching background camera, microphone or location use in available AppOps records within the last ${WINDOW.inWholeDays} days"
                else "Only system apps matched background camera, microphone or location use in available AppOps records " +
                    "within the last ${WINDOW.inWholeDays} days",
                observed,
            )
        }

        val all = userHits
            .groupBy { it.packageName to SENSORS.getValue(it.op) }
            .map { (key, accesses) -> key to accesses.minBy { it.ago } }
            .sortedWith(compareBy({ it.first.second.ordinal }, { it.second.ago }))
        val (trusted, latest) = context.splitTrusted(all) { it.first.first }
        val evidence = observed + all.map { (key, access) ->
            val (pkg, sensor) = key
            val isTrusted = trusted.any { it.first == key }
            Evidence(
                sensor.label,
                "${packages.label(pkg)} ($pkg)",
                source,
                note = withTrustNote(
                    "recorded ${describe(access.ago)}; ${describeState(access.uidState)}",
                    isTrusted,
                ),
                packageName = pkg,
                trust = trustOf(counted = true, trusted = isTrusted),
            )
        }
        if (latest.isEmpty()) {
            return noConfirmedAccess(
                onlyTrusted(
                    "have camera, microphone or location access records classified as background in the last ${WINDOW.inWholeDays} days",
                    trusted.map { packages.label(it.first.first) },
                ),
                evidence,
            )
        }
        val labels = latest.map { it.first.first }.distinct().associateWith(packages::label)
        val occurrences = labels.values.groupingBy { it }.eachCount()
        val names = labels.map { (pkg, label) -> if (occurrences[label] == 1) label else "$label ($pkg)" }
        val sensors = latest.map { it.first.second }.distinct().sortedBy { it.ordinal }
        return Outcome.fail(
            "AppOps recorded background-classified ${sensors.joinToString(" and ") { it.label.lowercase() }} access for ${count(names.size, "app")}: " +
                names.joinNames(),
            evidence,
            escalation = Severity.WARNING.takeIf { sensors.any { it != Sensor.LOCATION } },
        )
    }

    internal enum class Sensor(val label: String, val noun: String) {
        CAMERA("Camera", "the camera"),
        MICROPHONE("Microphone", "the microphone"),
        LOCATION("Location", "location"),
    }

    internal companion object {
        const val SERVICE = "appops"
        val WINDOW = 7.days

        val SENSORS = mapOf(
            "CAMERA" to Sensor.CAMERA,
            "RECORD_AUDIO" to Sensor.MICROPHONE,
            "FINE_LOCATION" to Sensor.LOCATION,
            "COARSE_LOCATION" to Sensor.LOCATION,
        )

        /**
         * Uid states in which the user sees the app: on screen, or running a foreground service with
         * its notification (and, from Android 12, the camera or microphone indicator). Other states need an explicit classification.
         */
        val FOREGROUND = setOf("pers", "top", "fgsvcl", "fgsvc", "fg")
        val BACKGROUND = setOf("bg", "cch")

        val STATE_NAMES = mapOf(
            "bg" to "background",
            "cch" to "cached (background-classified)",
            "gone" to "nonexistent (unclassified)",
        )

        fun describeState(state: String): String = "recorded UID state: " +
            (STATE_NAMES[state] ?: "${state} (unclassified)")

        fun describe(ago: Duration): String = when {
            ago < 1.minutes -> "just now"
            ago < 1.hours -> "${ago.inWholeMinutes} min ago"
            ago < 1.days -> "${ago.inWholeHours} h ago"
            ago < 2.days -> "yesterday"
            else -> "${ago.inWholeDays} days ago"
        }
    }
}
