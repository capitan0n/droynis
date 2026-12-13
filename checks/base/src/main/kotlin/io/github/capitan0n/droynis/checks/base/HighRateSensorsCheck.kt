package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class HighRateSensorsCheck(private val permissions: PermissionProbe, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4028",
        category = Category.PRIVACY,
        title = "Apps requesting high-rate motion sensor access",
        severity = Severity.INFO,
        explanation = "Android 12 limits how often apps targeting Android 12 or later can sample motion and position " +
            "sensors such as the gyroscope and accelerometer. Apps can request higher rates without a prompt. " +
            "This list shows requests only. Apps can still read sensors at ordinary rates without this permission.",
        remediation = Remediation("Check whether each app needs precise motion data, for example for games or motion tracking."),
        minSdk = 31,
        timeout = 15.seconds,
        failsWhen = "never (lists requests for high sampling rates on motion and position sensors)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val permission = "android.permission.HIGH_SAMPLING_RATE_SENSORS"
        val read = permissions.requesters(setOf(permission))
        val total = read.toEvidence("Apps requesting high sampling rates") { it.size.toString() }
        return read.evaluate("Sensor permission declarations", listOf(total)) { requests ->
            val rows = requests.keys.sorted().map { name ->
                Evidence("High sampling rate", packages.label(name), read.source, note = permission, packageName = name)
            }
            Outcome.pass("Apps requesting high-rate sensor access in this profile: ${rows.size}", listOf(total) + rows)
        }
    }
}
