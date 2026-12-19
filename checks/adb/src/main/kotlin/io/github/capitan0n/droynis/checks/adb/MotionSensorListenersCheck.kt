package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import kotlin.time.Duration.Companion.milliseconds

class MotionSensorListenersCheck(private val dumpsys: Dumpsys, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4116",
        category = Category.PRIVACY,
        title = "Apps registered for motion sensors",
        severity = Severity.INFO,
        explanation = "Shows installed apps in this profile with an accelerometer, gyroscope or rotation sensor " +
            "registration at scan time. An active registration can be normal for games or motion tracking. " +
            "The snapshot reports registrations and omits sensor readings and registration history.",
        remediation = Remediation(
            "Review unexpected apps. On GrapheneOS, an app's Sensors permission controls motion sensor access.",
        ),
        requires = setOf(Grant.DUMP),
        timeout = 1_500.milliseconds,
        failsWhen = "never (lists current motion sensor registrations in this profile)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val profile = context.appUid?.div(PER_USER_RANGE) ?: return Outcome.unknown("Could not identify this profile")
        val read = dumpsys.dump("sensorservice")
        return read.evaluate("Motion sensor registrations", emptyList()) { dump ->
            val clients = MotionSensorDump.parse(dump)
                ?: return@evaluate Outcome.unknown("Could not read the active sensor registrations")
            val local = clients.filter { it.uid / PER_USER_RANGE == profile }
            val registrations = mutableMapOf<String, MutableSet<String>>()
            var unresolved = false
            if (local.isNotEmpty()) {
                val inventory = (packages.installedApps() as? Reading.Value)?.value
                    ?: return@evaluate Outcome.unknown("Could not identify installed apps in this profile")
                val byUid = inventory.groupBy { it.uid }
                for (client in local) {
                    if (client.owner == context.appPackage && client.uid == context.appUid) continue
                    val uidApps = byUid[client.uid].orEmpty()
                    val app = uidApps.firstOrNull { it.packageName == client.owner } ?: uidApps.singleOrNull()
                    if (app != null) {
                        registrations.getOrPut(app.packageName) { sortedSetOf() }.addAll(client.sensors)
                    } else if (client.uid % PER_USER_RANGE >= FIRST_APP_ID) {
                        unresolved = true
                    }
                }
            }
            val evidence = registrations.toSortedMap().map { (pkg, sensors) ->
                Evidence("Registered app", packages.label(pkg), read.source,
                    note = sensors.joinToString(), packageName = pkg)
            }
            if (unresolved) return@evaluate Outcome.unknown("Could not identify every app registered for motion sensors", evidence)
            val count = Evidence("Apps with current registrations", registrations.size.toString(), read.source)
            Outcome.pass("Apps registered for motion sensors in this profile: ${registrations.size}", listOf(count) + evidence)
        }
    }

    private companion object {
        const val PER_USER_RANGE = 100_000
        const val FIRST_APP_ID = 10_000
    }
}
