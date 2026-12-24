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
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.milliseconds

class MotionSensorListenersCheck(private val dumpsys: Dumpsys, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4116",
        category = Category.PRIVACY,
        title = "Apps registered for motion sensors",
        severity = Severity.INFO,
        explanation = "Shows installed apps in this profile with an accelerometer, gyroscope or related motion sensor " +
            "registration at scan time, including gravity and linear acceleration. An active registration can be normal for games or motion tracking. " +
            "The snapshot reports registrations, not sensor readings or history. Shared UIDs are listed without guessing which app registered.",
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
        return read.evaluate("Motion sensor registrations",
            if (read is Reading.Value) emptyList() else listOf(read.toEvidence("Sensor service"))) { dump ->
            val clients = when (val parsed = MotionSensorDump.parseDetailed(dump)) {
                is MotionSensorDump.Result.Parsed -> parsed.clients
                is MotionSensorDump.Result.Failed -> return@evaluate Outcome.unknown(
                    "Could not read the active sensor registrations",
                    listOf(Evidence("Sensor service", null, read.source, note = parsed.reason)),
                )
            }
            val local = clients.filter { it.uid / PER_USER_RANGE == profile }
            // Low system UIDs may belong to services rather than any installed app. Keep them
            // separate even if package inventory has system apps sharing that UID.
            val (system, appClients) = local.partition { it.uid % PER_USER_RANGE < FIRST_APP_ID }
            val registrations = mutableMapOf<String, MutableSet<String>>()
            val registeredUids = mutableMapOf<String, Int>()
            val shared = mutableMapOf<Int, MutableSet<String>>()
            val unresolved = mutableMapOf<Int, MutableSet<String>>()
            val inventory = if (appClients.isNotEmpty()) packages.installedApps() else null
            val byUid = (inventory as? Reading.Value)?.value.orEmpty().groupBy { it.uid }
            val candidatesByUid = appClients.map { it.uid }.distinct().associateWith { uid ->
                // The interface omits Droynis itself. Do not assign its UID to another app just
                // because the inventory deliberately omits our own package.
                (byUid[uid].orEmpty().map { it.packageName } +
                    listOfNotNull(context.appPackage.takeIf { uid == context.appUid })).distinct().sorted()
            }
            for (client in appClients) {
                val candidates = candidatesByUid.getValue(client.uid)
                // A qualified/obfuscated class can come from a library in another package. It
                // is not proof of package identity for a shared UID. Accept an exact package
                // name in that UID; otherwise identify only a genuinely unique visible UID.
                val match = candidates.firstOrNull { it == client.owner }
                    ?: candidates.singleOrNull().takeIf { inventory is Reading.Value }
                if (match != null) {
                    if (match != context.appPackage) {
                        registrations.getOrPut(match) { sortedSetOf() }.addAll(client.sensors)
                        registeredUids[match] = client.uid
                    }
                } else if (candidates.size > 1) {
                    shared.getOrPut(client.uid) { sortedSetOf() }.addAll(client.sensors)
                } else {
                    unresolved.getOrPut(client.uid) { sortedSetOf() }.addAll(client.sensors)
                }
            }
            val evidence = buildList {
                add(Evidence("Apps with identified current registrations", registrations.size.toString(), read.source,
                    note = if (shared.isNotEmpty() || unresolved.isNotEmpty()) "confirmed apps only; additional UIDs below" else null))
                if (inventory != null) add(inventory.toEvidence("Package UID inventory") { "${it.size} visible installed apps" })
                registrations.toSortedMap().forEach { (pkg, sensors) ->
                    add(Evidence("Registered app", packages.label(pkg), read.source, note = "${sensors.joinToString()}; UID ${registeredUids.getValue(pkg)}", packageName = pkg))
                }
                if (shared.isNotEmpty()) add(Evidence("Shared application UIDs with registrations", shared.size.toString(), read.source))
                shared.toSortedMap().forEach { (uid, sensors) ->
                    val candidates = candidatesByUid.getValue(uid).joinToString { pkg -> "${packages.label(pkg)} ($pkg)" }
                    add(Evidence("Shared UID $uid — possible apps", candidates, read.source,
                        note = "${sensors.joinToString()}; exact app not established"))
                }
                if (unresolved.isNotEmpty()) add(Evidence("Unidentified application UIDs with registrations", unresolved.size.toString(), read.source))
                unresolved.toSortedMap().forEach { (uid, sensors) ->
                    add(Evidence("Unidentified UID $uid", sensors.joinToString(), read.source,
                        note = "No unambiguous installed package in this profile"))
                }
                if (system.isNotEmpty()) {
                    add(Evidence("System motion registrations", system.size.toString(), read.source,
                        note = "system connections; not attributed to an application"))
                    system.groupBy { it.uid }.toSortedMap().forEach { (uid, connections) ->
                        add(Evidence("System UID $uid", connections.flatMap { it.sensors }.toSortedSet().joinToString(), read.source,
                            note = "${connections.size} connection(s)"))
                    }
                }
            }
            if (shared.isNotEmpty() || unresolved.isNotEmpty()) {
                return@evaluate Outcome.unknown("${registrations.size} apps identified; ${shared.size} shared and " +
                    "${unresolved.size} unidentified application UIDs with registrations", evidence)
            }
            Outcome.pass("Apps registered for motion sensors in this profile: ${registrations.size}", evidence)
        }
    }

    private companion object {
        const val PER_USER_RANGE = 100_000
        const val FIRST_APP_ID = 10_000
    }
}
