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
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

/** An inventory of installed packages with the same visible label, including system components. */
class SharedAppNamesCheck(private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        id = "APPS-4025",
        category = Category.APPS,
        title = "Apps sharing a name",
        severity = Severity.INFO,
        explanation = "Different apps can use the same name in Android's app list. This check compares " +
            "installed app names in the current profile, including system components without a launcher icon " +
            "and disabled apps. A shared name is common and does not change the score.",
        remediation = Remediation(
            "Compare the package names and installers. Use the button next to an app to open its App info.",
        ),
        // Each installed app's label may need to be loaded from its resources.
        timeout = 30.seconds,
        failsWhen = "never (lists groups of installed apps that share a visible name)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val inventory = packages.installedApps()
        if (inventory !is Reading.Value) {
            return Outcome.unknown("Could not read the installed apps", listOf(inventory.toEvidence("Installed apps")))
        }

        val byName = mutableMapOf<String, MutableList<NamedApp>>()
        for (app in inventory.value) {
            val label = packages.installedLabel(app.packageName)
            if (label == app.packageName) continue // PackageManager uses the package name as a fallback.
            val name = SystemNameAppsCheck.normalize(label)
            if (name.isBlank()) continue
            byName.getOrPut(name) { mutableListOf() }.add(NamedApp(app, label))
        }
        val groups = byName.entries.filter { it.value.size > 1 }
            .sortedWith(compareBy({ it.value.all { named -> named.app.isSystem } }, { it.key }))
        val inspected = Evidence("Installed apps inspected", inventory.value.size.toString(), inventory.source)
        if (groups.isEmpty()) return Outcome.pass("No installed apps share a name", listOf(inspected))

        val evidence = buildList {
            add(inspected)
            for ((_, members) in groups) {
                val ordered = members.sortedWith(compareBy({ !it.app.isSystem }, { it.app.packageName }))
                val name = ordered.first().label.trim()
                for ((app, label) in ordered) {
                    val origin = when {
                        app.isSystem -> "System app"
                        app.installer != null -> "Installed by ${app.installer}"
                        else -> "Installer unknown"
                    }
                    add(
                        Evidence(
                            label = "Shared name · $name",
                            value = "$label (${app.packageName})",
                            source = inventory.source,
                            note = if (app.isEnabled) origin else "$origin · Disabled",
                            packageName = app.packageName,
                        ),
                    )
                }
            }
        }
        val apps = count(groups.sumOf { it.value.size }, "app")
        return Outcome.pass("$apps share names in ${count(groups.size, "group")}", evidence)
    }

    private data class NamedApp(val app: InstalledApp, val label: String)
}
