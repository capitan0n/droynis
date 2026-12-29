package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.count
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
import kotlin.time.Duration.Companion.seconds

class DoNotDisturbAccessCheck(
    private val dumpsys: Dumpsys,
    private val packages: PackageInventory,
) : Check {
    override val spec = CheckSpec(
        id = "APPS-4114",
        category = Category.APPS,
        title = "Do Not Disturb access",
        severity = Severity.INFO,
        minSdk = 29,
        requires = setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS),
        timeout = 15.seconds,
        explanation = "Apps with Do Not Disturb access can affect which notifications make a sound or interrupt you. " +
            "On Android 15 and later, recent apps generally do this through their own Do Not Disturb rules. " +
            "This lists direct grants for the current profile. Android can also give access through notification listeners or system privileges.",
        remediation = Remediation(
            text = "Open Settings › Apps › Special app access › Do Not Disturb access and review the apps listed there.",
            settingsActions = listOf(SettingsActions.DO_NOT_DISTURB_ACCESS, SettingsActions.APPS),
        ),
        failsWhen = "never (lists direct Do Not Disturb grants for the current profile)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val userId = context.appUid?.div(100_000)
            ?: return Outcome.unknown("Could not identify the scanned profile")
        // Android 17 can move Zen policy out of NotificationManager. Prefer the smaller
        // service there, but keep the older path for builds that still expose policy there.
        val attempts = mutableListOf<Evidence>()
        if (context.sdkInt >= 37) {
            readGrants(dumpsys.dump("contextual_mode"), userId, true, attempts)?.let { return it }
        }
        readGrants(dumpsys.dump("notification", "--zen"), userId, false, attempts)?.let { return it }
        return Outcome.unknown("Could not verify Do Not Disturb access. Review access in Settings.", attempts)
    }

    private fun readGrants(
        dump: Reading<String>,
        userId: Int,
        contextual: Boolean,
        attempts: MutableList<Evidence>,
    ): Outcome? {
        if (dump !is Reading.Value) {
            attempts.add(dump.toEvidence("Do Not Disturb access"))
            return null
        }
        val granted = directGrants(dump.value, userId, contextual)
        if (granted == null) {
            val reason = if (dump.value.lineSequence().none { it.trim() == "Condition providers:" })
                "condition provider section missing" else "unrecognized or incomplete profile grant list"
            attempts.add(Evidence("Do Not Disturb access", null, dump.source, note = reason))
            return null
        }
        val evidence = listOf(Evidence("Apps with direct grants", granted.size.toString(), dump.source)) +
            granted.sorted().map { packageName ->
                val label = packages.label(packageName)
                Evidence("Direct grant", "$label ($packageName)", dump.source, packageName = packageName)
            }
        val summary = if (granted.isEmpty()) "No direct Do Not Disturb grants in this profile"
            else "Direct Do Not Disturb access: ${count(granted.size, "app")}"
        return Outcome.pass(summary, evidence)
    }

    private companion object {
        val APPROVED_UIDS = Regex("""Approved uids for user [0-9]+: (?:none|\[[0-9, ]*])""")
        val APPROVAL = Regex("(?:(\\S+) )?\\(user: (\\d+) isPrimary: (true|false)(?: isUserChanged: (?:true|false))?\\)")
        val PACKAGE = Regex("[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)*")
        val ENABLED_PROVIDERS = Regex("All condition providers \\(\\d+\\) enabled for current profiles:")

        fun directGrants(text: String, userId: Int, contextual: Boolean): Set<String>? {
            val lines = text.lineSequence().filter { it.isNotBlank() }.toList()
            val header = lines.firstOrNull()?.trim()
            // The contextual service has no notification banner. In both formats require
            // the complete condition-provider block, including a primary row for this user.
            if (!contextual && header != "Current Notification Manager state (filtered to zen):" &&
                header != "Current Notification Manager state:") return null
            if (lines.any { "DUMP TIMEOUT" in it }) return null
            val start = lines.indices.singleOrNull { lines[it].trim() == "Condition providers:" } ?: return null
            if (lines.getOrNull(start + 1)?.trim() != "Allowed condition providers:") return null

            // Android marks direct policy grants as primary and grants inherited from services as secondary.
            val granted = linkedSetOf<String>()
            var sawProfile = false
            for (raw in lines.subList(start + 2, lines.size)) {
                val line = raw.trim()
                if (line == "Has user set:" || ENABLED_PROVIDERS.matches(line)) {
                    return granted.takeIf { sawProfile }
                }
                // Newer ManagedServices includes a UID summary after the approval rows.
                if (APPROVED_UIDS.matches(line)) continue
                val row = APPROVAL.matchEntire(line) ?: return null
                val (names, user, primary) = row.destructured
                val rowUser = user.toIntOrNull() ?: return null
                if (rowUser != userId || primary == "false") continue
                sawProfile = true
                if (names.isEmpty()) continue
                val entries = names.split(':')
                if (entries.any { !PACKAGE.matches(it) }) return null
                granted.addAll(entries)
            }
            return null
        }
    }
}
