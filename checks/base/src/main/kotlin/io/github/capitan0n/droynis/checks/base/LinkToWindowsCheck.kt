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

class LinkToWindowsCheck(private val packages: PackageInventory, private val settings: SystemSettings) : Check {
    override val spec = CheckSpec(
        id = "APPS-4030",
        category = Category.PRIVACY,
        title = "Link to Windows app and notification access",
        severity = Severity.INFO,
        explanation = "Link to Windows can share phone notifications and other data with a PC when configured. " +
            "This check lists known Link to Windows packages in this profile, whether they are enabled, " +
            "and whether they are listed under Notification access. PC pairing and activity are separate.",
        remediation = Remediation(
            "Open Link to Windows or search for it in Settings to review linked PCs and sharing options.",
            settingsActions = listOf(SettingsActions.NOTIFICATION_ACCESS),
        ),
        failsWhen = "never (reports known Link to Windows packages and their notification access)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val installed = packages.installedApps()
        return installed.evaluate("Installed apps", emptyList()) { inventory ->
            val linkedApps = inventory.filter { it.packageName in LINK_PACKAGES }.sortedBy { it.packageName }
            if (linkedApps.isEmpty()) {
                return@evaluate Outcome.pass(
                    "No known Link to Windows package found in this profile",
                    listOf(Evidence("Known Link to Windows packages", "0", installed.source)),
                )
            }
            val access = settings.secure(NotificationAccessCheck.ENABLED_NOTIFICATION_LISTENERS)
            val listeners = (access as? Reading.Value)?.let { NotificationAccessCheck.listenerPackages(it.value).toSet() }
            val rows = linkedApps.flatMap { app ->
                val state = if (app.isEnabled) "Enabled" else "Disabled"
                val grant = listeners?.let { if (app.packageName in it) "Listed" else "Not listed" }
                listOf(
                    Evidence("Installed package", packages.label(app.packageName), installed.source,
                        note = state, packageName = app.packageName),
                    Evidence("Notification access", grant, access.source,
                        note = "Could not read the listener list".takeIf { grant == null }, packageName = app.packageName),
                )
            }
            Outcome.pass("Link to Windows packages found: ${linkedApps.size} (${linkedApps.count { it.isEnabled }} enabled)", rows)
        }
    }

    private companion object {
        val LINK_PACKAGES = setOf(
            "com.microsoft.appmanager", // Microsoft Link to Windows
            "com.samsung.android.mdx", // Samsung's built-in Link to Windows service
        )
    }
}
