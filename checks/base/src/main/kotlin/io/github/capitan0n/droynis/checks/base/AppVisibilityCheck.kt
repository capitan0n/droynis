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
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

class AppVisibilityCheck(
    private val permissions: PermissionProbe,
    private val packages: PackageInventory,
    private val broadQuery: (String) -> Reading<Boolean>,
) : Check {
    override val spec = CheckSpec(
        id = "APPS-4027",
        category = Category.PRIVACY,
        title = "Apps requesting broad visibility of installed apps",
        severity = Severity.INFO,
        explanation = "An installed app list can reveal your interests. Droynis checks for QUERY_ALL_PACKAGES and " +
            "broad launcher queries in user apps' base APKs. These queries can match many apps with a launcher icon. " +
            "The list shows declarations only. Apps targeting Android 10 or earlier can have broad visibility by default. " +
            "Droynis itself uses QUERY_ALL_PACKAGES to audit other apps and is excluded.",
        remediation = Remediation("Review whether each app needs to discover other apps. Launchers and security tools often do."),
        minSdk = 30,
        timeout = 30.seconds,
        failsWhen = "never (lists QUERY_ALL_PACKAGES and broad MAIN queries in user apps)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val installed = packages.installedApps()
        val declared = permissions.requesters(setOf(QUERY_ALL))
        if (installed !is Reading.Value || declared !is Reading.Value) {
            return Outcome.unknown("Could not check app visibility declarations", listOf(
                installed.toEvidence("Installed apps") { it.size.toString() },
                declared.toEvidence("Apps requesting QUERY_ALL_PACKAGES") { it.size.toString() },
            ))
        }

        val rows = mutableListOf<Evidence>()
        val unreadable = mutableListOf<Evidence>()
        for (app in installed.value.sortedWith(compareBy({ it.isSystem }, { it.packageName }))) {
            currentCoroutineContext().ensureActive()
            val name = app.packageName
            val note = if (app.isSystem) "System app" else "User app"
            // The permission already covers the narrower query. Skip parsing those APKs.
            if (QUERY_ALL in declared.value[name].orEmpty()) {
                rows += Evidence("QUERY_ALL_PACKAGES", packages.label(name), declared.source, note = note, packageName = name)
                continue
            }
            if (app.isSystem) continue
            val query = broadQuery(name)
            if (query !is Reading.Value) {
                unreadable += Evidence("Manifest unavailable", name, query.source, packageName = name)
            } else if (query.value) {
                rows += Evidence("Broad MAIN query", packages.label(name), query.source,
                    note = "$note. May discover many launchable apps", packageName = name)
            }
        }
        val count = Evidence("Apps with broad declarations", rows.size.toString(), installed.source)
        if (unreadable.isNotEmpty()) {
            return Outcome.unknown(
                "Found ${rows.size} apps with broad declarations. Unreadable manifests: ${unreadable.size}",
                listOf(count) + rows + unreadable,
            )
        }
        return Outcome.pass("Apps declaring broad visibility in this profile: ${rows.size}", listOf(count) + rows)
    }

    private companion object {
        const val QUERY_ALL = "android.permission.QUERY_ALL_PACKAGES"
    }
}
