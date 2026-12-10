package io.github.capitan0n.droynis.checks.shizuku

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
import kotlin.time.Duration.Companion.seconds

class CompanionAssociationsCheck(
    private val associations: () -> Reading<Set<String>>,
    private val packages: PackageInventory,
) : Check {
    override val spec = CheckSpec(
        id = "APPS-4203",
        category = Category.APPS,
        title = "Apps with companion-device associations",
        severity = Severity.INFO,
        explanation = "Apps can be associated with watches, wearables and other devices through Android's " +
            "companion-device service. An association can support background access. This check lists " +
            "associated apps in this profile. Device names and addresses are omitted.",
        remediation = Remediation(
            "Review the listed apps and remove unused associations in the companion app or Connected devices settings.",
        ),
        minSdk = 35,
        requires = setOf(Grant.SHIZUKU),
        timeout = 20.seconds,
        failsWhen = "never (lists apps with companion-device associations in this profile)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = associations()
        val count = read.toEvidence("Apps with companion associations") { it.size.toString() }
        return read.evaluate("Companion associations", listOf(count)) { apps ->
            if (apps.isEmpty()) return@evaluate Outcome.pass("No companion-device associations in this profile", listOf(count))
            val evidence = apps.sorted().map { pkg ->
                Evidence("Associated app", "${packages.label(pkg)} ($pkg)", read.source, packageName = pkg)
            }
            Outcome.pass("Apps with companion-device associations: ${apps.size}", listOf(count) + evidence)
        }
    }
}
