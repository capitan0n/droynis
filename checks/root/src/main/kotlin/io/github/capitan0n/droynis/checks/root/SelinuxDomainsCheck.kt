package io.github.capitan0n.droynis.checks.root

import io.github.capitan0n.droynis.checks.base.joinNames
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

/** A complete policy inventory, never a list of just the processes that happen to be running. */
data class PermissiveDomains(val mode: String, val rootDomain: String, val domains: List<String>) {
    companion object {
        private const val SYMBOL = "[A-Za-z_][A-Za-z0-9_.-]{0,254}"
        private val NAME = Regex(SYMBOL)
        private val CONTEXT = Regex("u:r:($SYMBOL):s0(?::[A-Za-z0-9_,.-]+)?")

        fun parse(raw: String): PermissiveDomains? {
            val lines = raw.trimEnd('\r', '\n').lines()
            if (lines.size !in 4..516 || lines[2] != "policy=complete" || lines.last() != "end") return null
            val mode = lines[0].removePrefix("mode=")
            if (lines[0] != "mode=$mode" || mode !in setOf("Enforcing", "Permissive")) return null
            val rootContext = lines[1].takeIf { it.startsWith("root_context=") }?.removePrefix("root_context=") ?: return null
            val rootDomain = CONTEXT.matchEntire(rootContext)?.groupValues?.get(1) ?: return null
            val domains = lines.drop(3).dropLast(1).map { line ->
                if (!line.startsWith("domain\t")) return null
                line.removePrefix("domain\t").takeIf(NAME::matches) ?: return null
            }
            if (domains.distinct().size != domains.size) return null
            return PermissiveDomains(mode, rootDomain, domains.sorted())
        }
    }
}

class SelinuxDomainsCheck(private val root: RootShellProbe) : Check {
    override val spec = CheckSpec(
        id = "INTG-1305",
        category = Category.DEVICE_INTEGRITY,
        title = "Permissive SELinux domains",
        severity = Severity.INFO,
        explanation = "SELinux can say Enforcing while individual process domains are permissive and bypass its restrictions. " +
            "This reads permissive declarations from the loaded policy, including domains with no running processes. " +
            "A recognized root manager's own root-shell domain is information only; other permissive domains need review. " +
            "Global SELinux enforcement has its own check, INTG-1201.",
        remediation = Remediation("Review modules or custom firmware that make app or system-service domains permissive. " +
            "Prefer targeted SELinux rules from a trusted maintainer. Do not change the root manager's own domain blindly."),
        requires = setOf(Grant.ROOT),
        timeout = 45.seconds,
        failsWhen = "a permissive domain is configured (info for a recognized root-shell domain; warning for other domains or global permissive mode)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val reading = root.permissiveDomains()
        return reading.evaluate("The live SELinux domain policy", listOf(reading.toEvidence("Policy inventory"))) { raw ->
            val snapshot = PermissiveDomains.parse(raw) ?: return@evaluate Outcome.unknown(
                "The SELinux domain inventory was incomplete or unrecognized", listOf(reading.toEvidence("Policy inventory")),
            )
            val manager = root.manager()
            val knownRootDomains = when ((manager as? Reading.Value)?.value) {
                RootManager.MAGISK -> setOf("magisk")
                RootManager.KERNELSU -> setOf("ksu", "su")
                else -> emptySet()
            }
            // Only the observed root-shell context can receive the root-manager exception.
            val expected = snapshot.rootDomain.takeIf { it in knownRootDomains }
            val additional = snapshot.domains.filter { it != expected }
            val evidence = listOf(
                Evidence("Global SELinux mode", snapshot.mode, reading.source, note = "global enforcement is checked by INTG-1201"),
                manager.toEvidence("Root manager") { it.label },
                Evidence("Root-shell domain", snapshot.rootDomain, reading.source),
                Evidence("Permissive domains", snapshot.domains.size.toString(), reading.source,
                    note = "loaded policy declarations; not a process scan or a complete policy-strength audit"),
            ) + snapshot.domains.map { domain ->
                Evidence("Permissive domain", domain, reading.source,
                    note = if (domain == expected) "recognized root manager's own root-shell domain; information only"
                    else "SELinux restrictions are not enforced for this domain; review its purpose")
            }
            when {
                snapshot.mode == "Permissive" -> Outcome.fail(
                    "SELinux is globally permissive; domain restrictions are not enforced (see INTG-1201)", evidence, Severity.WARNING,
                )
                additional.isNotEmpty() -> Outcome.fail(
                    "Permissive SELinux domains need review: ${additional.joinNames()}", evidence, Severity.WARNING,
                )
                snapshot.domains.isNotEmpty() -> Outcome.fail(
                    "Only the recognized root-shell domain is declared permissive: ${snapshot.rootDomain}", evidence,
                )
                else -> Outcome.pass("No permissive domains are declared in the loaded SELinux policy", evidence)
            }
        }
    }
}
