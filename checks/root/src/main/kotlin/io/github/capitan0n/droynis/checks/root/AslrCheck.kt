package io.github.capitan0n.droynis.checks.root

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

class AslrCheck(private val root: RootShellProbe) : Check {
    override val spec = CheckSpec(
        id = "INTG-1304",
        category = Category.DEVICE_INTEGRITY,
        title = "Memory address randomization (ASLR)",
        severity = Severity.NOTICE,
        explanation = "ASLR makes process memory addresses less predictable, making some memory-corruption attacks harder. " +
            "This reads the kernel's system-wide setting: 0 disables it, 1 enables partial randomization, and 2 also randomizes the heap. " +
            "It does not measure randomization strength or prove that every process uses ASLR.",
        remediation = Remediation("Review custom kernel settings and root modules that change memory randomization. " +
            "Use firmware and a kernel that keep full ASLR enabled; removing a setting-changing module may require a reboot."),
        requires = setOf(Grant.ROOT),
        timeout = 15.seconds,
        failsWhen = "system-wide ASLR is partial (notice) or disabled (warning)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val reading = root.aslr()
        val evidence = listOf(reading.toEvidence("kernel.randomize_va_space"))
        return reading.evaluate("The system-wide ASLR setting", evidence) { raw ->
            when (raw.trim()) {
                "0" -> Outcome.fail("System-wide ASLR is disabled", evidence, escalation = Severity.WARNING)
                "1" -> Outcome.fail("System-wide ASLR is partial: heap randomization is not enabled by this setting", evidence)
                "2" -> Outcome.pass("The kernel is configured for full process address randomization", evidence)
                else -> Outcome.unknown("The kernel returned an unrecognized ASLR setting", evidence)
            }
        }
    }
}
