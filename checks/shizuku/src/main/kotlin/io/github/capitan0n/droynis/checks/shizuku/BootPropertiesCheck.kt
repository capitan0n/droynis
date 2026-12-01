package io.github.capitan0n.droynis.checks.shizuku

import io.github.capitan0n.droynis.checks.base.AttestationProbe
import io.github.capitan0n.droynis.checks.base.SecurityLevel
import io.github.capitan0n.droynis.checks.base.SystemProperties
import io.github.capitan0n.droynis.checks.base.VerifiedBootState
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
import io.github.capitan0n.droynis.core.Source
import kotlin.time.Duration.Companion.seconds

/** Compares properties with kernel boot parameters or the boot state reported by Android Keystore. */
class BootPropertiesCheck(
    private val shell: PrivilegedShell,
    private val properties: SystemProperties,
    private val attestation: AttestationProbe,
) : Check {

    override val spec = CheckSpec(
        id = "INTG-1202",
        category = Category.DEVICE_INTEGRITY,
        title = "Spoofed boot properties",
        severity = Severity.WARNING,
        explanation = "Android exposes bootloader lock and verified boot in ro.boot.* properties. " +
            "Droynis compares those properties and Samsung's Knox warranty bit with the kernel command line. " +
            "When the kernel cannot provide a comparison, Android Keystore can report bootloader lock and verified boot.",
        remediation = Remediation(
            text = "Review the two values shown for each disagreement. If you have a module that changes " +
                "boot properties, disable it and scan again.",
        ),
        requires = setOf(Grant.SHIZUKU),
        timeout = 20.seconds,
        failsWhen = "a boot property disagrees with the kernel command line or Android Keystore",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val cmdline = shell.kernelCmdline()
        val props = properties.all()
        val reads = listOf(
            Evidence("Kernel command line", (cmdline as? Reading.Value)?.let { "read" }, cmdline.source, note = readNote(cmdline)),
            Evidence("Boot properties (getprop)", (props as? Reading.Value)?.let { "read" }, props.source, note = readNote(props)),
        )
        if (props !is Reading.Value) return Outcome.unknown("Could not read the boot properties", reads)

        val kernel = (cmdline as? Reading.Value)?.let { KernelCmdline.parse(it.value) }.orEmpty()
        val compared = BOOT_KEYS.mapNotNull { key ->
            val fromKernel = kernel["$ANDROIDBOOT$key"]?.trim()?.takeIf { it.isNotEmpty() }
            val fromProps = props.value["$RO_BOOT$key"]?.trim()?.takeIf { it.isNotEmpty() }
            if (fromKernel != null && fromProps != null) Comparison(key, fromProps, fromKernel) else null
        }
        if (compared.isEmpty()) return compareKeystore(props.value, reads, cmdline)

        val evidence = compared.map { it.evidence(cmdline.source, "$ANDROIDBOOT${it.key}") }
        val mismatches = compared.filter { !it.agrees }
        return if (mismatches.isEmpty()) {
            Outcome.pass("Boot properties match the kernel command line", evidence)
        } else {
            Outcome.fail("Boot properties disagree with the kernel: " +
                mismatches.joinToString(", ") { "${it.label} shows ${it.value} but the kernel says ${it.reference}" }, evidence)
        }
    }

    private fun compareKeystore(
        props: Map<String, String>,
        reads: List<Evidence>,
        cmdline: Reading<String>,
    ): Outcome {
        val reading = attestation.attest()
        val reported = (reading as? Reading.Value)?.value
        val root = reported?.takeIf { it.securityLevel != SecurityLevel.SOFTWARE }?.rootOfTrust
        val evidence = reads + Evidence(
            "Android Keystore boot state",
            root?.let { "${if (it.deviceLocked) "locked" else "unlocked"}, ${it.verifiedBootState.label}" },
            reading.source,
            note = when {
                root != null -> "Local Keystore report; certificate chain not independently validated. Covers lock and verified boot."
                reported != null -> "No hardware boot-state record"
                else -> readNote(reading)
            },
        )
        if (root == null) {
            val summary = "Could not compare boot properties with the kernel or Android Keystore"
            return if (cmdline is Reading.Unsupported) Outcome.unsupported(summary, evidence)
            else Outcome.unknown(summary, evidence)
        }

        val bootColor = when (root.verifiedBootState) {
            VerifiedBootState.VERIFIED -> "green"
            VerifiedBootState.SELF_SIGNED -> "yellow"
            VerifiedBootState.UNVERIFIED -> "orange"
            VerifiedBootState.FAILED -> "red"
        }
        val expected = mapOf(
            "verifiedbootstate" to (bootColor to setOf("green", "yellow", "orange", "red")),
            "flash.locked" to ((if (root.deviceLocked) "1" else "0") to setOf("0", "1")),
            "vbmeta.device_state" to ((if (root.deviceLocked) "locked" else "unlocked") to setOf("locked", "unlocked")),
        )
        val compared = expected.mapNotNull { (key, reference) ->
            val value = props["$RO_BOOT$key"]?.trim()?.lowercase()
            value?.takeIf { it in reference.second }?.let { Comparison(key, it, reference.first) }
        }
        val checked = evidence + compared.map { it.evidence(reading.source, "Android Keystore") }
        val mismatches = compared.filter { !it.agrees }
        return when {
            mismatches.isNotEmpty() -> Outcome.fail(
                "Boot properties disagree with Android Keystore: " +
                    mismatches.joinToString(", ") { "${it.label} shows ${it.value} but Keystore reports ${it.reference}" },
                checked,
            )
            compared.any { it.key == "verifiedbootstate" } && compared.any { it.key != "verifiedbootstate" } ->
                Outcome.pass("Boot properties agree with Android Keystore on lock and verified boot", checked)
            else -> Outcome.unknown("Could not compare both bootloader lock and verified boot with Android Keystore", checked)
        }
    }

    private fun readNote(reading: Reading<*>): String? = when (reading) {
        is Reading.Value -> null
        is Reading.Unsupported -> "not supported: ${reading.reason}"
        is Reading.Unavailable -> "not readable: ${reading.reason}"
    }

    private data class Comparison(val key: String, val value: String, val reference: String) {
        val label: String get() = FRIENDLY[key] ?: key
        val agrees: Boolean get() = value.equals(reference, ignoreCase = true)

        fun evidence(source: Source, referenceLabel: String) = Evidence(
            label,
            "$RO_BOOT$key=$value, $referenceLabel=$reference",
            source,
            note = if (agrees) null else "sources disagree",
        )
    }

    companion object {
        private const val ANDROIDBOOT = "androidboot."
        private const val RO_BOOT = "ro.boot."

        /** The `ro.boot.<suffix>` / `androidboot.<suffix>` pairs worth comparing, by their shared suffix. */
        val BOOT_KEYS = listOf("verifiedbootstate", "flash.locked", "vbmeta.device_state", "warranty_bit")

        private val FRIENDLY = mapOf(
            "verifiedbootstate" to "Verified boot state",
            "flash.locked" to "Bootloader lock",
            "vbmeta.device_state" to "Device state",
            "warranty_bit" to "Knox warranty bit",
        )
    }
}

/** The kernel command line as a map of its `key=value` tokens (`proc(5)`). A token without `=` maps to "". */
object KernelCmdline {
    fun parse(text: String): Map<String, String> =
        text.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }.associate { token ->
            val eq = token.indexOf('=')
            if (eq < 0) token to "" else token.substring(0, eq) to token.substring(eq + 1)
        }
}
