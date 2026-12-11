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
import io.github.capitan0n.droynis.core.toEvidence

/** Reports portable volumes from StorageManager, which does not expose their encryption state. */
class RemovableStorageCheck(private val storage: StorageProbe) : Check {

    override val spec = CheckSpec(
        id = "INTG-1091",
        category = Category.DEVICE_INTEGRITY,
        title = "Portable storage mounted",
        severity = Severity.INFO,
        explanation = "This checks whether an SD card or USB drive is mounted as portable storage. " +
            "Anyone with physical access may be able to read a portable drive if its files are unencrypted. " +
            "Some phones offer portable SD card encryption. Android's storage API does not expose that state.",
        remediation = Remediation(
            text = "Review the SD card or USB drive in Settings › Storage. Use encrypted storage for private files.",
            settingsActions = listOf(SettingsActions.INTERNAL_STORAGE),
        ),
        failsWhen = "never (reports mounted portable storage and its unverified encryption state)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val volumes = storage.removableVolumes()
        val evidence = when (volumes) {
            is Reading.Value -> volumes.value.map { Evidence("Removable storage", it.description, volumes.source, note = stateNote(it)) }
                .ifEmpty { listOf(Evidence("Removable storage", "none", volumes.source)) }
            else -> listOf(volumes.toEvidence("Removable storage"))
        }
        return volumes.evaluate("The list of SD cards and USB drives", evidence) { all ->
            val mounted = all.filter { it.mounted }
            when {
                mounted.isNotEmpty() -> Outcome.pass(
                    "Portable storage mounted: ${mounted.map { it.description }.joinNames()}. Encryption unverified.",
                    evidence,
                )
                all.isEmpty() -> Outcome.pass("No SD card or USB drive is in use as portable storage", evidence)
                else -> Outcome.pass("No portable SD card or USB drive is mounted", evidence)
            }
        }
    }

    private fun stateNote(volume: RemovableVolume): String = when (volume.state) {
        RemovableVolume.MOUNTED -> "mounted; encryption unverified"
        RemovableVolume.MOUNTED_READ_ONLY -> "mounted read-only; encryption unverified"
        else -> "not mounted (${volume.state})"
    }
}
