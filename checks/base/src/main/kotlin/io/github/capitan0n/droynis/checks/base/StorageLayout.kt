package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Status

/** A complete mapper inventory plus independent evidence about the live /data mount. */
data class StorageLayout(
    val mappingCount: Int,
    val verityActive: Boolean,
    val data: DataMount,
    val fstab: DataConfig,
) {
    enum class DataMount(val label: String) {
        DEFAULT_KEY("dm-default-key on /data"),
        DIRECT("Direct userdata block device"),
        OTHER("Other mapping"),
        UNKNOWN("Could not identify the /data device"),
    }

    enum class DataConfig(val label: String) {
        FILE_ONLY("File encryption specified without metadata flags"),
        METADATA("Metadata encryption settings present"),
        UNKNOWN("No conclusive /data entry"),
    }
}

/** Reuse the property result for all non-root scans and for explicit or unrecognized values. */
internal fun Outcome.withStorageFallback(
    context: ScanContext,
    probe: () -> Reading<StorageLayout>?,
    metadata: Boolean,
): Outcome {
    if (status != Status.UNKNOWN || !context.capabilities.has(Grant.ROOT) || evidence.any { it.value != null }) return this
    val read = probe() ?: return this
    if (read.source.grant != Grant.ROOT) return this
    if (read !is Reading.Value) {
        val missing = Evidence("Device mapper", null, read.source, note = "Root read unavailable or incomplete")
        return Outcome.unknown("Could not verify the active device mappings", evidence + missing)
    }
    val layout = read.value
    val inventory = Evidence("Device-mapper count", layout.mappingCount.toString(), read.source)
    if (!metadata) {
        val message = if (layout.verityActive) {
            "Active dm-verity detected. Enforcement mode is unknown"
        } else {
            "No active dm-verity mapping detected"
        }
        val state = Evidence("Active verity target", if (layout.verityActive) "Detected" else "None detected", read.source)
        return Outcome.pass(message, evidence + inventory + state)
    }
    val details = evidence + listOf(
        inventory,
        Evidence("/data mount", layout.data.label, read.source),
        Evidence("/data configuration", layout.fstab.label, read.source),
    )
    return when {
        layout.data == StorageLayout.DataMount.DEFAULT_KEY ->
            Outcome.pass("Android metadata encryption detected on /data (dm-default-key)", details)
        layout.data == StorageLayout.DataMount.DIRECT && layout.fstab == StorageLayout.DataConfig.FILE_ONLY ->
            Outcome.pass("Standard Android metadata encryption was not detected on /data", details)
        layout.data == StorageLayout.DataMount.DIRECT && layout.fstab == StorageLayout.DataConfig.METADATA ->
            Outcome.unknown("Metadata encryption settings disagree with the direct /data mount", details)
        else -> Outcome.unknown("Could not establish metadata encryption on /data", details)
    }
}
