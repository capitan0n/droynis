package io.github.capitan0n.droynis.history

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import org.json.JSONArray
import org.json.JSONObject

private val FILE_DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmmss", Locale.ROOT)

internal fun ReportBaseline.exportFileName(): String {
    val safeName = name.replace(Regex("[^\\p{L}\\p{N}]+"), "-").trim('-').take(50).ifBlank { "scan" }
    val date = Instant.ofEpochMilli(snapshot.scan.takenAt).atZone(ZoneId.systemDefault()).format(FILE_DATE)
    return "droynis-$safeName-$date.json"
}

/** Export the original redacted report. Pre-existing baselines only have a comparison snapshot. */
internal fun ReportBaseline.exportJson(): String {
    reportJson?.let { return it }
    val snapshot = snapshot
    return JSONObject()
        .put("schema", "droynis-scan-snapshot")
        .put("schemaVersion", 1)
        .put("name", name)
        .put("appVersion", snapshot.appVersion)
        .put("startedAt", Instant.ofEpochMilli(snapshot.scan.takenAt).toString())
        .put("sdkInt", snapshot.sdkInt)
        .put("tier", snapshot.tier.name)
        .put("grants", JSONArray(snapshot.grants.map { it.name }.sorted()))
        .put("score", snapshot.scan.score ?: JSONObject.NULL)
        .put("findings", JSONArray(snapshot.scan.checks.map { (id, result) ->
            JSONObject()
                .put("id", id)
                .put("status", result.status.name)
                .put("severity", result.severity.name)
                .put("muted", id in snapshot.muted)
        }))
        .toString(2) + "\n"
}
