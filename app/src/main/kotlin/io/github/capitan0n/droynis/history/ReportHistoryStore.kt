package io.github.capitan0n.droynis.history

import android.content.Context
import android.util.AtomicFile
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Tier
import io.github.capitan0n.droynis.schedule.ScanSnapshot
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** Foreground and scheduled scans share the same archive transactions. Call on the IO dispatcher. */
internal class ReportHistoryStore private constructor(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "report-history.json"))

    private fun load(): ReportHistory {
        val content = try {
            file.readFully().decodeToString()
        } catch (e: FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            return ReportHistory()
        }
        try {
            val root = JSONObject(content)
            if (root.getInt("version") != VERSION) throw IOException("Unsupported report history version")
            val rememberPrevious = root.getBoolean("rememberPrevious")
            val baselines = root.getJSONArray("baselines")
            if (baselines.length() > ReportHistory.MAX_BASELINES) throw IOException("Too many baselines")
            return ReportHistory(
                rememberPrevious = rememberPrevious,
                latest = if (rememberPrevious) root.optJSONObject("latest")?.toSnapshot() else null,
                archiveScheduled = root.optBoolean("archiveScheduled"),
                baselines = List(baselines.length()) { index ->
                    val record = baselines.getJSONObject(index)
                    ReportBaseline(
                        id = record.getString("id"),
                        name = record.getString("name"),
                        snapshot = record.getJSONObject("scan").toSnapshot(),
                        reportJson = if (record.isNull("reportJson")) null else record.getString("reportJson"),
                    )
                },
            )
        } catch (e: JSONException) {
            throw IOException("Invalid report history", e)
        } catch (e: IllegalArgumentException) {
            throw IOException("Invalid scan metadata", e)
        }
    }

    private fun save(history: ReportHistory) {
        val root = JSONObject()
            .put("version", VERSION)
            .put("rememberPrevious", history.rememberPrevious)
            .put("archiveScheduled", history.archiveScheduled)
            .put("latest", history.latest?.toJson() ?: JSONObject.NULL)
            .put("baselines", JSONArray(history.baselines.map {
                JSONObject().put("id", it.id).put("name", it.name).put("scan", it.snapshot.toJson())
                    .put("reportJson", it.reportJson)
            }))
        val bytes = root.toString().encodeToByteArray()
        val out = file.startWrite()
        try {
            out.write(bytes)
            file.finishWrite(out)
        } catch (e: IOException) {
            file.failWrite(out)
            throw e
        }
    }

    private fun ReportSnapshot.toJson() = JSONObject()
        .put("results", scan.encode())
        .put("appVersion", appVersion)
        .put("sdkInt", sdkInt)
        .put("tier", tier.name)
        .put("grants", JSONArray(grants.map { it.name }))
        .put("muted", JSONArray(muted.toList()))

    private fun JSONObject.toSnapshot() = ReportSnapshot(
        scan = ScanSnapshot.decode(getString("results")) ?: throw IOException("Invalid scan results"),
        appVersion = getString("appVersion"),
        sdkInt = getInt("sdkInt"),
        tier = Tier.valueOf(getString("tier")),
        grants = getJSONArray("grants").strings().mapTo(mutableSetOf(), Grant::valueOf),
        muted = getJSONArray("muted").strings().mapTo(mutableSetOf(), CheckSpec::currentId),
    )

    private fun JSONArray.strings() = List(length(), ::getString)

    companion object {
        private const val VERSION = 1
        private val lock = Mutex()
        private val updates = MutableStateFlow<ReportHistory?>(null)
        val history = updates.asStateFlow()

        suspend fun update(context: Context, change: (ReportHistory) -> ReportHistory) {
            lock.withLock {
                val store = ReportHistoryStore(context.applicationContext)
                val before = updates.value ?: store.load()
                val after = change(before)
                if (before != after) {
                    currentCoroutineContext().ensureActive()
                    store.save(after)
                }
                updates.value = after
            }
        }
    }
}
