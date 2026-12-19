package io.github.capitan0n.droynis.history

import io.github.capitan0n.droynis.BuildConfig
import io.github.capitan0n.droynis.ScanResult
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Tier
import io.github.capitan0n.droynis.report.DeviceFact
import io.github.capitan0n.droynis.report.JsonReport
import io.github.capitan0n.droynis.schedule.ScanChanges
import io.github.capitan0n.droynis.schedule.ScanSnapshot
import java.util.UUID

/** A completed full scan with the context needed to interpret changes in the results. */
data class ReportSnapshot(
    val scan: ScanSnapshot,
    val appVersion: String,
    val sdkInt: Int,
    val tier: Tier,
    val grants: Set<Grant>,
    val muted: Set<String>,
) {
    companion object {
        fun of(result: ScanResult, key: ByteArray) = ReportSnapshot(
            scan = ScanSnapshot.of(
                result.findings,
                result.index.score,
                result.context.startedAt.toInstant().toEpochMilli(), key,
            ),
            appVersion = BuildConfig.VERSION_NAME,
            sdkInt = result.context.sdkInt,
            tier = result.context.capabilities.tier,
            grants = result.context.capabilities.grants,
            muted = result.index.muted.toSet(),
        )
    }
}

data class ReportBaseline(
    val id: String,
    val name: String,
    val snapshot: ReportSnapshot,
    /** Older baselines contain a comparison snapshot only. */
    val reportJson: String? = null,
) {
    companion object {
        fun capture(name: String, result: ScanResult, facts: List<DeviceFact>, key: ByteArray) = ReportBaseline(
            id = UUID.randomUUID().toString(),
            name = name,
            snapshot = ReportSnapshot.of(result, key),
            reportJson = JsonReport.render(
                result.context, result.findings, result.index, facts, BuildConfig.VERSION_NAME, hidePersonal = true,
            ),
        )
    }
}

data class ReportHistory(
    val rememberPrevious: Boolean = false,
    val latest: ReportSnapshot? = null,
    val baselines: List<ReportBaseline> = emptyList(),
    val archiveScheduled: Boolean = false,
) {
    val hasFreeSlot: Boolean get() = baselines.size < MAX_BASELINES

    fun withScheduledBaseline(capture: () -> ReportBaseline): ReportHistory =
        if (archiveScheduled && hasFreeSlot) copy(baselines = baselines + capture()) else this

    companion object {
        const val MAX_BASELINES = 5
        const val MAX_NAME_LENGTH = 60
    }
}

data class ReportComparison(
    val newIssues: List<String>,
    val fixed: List<String>,
    val couldNotVerify: List<String>,
    val newlyChecked: List<String>,
    val removed: List<String>,
    val lessSevere: List<String>,
    val comparedCount: Int,
    val scoreCoverageChanged: Boolean,
    val addedApps: Map<String, Int>,
) {
    companion object {
        fun between(before: ReportSnapshot, current: ReportSnapshot): ReportComparison {
            val muted = before.muted + current.muted
            val changes = ScanChanges.between(before.scan, current.scan, muted)
            val previousChecks = before.scan.checks.filterKeys { it !in muted }
            val currentChecks = current.scan.checks.filterKeys { it !in muted }
            val previouslyVerified = previousChecks.filterValues { it.scored }
            val currentlyVerified = currentChecks.filterValues { it.scored }
            val compared = currentlyVerified.keys.intersect(previouslyVerified.keys)
            return ReportComparison(
                newIssues = changes.newIssues,
                addedApps = changes.addedApps,
                fixed = changes.fixed,
                couldNotVerify = changes.notRun,
                newlyChecked = currentlyVerified.keys.filter { it !in previouslyVerified },
                removed = previousChecks.keys.filter { it !in currentChecks },
                lessSevere = compared.filter { id ->
                    val old = previouslyVerified.getValue(id)
                    val now = currentlyVerified.getValue(id)
                    id !in changes.addedApps && old.status == now.status && now.status == Status.FAIL &&
                        now.severity < old.severity
                },
                comparedCount = compared.size,
                scoreCoverageChanged = before.tier != current.tier || before.grants != current.grants ||
                    before.muted != current.muted || previouslyVerified.keys != currentlyVerified.keys,
            )
        }
    }
}
