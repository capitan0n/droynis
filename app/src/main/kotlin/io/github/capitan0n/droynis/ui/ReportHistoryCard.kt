package io.github.capitan0n.droynis.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import io.github.capitan0n.droynis.R
import io.github.capitan0n.droynis.UiState
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.history.ReportBaseline
import io.github.capitan0n.droynis.history.ReportComparison
import io.github.capitan0n.droynis.history.ReportHistory
import io.github.capitan0n.droynis.history.ReportSnapshot
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

@Composable
internal fun ReportHistoryCard(state: UiState, catalog: List<CheckSpec>, actions: AppActions) {
    var comparingPrevious by rememberSaveable { mutableStateOf(false) }
    var comparingId by rememberSaveable { mutableStateOf<String?>(null) }
    var savingScan by rememberSaveable { mutableStateOf<Long?>(null) }
    var renamingId by rememberSaveable { mutableStateOf<String?>(null) }
    var deletingId by rememberSaveable { mutableStateOf<String?>(null) }
    var deletingAll by rememberSaveable { mutableStateOf(false) }
    val history = state.reportHistory
    val current = state.currentReportScan
    val canCompare = current != null && !state.scanning
    val previous = state.previousReportScan

    SectionCard(title = stringResource(R.string.report_history_title), icon = Icons.Rounded.History) {
        if (history == null) {
            HistoryDetail(stringResource(
                if (state.reportHistoryUnavailable) R.string.report_history_unavailable else R.string.report_history_loading,
            ))
            return@SectionCard
        }

        Row(
            modifier = Modifier.fillMaxWidth().toggleable(
                value = history.rememberPrevious,
                role = Role.Switch,
                onValueChange = actions::setRememberPreviousScan,
            ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.report_history_remember))
                HistoryDetail(stringResource(R.string.report_history_remember_body))
            }
            Switch(checked = history.rememberPrevious, onCheckedChange = null)
        }
        if (history.rememberPrevious) {
            Spacer(Modifier.height(6.dp))
            if (previous != null) {
                TextButton(onClick = { comparingPrevious = true }, enabled = canCompare) {
                    Text(stringResource(R.string.report_history_compare_previous))
                }
            } else {
                HistoryDetail(stringResource(R.string.report_history_wait_for_scan))
            }
        }

        HorizontalDivider(Modifier.padding(vertical = 12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                stringResource(R.string.report_history_baselines, history.baselines.size, ReportHistory.MAX_BASELINES),
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.titleSmall,
            )
            if (history.baselines.isNotEmpty()) {
                TextButton(onClick = { deletingAll = true }) {
                    Text(stringResource(R.string.report_history_delete_all))
                }
            }
        }
        HistoryDetail(stringResource(R.string.report_history_private))
        Spacer(Modifier.height(6.dp))
        OutlinedButton(
            onClick = { savingScan = current?.scan?.takenAt },
            enabled = canCompare,
        ) {
            Text(stringResource(R.string.report_history_save))
        }
        for (baseline in history.baselines) {
            BaselineRow(
                baseline = baseline,
                canCompare = canCompare,
                onCompare = { comparingId = baseline.id },
                onExport = { actions.exportSavedReport(baseline.id) },
                onRename = { renamingId = baseline.id },
                onDelete = { deletingId = baseline.id },
            )
        }
    }

    if (history == null) return
    if (current != null) {
        val selected = history.baselines.firstOrNull { it.id == comparingId }
        val baseline = if (comparingPrevious) previous else selected?.snapshot
        if (baseline != null) {
            val label = selected?.name ?: stringResource(R.string.report_history_previous)
            ComparisonDialog(label, baseline, current, catalog) {
                comparingPrevious = false
                comparingId = null
            }
        }
        savingScan?.let { scanTime ->
            val replacements = history.baselines.takeIf { it.size >= ReportHistory.MAX_BASELINES }.orEmpty()
            HistoryNameDialog(
                title = stringResource(R.string.report_history_save),
                confirm = stringResource(R.string.report_history_save_action),
                initialName = scanDateTime(scanTime),
                replacements = replacements,
                canSave = canCompare && current.scan.takenAt == scanTime,
                dismiss = { savingScan = null },
                onSave = { name, replaceId ->
                    actions.saveReportBaseline(name, replaceId, scanTime)
                    savingScan = null
                },
            )
        }
    }
    history.baselines.firstOrNull { it.id == renamingId }?.let { baseline ->
        HistoryNameDialog(
            title = stringResource(R.string.report_history_rename),
            confirm = stringResource(R.string.report_history_save_action),
            initialName = baseline.name,
            dismiss = { renamingId = null },
            onSave = { name, _ ->
                actions.renameReportBaseline(baseline.id, name)
                renamingId = null
            },
        )
    }
    history.baselines.firstOrNull { it.id == deletingId }?.let { baseline ->
        val dismiss = { deletingId = null }
        AlertDialog(
            onDismissRequest = dismiss,
            title = { Text(stringResource(R.string.report_history_delete_title)) },
            text = { Text(stringResource(R.string.report_history_delete_body, baseline.name)) },
            confirmButton = {
                TextButton(onClick = {
                    actions.deleteReportBaseline(baseline.id)
                    dismiss()
                }) {
                    Text(stringResource(R.string.report_history_delete))
                }
            },
            dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) } },
        )
    }
    if (deletingAll) {
        val dismiss = { deletingAll = false }
        AlertDialog(
            onDismissRequest = dismiss,
            title = { Text(stringResource(R.string.report_history_delete_all_title)) },
            text = { Text(stringResource(R.string.report_history_delete_all_body)) },
            confirmButton = {
                TextButton(onClick = {
                    actions.deleteAllReportBaselines()
                    dismiss()
                }) {
                    Text(stringResource(R.string.report_history_delete_all), color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) } },
        )
    }
}

@Composable
private fun BaselineRow(
    baseline: ReportBaseline,
    canCompare: Boolean,
    onCompare: () -> Unit,
    onExport: () -> Unit,
    onRename: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuOpen by remember(baseline.id) { mutableStateOf(false) }
    HorizontalDivider(Modifier.padding(top = 8.dp))
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(vertical = 8.dp)) {
            Text(baseline.name, style = MaterialTheme.typography.bodyLarge)
            HistoryDetail(scanMetadata(baseline.snapshot))
            TextButton(onClick = onCompare, enabled = canCompare) {
                Text(stringResource(R.string.report_history_compare))
            }
        }
        Box {
            IconButton(onClick = { menuOpen = true }) {
                Icon(Icons.Rounded.MoreVert, stringResource(R.string.report_history_options, baseline.name))
            }
            DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                DropdownMenuItem(
                    text = {
                        Text(stringResource(
                            if (baseline.reportJson == null) R.string.report_history_export_summary
                            else R.string.report_history_export_json,
                        ))
                    },
                    onClick = {
                        menuOpen = false
                        onExport()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.report_history_rename)) },
                    onClick = {
                        menuOpen = false
                        onRename()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.report_history_delete)) },
                    onClick = {
                        menuOpen = false
                        onDelete()
                    },
                )
            }
        }
    }
}

@Composable
private fun HistoryNameDialog(
    title: String,
    confirm: String,
    dismiss: () -> Unit,
    onSave: (String, String?) -> Unit,
    initialName: String,
    replacements: List<ReportBaseline> = emptyList(),
    canSave: Boolean = true,
) {
    var name by rememberSaveable(initialName) { mutableStateOf(initialName) }
    var replaceId by rememberSaveable { mutableStateOf<String?>(null) }
    val replacement = replacements.firstOrNull { it.id == replaceId }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(title) },
        text = {
            Column(
                Modifier.heightIn(max = 400.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it.take(ReportHistory.MAX_NAME_LENGTH) },
                    label = { Text(stringResource(R.string.report_history_name)) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                )
                if (!canSave) HistoryDetail(stringResource(R.string.report_history_scan_changed))
                if (replacements.isNotEmpty()) {
                    Text(stringResource(R.string.report_history_choose_replacement), style = MaterialTheme.typography.bodyMedium)
                    Column(Modifier.selectableGroup()) {
                        for (baseline in replacements) {
                            Row(
                                modifier = Modifier.fillMaxWidth()
                                    .selectable(
                                        selected = replaceId == baseline.id,
                                        onClick = { replaceId = baseline.id },
                                        role = Role.RadioButton,
                                    )
                                    .padding(vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                RadioButton(selected = replaceId == baseline.id, onClick = null)
                                Column {
                                    Text(baseline.name)
                                    HistoryDetail(scanMetadata(baseline.snapshot))
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = canSave && name.isNotBlank() && (replacements.isEmpty() || replacement != null),
                onClick = { onSave(name, replacement?.id) },
            ) {
                Text(if (replacements.isEmpty()) confirm else stringResource(R.string.report_history_replace))
            }
        },
        dismissButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) } },
    )
}

@Composable
private fun ComparisonDialog(
    label: String,
    before: ReportSnapshot,
    current: ReportSnapshot,
    catalog: List<CheckSpec>,
    dismiss: () -> Unit,
) {
    val comparison = remember(before, current) { ReportComparison.between(before, current) }
    val titles = remember(catalog) { catalog.associate { it.id to it.title } }
    AlertDialog(
        onDismissRequest = dismiss,
        title = { Text(stringResource(R.string.report_history_comparison_title)) },
        text = {
            LazyColumn(Modifier.heightIn(max = 440.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                item {
                    Text(label, style = MaterialTheme.typography.titleSmall)
                    HistoryDetail(scanMetadata(before))
                    Spacer(Modifier.height(6.dp))
                    Text(stringResource(R.string.report_history_current), style = MaterialTheme.typography.titleSmall)
                    HistoryDetail(scanMetadata(current))
                    Spacer(Modifier.height(6.dp))
                    HistoryDetail(pluralStringResource(
                        R.plurals.report_history_compared, comparison.comparedCount, comparison.comparedCount,
                    ))
                }
                comparisonGroup(R.string.report_history_new_issues, comparison.newIssues, titles) { id ->
                    comparison.addedApps[id]?.let { count ->
                        pluralStringResource(R.plurals.newly_flagged_apps, count, count)
                    }
                }
                comparisonGroup(R.string.report_history_fixed, comparison.fixed, titles)
                comparisonGroup(R.string.report_history_less_severe, comparison.lessSevere, titles)
                comparisonGroup(R.string.report_history_could_not_verify, comparison.couldNotVerify, titles)
                comparisonGroup(R.string.report_history_newly_checked, comparison.newlyChecked, titles) { id ->
                    stringResource(
                        if (current.scan.checks[id]?.status == Status.FAIL) R.string.report_history_failed
                        else R.string.verdict_passed,
                    )
                }
                comparisonGroup(R.string.report_history_removed, comparison.removed, titles)
                if (comparison.comparedCount == 0) {
                    item { HistoryDetail(stringResource(R.string.report_history_no_overlap)) }
                } else if (comparison.newIssues.isEmpty() && comparison.fixed.isEmpty() &&
                    comparison.lessSevere.isEmpty() && comparison.couldNotVerify.isEmpty() &&
                    comparison.newlyChecked.isEmpty() && comparison.removed.isEmpty()
                ) {
                    item { HistoryDetail(stringResource(R.string.report_history_no_changes)) }
                }
                item {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.report_history_scores, scoreLabel(before), scoreLabel(current)),
                        style = MaterialTheme.typography.titleSmall,
                    )
                    if (comparison.scoreCoverageChanged) {
                        HistoryDetail(stringResource(R.string.report_history_coverage_changed))
                    }
                    if (before.appVersion != current.appVersion) {
                        HistoryDetail(stringResource(R.string.report_history_version_changed))
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = dismiss) { Text(stringResource(R.string.dialog_close)) } },
    )
}

private fun LazyListScope.comparisonGroup(
    heading: Int,
    ids: List<String>,
    titles: Map<String, String>,
    detail: @Composable (String) -> String? = { null },
) {
    if (ids.isEmpty()) return
    item {
        Text(
            stringResource(R.string.report_history_group, stringResource(heading), ids.size),
            style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.padding(top = 8.dp),
        )
    }
    items(ids, key = { "$heading:$it" }) { id ->
        Column {
            Text(titles[id] ?: id, style = MaterialTheme.typography.bodyMedium)
            detail(id)?.let { HistoryDetail(it) }
        }
    }
}

@Composable
private fun scanDateTime(takenAt: Long): String = remember(takenAt) {
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withZone(ZoneId.systemDefault())
        .format(Instant.ofEpochMilli(takenAt))
}

@Composable
private fun scanMetadata(snapshot: ReportSnapshot): String =
    stringResource(
        R.string.report_history_scan_details, scanDateTime(snapshot.scan.takenAt), stringResource(snapshot.tier.labelRes),
        snapshot.appVersion, snapshot.sdkInt,
    )

@Composable
private fun HistoryDetail(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun scoreLabel(snapshot: ReportSnapshot): String =
    snapshot.scan.score?.let { stringResource(R.string.report_history_score_value, it) }
        ?: stringResource(R.string.score_none)
