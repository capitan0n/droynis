package io.github.capitan0n.droynis.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.capitan0n.droynis.R
import io.github.capitan0n.droynis.core.ApkComparison
import io.github.capitan0n.droynis.core.AppAssessment
import io.github.capitan0n.droynis.core.AppReview
import io.github.capitan0n.droynis.core.AppReviewReason
import io.github.capitan0n.droynis.core.AppReviews

@Composable
fun AppsToReviewEntry(review: AppReviews?, scanning: Boolean, onOpen: () -> Unit) {
    Card(onClick = onOpen, modifier = Modifier.fillMaxWidth()) {
        Row(
            Modifier.padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(Icons.Rounded.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.app_review_title), style = MaterialTheme.typography.titleMedium)
                Text(appReviewStatus(review, scanning), style = MaterialTheme.typography.bodyMedium)
            }
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null)
        }
    }
}

@Composable
fun AppsToReviewScreen(
    review: AppReviews?,
    scanning: Boolean,
    comparison: ApkComparison,
    onCompare: () -> Unit,
    onClear: () -> Unit,
    onOpenCheck: (String) -> Unit,
    onOpenAppInfo: (String) -> Unit,
    trusted: Set<String>,
    onTrust: (String, Boolean) -> Unit,
    onManageTrusted: () -> Unit,
) {
    val groups = review?.apps.orEmpty().groupBy { it.assessment }
    var selected by rememberSaveable { mutableStateOf<AppAssessment?>(null) }
    val active = selected ?: groups.keys.firstOrNull() ?: AppAssessment.KNOWN_MALWARE_MATCH
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Column(Modifier.padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.app_review_intro), style = MaterialTheme.typography.bodyMedium)
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text(appReviewStatus(review, scanning), Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                    TextButton(onClick = onManageTrusted) { Text(stringResource(R.string.trusted_title)) }
                }
                if (scanning && review != null) {
                    Text(stringResource(R.string.app_review_previous), style = MaterialTheme.typography.bodySmall)
                }
                if (review?.unattributedFindings == true) {
                    Text(stringResource(R.string.app_review_profile_limit), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        if (review != null) {
            item {
                Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    for (group in AppAssessment.entries) {
                        val count = if (group == AppAssessment.KNOWN_MALWARE_MATCH &&
                            (comparison !is ApkComparison.Complete || comparison.compared == 0)
                        ) {
                            stringResource(if (comparison is ApkComparison.Running) R.string.apk_comparing else R.string.apk_not_checked)
                        } else groups[group].orEmpty().size.toString()
                        AssessmentRow(group, count, group == active) { selected = group }
                    }
                }
            }
            item {
                when (active) {
                    AppAssessment.KNOWN_MALWARE_MATCH -> ComparePanel(comparison, scanning, onCompare, onClear)
                    else -> Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        val hint = if (active == AppAssessment.SUSPICIOUS_BEHAVIOR) R.string.review_behavior_hint
                            else R.string.review_config_hint
                        Text(stringResource(hint), style = MaterialTheme.typography.bodyMedium)
                        if (groups[active].isNullOrEmpty()) {
                            Text(stringResource(R.string.review_empty_group), style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
        items(groups[active].orEmpty(), key = { it.packageName }) { app ->
            AppReviewCard(app, app.packageName in trusted, scanning, onTrust, onOpenCheck, onOpenAppInfo)
        }
    }
}

@Composable
private fun appReviewStatus(review: AppReviews?, scanning: Boolean): String = when {
    review == null && scanning -> stringResource(R.string.app_review_scanning)
    review == null -> stringResource(R.string.app_review_run_scan)
    review.apps.isEmpty() -> stringResource(R.string.app_review_empty)
    else -> pluralStringResource(R.plurals.app_review_count, review.apps.size, review.apps.size)
}

@Composable
private fun AppReviewCard(
    app: AppReview,
    trusted: Boolean,
    scanning: Boolean,
    onTrust: (String, Boolean) -> Unit,
    onOpenCheck: (String) -> Unit,
    onOpenAppInfo: (String) -> Unit,
) {
    val priority = if (app.reviewFirst) R.string.app_review_first else R.string.app_review_worth
    val reason = when (app.reason) {
        AppReviewReason.APK_HASH_MATCH -> R.string.review_hash_reason
        AppReviewReason.SENSITIVE_ACTIVITY -> R.string.review_activity_reason
        AppReviewReason.HIDDEN_WITH_ACCESS -> R.string.app_review_hidden_access
        AppReviewReason.INSTALL_OR_IMPERSONATION_WITH_ACCESS -> R.string.app_review_install_access
        AppReviewReason.COMBINED_APP_CONTROL -> R.string.app_review_combined_control
        AppReviewReason.SEVERAL_FINDINGS -> R.string.app_review_several
    }
    val accent = if (app.reviewFirst) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    SectionCard(title = app.label, icon = Icons.Rounded.Warning, accent = accent) {
        Text(app.packageName, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
        Text(
            stringResource(priority), color = accent, style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(top = 8.dp),
        )
        Text(stringResource(reason), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(bottom = 8.dp))
        app.match?.let { match ->
            SelectionContainer {
                Text(stringResource(R.string.apk_fingerprint, match.sha256), style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
            }
        }
        for (finding in app.findings) {
            HorizontalDivider()
            Surface(
                onClick = { onOpenCheck(finding.spec.id) },
                color = Color.Transparent,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(Modifier.padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(finding.spec.title, style = MaterialTheme.typography.labelLarge)
                        for (row in finding.evidence) {
                            val detail = listOfNotNull(row.label, row.note).joinToString(" · ")
                            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null)
                }
            }
        }
        HorizontalDivider()
        AppTrustActions(app.packageName, trusted, !scanning, onTrust, onOpenAppInfo)
    }
}

@Composable
private fun AssessmentRow(group: AppAssessment, count: String, selected: Boolean, onSelect: () -> Unit) {
    val title = when (group) {
        AppAssessment.KNOWN_MALWARE_MATCH -> R.string.review_hash_title
        AppAssessment.SUSPICIOUS_BEHAVIOR -> R.string.review_behavior_title
        AppAssessment.RISKY_CONFIGURATION -> R.string.review_config_title
    }
    val colors = MaterialTheme.colorScheme
    Surface(
        color = if (selected) colors.primaryContainer else colors.surfaceContainerLow,
        contentColor = if (selected) colors.onPrimaryContainer else colors.onSurface,
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            Modifier.selectable(selected, role = Role.Tab, onClick = onSelect).padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(stringResource(title), style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
            Text(count, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun ComparePanel(status: ApkComparison, scanning: Boolean, onCompare: () -> Unit, onClear: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(stringResource(R.string.review_hash_hint), style = MaterialTheme.typography.bodyMedium)
        when (status) {
            ApkComparison.NotRun -> Unit
            ApkComparison.Unavailable -> Text(stringResource(R.string.apk_compare_unavailable), color = MaterialTheme.colorScheme.error)
            ApkComparison.InvalidList -> Text(stringResource(R.string.apk_invalid_list), color = MaterialTheme.colorScheme.error)
            is ApkComparison.Running -> {
                if (status.total == 0) LinearProgressIndicator(Modifier.fillMaxWidth())
                else {
                    LinearProgressIndicator(
                        progress = { status.completed.toFloat() / status.total },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Text(stringResource(R.string.apk_progress, status.completed, status.total))
                }
            }
            is ApkComparison.Complete -> {
                Text(stringResource(R.string.apk_coverage, status.compared, status.skipped, status.indicators))
                if (status.compared == 0) {
                    Text(stringResource(R.string.apk_none_readable), color = MaterialTheme.colorScheme.error)
                } else if (status.matches.isEmpty()) {
                    Text(stringResource(R.string.apk_no_matches))
                }
            }
        }
        if (status !is ApkComparison.Running) {
            Text(stringResource(R.string.apk_list_format), style = MaterialTheme.typography.bodySmall)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (status !is ApkComparison.Running) {
                TextButton(onClick = onCompare, enabled = !scanning) { Text(stringResource(R.string.apk_select)) }
            }
            if (status != ApkComparison.NotRun) {
                TextButton(onClick = onClear) {
                    Text(stringResource(if (status is ApkComparison.Running) R.string.cancel else R.string.apk_clear))
                }
            }
        }
    }
}
