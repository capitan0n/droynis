package io.github.capitan0n.droynis.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.capitan0n.droynis.R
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
    onOpenCheck: (String) -> Unit,
    onOpenAppInfo: (String) -> Unit,
    trusted: Set<String>,
    onTrust: (String, Boolean) -> Unit,
    onManageTrusted: () -> Unit,
) {
    var selected by rememberSaveable { mutableStateOf<AppAssessment?>(null) }
    val apps = review?.apps.orEmpty().filter { selected == null || selected in it.assessments }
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
            item { AppAssessmentFilters(selected) { selected = it } }
            if (selected != null && apps.isEmpty()) {
                item { Text(stringResource(R.string.review_empty_group), style = MaterialTheme.typography.bodyMedium) }
            }
        }
        items(apps, key = { it.packageName }) { app ->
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
    val accent = if (app.reviewFirst) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
    SectionCard(
        title = app.label,
        icon = Icons.Rounded.Warning,
        accent = accent,
        titleContent = { AppAssessmentTitle(app.label, app.assessments) },
    ) {
        Text(app.packageName, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
        Text(
            stringResource(priority), color = accent, style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(top = 8.dp),
        )
        Column(Modifier.padding(bottom = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            for (reason in app.reasons) {
                val text = when (reason) {
                    AppReviewReason.SENSITIVE_ACTIVITY -> R.string.review_activity_reason
                    AppReviewReason.HIDDEN_WITH_ACCESS -> R.string.app_review_hidden_access
                    AppReviewReason.INSTALL_OR_IMPERSONATION_WITH_ACCESS -> R.string.app_review_install_access
                    AppReviewReason.COMBINED_APP_CONTROL -> R.string.app_review_combined_control
                    AppReviewReason.SEVERAL_FINDINGS -> R.string.app_review_several
                }
                Text(stringResource(text), style = MaterialTheme.typography.bodyMedium)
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AppAssessmentFilters(selected: AppAssessment?, onSelect: (AppAssessment?) -> Unit) {
    Column(Modifier.padding(horizontal = 4.dp)) {
        Text(stringResource(R.string.review_filter), style = MaterialTheme.typography.labelLarge)
        FlowRow(
            Modifier.selectableGroup(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilterChip(selected = selected == null, onClick = { onSelect(null) },
                label = { Text(stringResource(R.string.review_filter_all)) })
            for (assessment in AppAssessment.entries) {
                FilterChip(selected = selected == assessment, onClick = { onSelect(assessment) },
                    label = { Text(stringResource(assessment.labelResource)) })
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AppAssessmentTitle(label: String, assessments: Set<AppAssessment>) {
    val colors = MaterialTheme.colorScheme
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, style = MaterialTheme.typography.titleMedium)
        for (assessment in AppAssessment.entries) {
            if (assessment !in assessments) continue
            val suspicious = assessment == AppAssessment.SUSPICIOUS
            Surface(
                color = if (suspicious) colors.errorContainer else colors.secondaryContainer,
                contentColor = if (suspicious) colors.onErrorContainer else colors.onSecondaryContainer,
                shape = MaterialTheme.shapes.small,
            ) {
                Text(
                    stringResource(assessment.labelResource),
                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp),
                    style = MaterialTheme.typography.labelSmall,
                )
            }
        }
    }
}

private val AppAssessment.labelResource: Int
    get() = when (this) {
        AppAssessment.SUSPICIOUS -> R.string.review_behavior_title
        AppAssessment.RISKY -> R.string.review_config_title
    }
