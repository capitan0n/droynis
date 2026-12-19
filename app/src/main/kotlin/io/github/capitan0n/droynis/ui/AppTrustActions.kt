package io.github.capitan0n.droynis.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.github.capitan0n.droynis.R
import io.github.capitan0n.droynis.core.AppAssessment
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Trust

internal data class SuspiciousAppRow(
    val pkg: String,
    val label: String,
    val checkIds: List<String>,
    val reviewAssessments: Set<AppAssessment> = emptySet(),
) {
    val assessments: Set<AppAssessment> = reviewAssessments + checkIds.map { id ->
        when (id) {
            "SUSP-5002", "SUSP-5005", "SUSP-5006", "SUSP-5103" -> AppAssessment.RISKY
            else -> AppAssessment.SUSPICIOUS
        }
    }

    fun matches(filter: AppAssessment?): Boolean = filter == null || filter in assessments
}

/** One row per package, even for one check or several different findings with the same label. */
internal fun suspiciousAppRows(
    findings: List<Finding>,
    trusted: Set<String>,
    reviewAssessments: Map<String, Set<AppAssessment>> = emptyMap(),
): List<SuspiciousAppRow> {
    val labels = mutableMapOf<String, String>()
    val ids = mutableMapOf<String, MutableSet<String>>()
    for (finding in findings) {
        if (finding.spec.category != Category.SUSPICIOUS_APPS) continue
        if (finding.status != Status.PASS && finding.status != Status.FAIL) continue
        for (row in finding.evidence) {
            val pkg = row.packageName ?: continue
            val value = row.value ?: continue
            if (row.personal || pkg.isBlank()) continue
            // SUSP-5004 may be trusted through its installer. Only offer to remove a direct pin.
            if (row.trust != Trust.COUNTED && !(row.trust == Trust.TRUSTED && pkg in trusted)) continue
            val suffix = " ($pkg)"
            if (value.endsWith(suffix)) {
                value.removeSuffix(suffix).trim().takeIf { it.isNotBlank() }?.let { labels[pkg] = it }
            }
            ids.getOrPut(pkg) { linkedSetOf() }.add(finding.spec.id)
        }
    }
    return ids.map { (pkg, checks) ->
        SuspiciousAppRow(pkg, labels[pkg] ?: pkg, checks.toList(), reviewAssessments[pkg].orEmpty())
    }
        .sortedWith(compareBy({ it.label.lowercase() }, { it.pkg }))
}

@Composable
internal fun AppTrustHeader(count: Int, expanded: Boolean, toggle: () -> Unit) {
    Surface(
        onClick = toggle,
        modifier = Modifier.fillMaxWidth().padding(bottom = 5.dp),
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Row(
            Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Rounded.VerifiedUser, null, tint = MaterialTheme.colorScheme.primary)
            Text(stringResource(R.string.manage_app_trust, count), Modifier.weight(1f), style = MaterialTheme.typography.titleSmall)
            Icon(
                if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                stringResource(if (expanded) R.string.cd_collapse else R.string.cd_expand),
            )
        }
    }
}

@Composable
internal fun SuspiciousAppTrustRow(
    app: SuspiciousAppRow,
    trusted: Boolean,
    onTrust: (String, Boolean) -> Unit,
    onOpenAppInfo: (String) -> Unit,
) {
    Surface(shape = MaterialTheme.shapes.medium, color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
            AppAssessmentTitle(app.label, app.assessments)
            if (app.label != app.pkg) {
                Text(app.pkg, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
            }
            Text(app.checkIds.joinToString(" · "), style = MaterialTheme.typography.bodySmall)
            AppTrustActions(app.pkg, trusted, true, onTrust, onOpenAppInfo)
        }
    }
}

/** Both entry points use the same verified global trust setting as the check detail screen. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun AppTrustActions(
    pkg: String,
    trusted: Boolean,
    enabled: Boolean,
    onTrust: (String, Boolean) -> Unit,
    onOpenAppInfo: (String) -> Unit,
) {
    val action = stringResource(if (trusted) R.string.detail_untrust_app_for else R.string.detail_trust_app_for, pkg)
    val info = stringResource(R.string.detail_open_app_settings_for, pkg)
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
        TextButton(
            onClick = { onTrust(pkg, !trusted) },
            enabled = enabled,
            modifier = Modifier.semantics { contentDescription = action },
            contentPadding = ButtonDefaults.TextButtonWithIconContentPadding,
        ) {
            Icon(
                if (trusted) Icons.Rounded.Close else Icons.Rounded.VerifiedUser,
                contentDescription = null,
                modifier = Modifier.size(ButtonDefaults.IconSize),
            )
            Spacer(Modifier.width(ButtonDefaults.IconSpacing))
            Text(stringResource(if (trusted) R.string.detail_untrust_app else R.string.review_trust_app))
        }
        TextButton(onClick = { onOpenAppInfo(pkg) }, modifier = Modifier.semantics { contentDescription = info }) {
            Text(stringResource(R.string.schedule_app_info))
        }
    }
}
