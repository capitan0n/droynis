package io.github.capitan0n.droynis.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.github.capitan0n.droynis.R
import io.github.capitan0n.droynis.UiState
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Tier
import io.github.capitan0n.droynis.ui.theme.StatusColors

private val setupTiers = listOf(Tier.ADB, Tier.SHIZUKU, Tier.ROOT)

internal fun List<CheckSpec>.grantsForTier(tier: Tier): List<Grant> = asSequence()
    .filter { it.requiredTier == tier }
    .flatMap { it.requires.asSequence() }
    .filter { it.tier == tier }
    .distinct()
    .toList()

@Composable
internal fun AccessSetupCard(
    catalog: List<CheckSpec>,
    state: UiState,
    onSetup: (Tier) -> Unit,
    onCatalog: (Tier) -> Unit,
) {
    val needed = remember(catalog) { setupTiers.associateWith { catalog.grantsForTier(it).toSet() } }
    val checking = state.shizuku == null || state.root == null
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(Modifier.padding(16.dp)) {
            Text(
                stringResource(R.string.help_access_setup),
                style = MaterialTheme.typography.titleLarge,
                modifier = Modifier.padding(bottom = 4.dp),
            )
            BoxWithConstraints(Modifier.fillMaxWidth()) {
                val stacked = maxWidth.value < 288 * LocalDensity.current.fontScale.coerceAtLeast(1f)
                Column {
                    for ((index, tier) in setupTiers.withIndex()) {
                        if (index > 0) HorizontalDivider()
                        val required = needed.getValue(tier)
                        val active = tierState(tier, state.grants, required) == TierState.ACTIVE
                        val direct = active && state.grants.containsAll(required)
                        val name = stringResource(tier.labelRes)
                        val status = when {
                            direct -> stringResource(R.string.tier_active)
                            active -> {
                                val coveringTier = if (tier == Tier.ADB && Grant.SHIZUKU in state.grants) Tier.SHIZUKU else Tier.ROOT
                                stringResource(R.string.help_access_via, stringResource(coveringTier.labelRes))
                            }
                            checking -> stringResource(R.string.help_access_checking)
                            else -> stringResource(R.string.help_access_not_set_up)
                        }
                        AccessTierRow(name, status, active, direct, stacked, { onSetup(tier) }, { onCatalog(tier) })
                    }
                }
            }
        }
    }
}

@Composable
private fun AccessTierRow(
    name: String,
    status: String,
    active: Boolean,
    direct: Boolean,
    stacked: Boolean,
    onSetup: () -> Unit,
    onCatalog: () -> Unit,
) {
    if (stacked) {
        Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
            AccessTierStatus(name, status, active)
            AccessTierActions(name, direct, onSetup, onCatalog)
        }
    } else {
        Row(
            Modifier.fillMaxWidth().padding(vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AccessTierStatus(name, status, active, Modifier.weight(1f))
            AccessTierActions(name, direct, onSetup, onCatalog)
        }
    }
}

@Composable
private fun AccessTierStatus(name: String, status: String, active: Boolean, modifier: Modifier = Modifier) {
    Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        Icon(
            if (active) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
            contentDescription = null,
            tint = if (active) StatusColors.Good else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(22.dp),
        )
        Spacer(Modifier.width(10.dp))
        Column {
            Text(name, style = MaterialTheme.typography.titleSmall)
            Text(status, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AccessTierActions(name: String, direct: Boolean, onSetup: () -> Unit, onCatalog: () -> Unit) {
    val setup = stringResource(if (direct) R.string.help_access_manage else R.string.help_access_set_up)
    val catalog = stringResource(R.string.help_access_catalog)
    val setupDescription = stringResource(R.string.help_access_action_description, setup, name)
    val catalogDescription = stringResource(R.string.help_access_action_description, catalog, name)
    val padding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
    val setupModifier = Modifier.semantics { contentDescription = setupDescription }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        if (direct) {
            OutlinedButton(onClick = onSetup, modifier = setupModifier, contentPadding = padding) { Text(setup) }
        } else {
            Button(onClick = onSetup, modifier = setupModifier, contentPadding = padding) { Text(setup) }
        }
        OutlinedButton(
            onClick = onCatalog,
            modifier = Modifier.semantics { contentDescription = catalogDescription },
            contentPadding = padding,
        ) { Text(catalog) }
    }
}

@Composable
internal fun AccessSetupScreen(tier: Tier, catalog: List<CheckSpec>, state: UiState, actions: AppActions) {
    val needed = remember(catalog, tier) { catalog.grantsForTier(tier) }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        TierCard(
            tier = tier,
            state = tierState(tier, state.grants, needed.toSet()),
            grants = state.grants,
            needed = needed,
            shizuku = state.shizuku,
            root = state.root,
            scanning = state.scanning,
            actions = actions,
        )
    }
}
