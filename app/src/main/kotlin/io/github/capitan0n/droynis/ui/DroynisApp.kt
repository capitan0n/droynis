package io.github.capitan0n.droynis.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.Crossfade
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.FactCheck
import androidx.compose.material.icons.automirrored.outlined.HelpOutline
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.FactCheck
import androidx.compose.material.icons.automirrored.rounded.Help
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Assessment
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.DataObject
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.NewReleases
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import io.github.capitan0n.droynis.AppIcon
import io.github.capitan0n.droynis.R
import io.github.capitan0n.droynis.ReportFormat
import io.github.capitan0n.droynis.UiState
import io.github.capitan0n.droynis.core.ApkComparison
import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Tier
import io.github.capitan0n.droynis.core.appsToReview
import io.github.capitan0n.droynis.report.Verdict
import io.github.capitan0n.droynis.report.issues
import io.github.capitan0n.droynis.report.withoutMuted
import io.github.capitan0n.droynis.schedule.ScanInterval
import io.github.capitan0n.droynis.ui.theme.ThemeAccent
import io.github.capitan0n.droynis.ui.theme.ThemeMode
import io.github.capitan0n.droynis.ui.theme.colorSchemeFor
import io.github.capitan0n.droynis.ui.theme.isDarkTheme
import kotlinx.coroutines.flow.Flow

/** Everything the UI asks the platform to do. Implemented by the activity. */
@Stable
interface AppActions {
    fun scan()
    fun compareApks()
    fun clearApkComparison()
    fun refreshTools()
    fun setThemeMode(mode: ThemeMode)
    fun setAccent(accent: ThemeAccent)

    /** Switches the launcher icon. */
    fun setAppIcon(icon: AppIcon)

    /** A muted check still runs and shows its result, but the score and counts leave it out. */
    fun setMuted(checkId: String, muted: Boolean)

    /** Unmutes every muted check. */
    fun unmuteAll()

    /** Trusts [packageName], or stops: every check still lists the app, but none counts it. */
    fun setTrusted(packageName: String, trusted: Boolean)

    /** Stops trusting every app. */
    fun untrustAll()

    /** Whether reports leave out IP addresses, DNS and proxy servers and trusted computers. */
    fun setHidePersonal(hide: Boolean)

    fun setRememberPreviousScan(enabled: Boolean)
    fun setArchiveScheduledScans(enabled: Boolean)
    fun saveReportBaseline(name: String, replaceId: String?, scanTime: Long)
    fun renameReportBaseline(id: String, name: String)
    fun deleteReportBaseline(id: String)
    fun deleteAllReportBaselines()
    fun exportSavedReport(id: String)

    /** Shows Shizuku's own dialog asking the user to allow Droynis. */
    fun requestShizuku()

    /** Opens the Shizuku app, or its download page when it is not installed. */
    fun openShizuku()

    /** Turns the root tier on; the root manager asks the user at the scan that follows. */
    fun enableRoot()

    /** Turns the root tier off: Droynis runs su no more. */
    fun disableRoot()

    /**
     * Opens the first Settings screen in [actions] that this phone has, scrolled to the switch named
     * [highlightKey] where Settings supports it ([io.github.capitan0n.droynis.core.Remediation.highlightKey]).
     */
    fun openSettings(actions: List<String>, highlightKey: String? = null)

    /**
     * Opens one app's own Settings screen: the first of [actions] this phone has for [packageName]'s
     * `package:` URI, else the app's App info.
     */
    fun openAppSettings(actions: List<String>, packageName: String)
    fun saveReport(format: ReportFormat)
    fun shareReport()
    fun copyReport()
    fun copy(label: String, text: String)

    /** Opens [url] in the browser; Droynis itself has no internet access. */
    fun openLink(url: String)
    fun sendFeedback()

    /** How often Droynis scans in the background. */
    fun setSchedule(interval: ScanInterval)

    /** Turns scheduled scan notifications on (asking for the permission first) or off. */
    fun setNotify(on: Boolean)

    /** A detailed scheduled scan notification, or only the score and the previous one. */
    fun setVerbose(verbose: Boolean)

    /** Runs a scheduled scan now: it notifies when notifications are on, else shows its result. */
    fun runScheduledScan()

    /** Opens Droynis' notification settings, or its App info where there are none. */
    fun openNotificationSettings()

    /** Opens Droynis' App info, where App battery usage (Battery on some phones) allows background use. */
    fun openBatterySettings()

    /** Closes "What's new" for good, until the next version with notes. */
    fun dismissWhatsNew()
}

enum class Tab(val labelRes: Int, val icon: ImageVector, val selectedIcon: ImageVector) {
    DASHBOARD(R.string.tab_dashboard, Icons.Outlined.Dashboard, Icons.Rounded.Dashboard),
    CHECKS(R.string.tab_checks, Icons.AutoMirrored.Outlined.FactCheck, Icons.AutoMirrored.Rounded.FactCheck),
    DEVICE(R.string.tab_device, Icons.Outlined.PhoneAndroid, Icons.Rounded.PhoneAndroid),
    REPORTS(R.string.tab_reports, Icons.Outlined.Assessment, Icons.Rounded.Assessment),
    HELP(R.string.tab_help, Icons.AutoMirrored.Outlined.HelpOutline, Icons.AutoMirrored.Rounded.Help),
}

/** The verdict filter of the Checks screen. */
enum class CheckFilter(val verdicts: Set<Verdict>) {
    ALL(emptySet()),
    ISSUES(setOf(Verdict.ATTENTION, Verdict.CRITICAL)),
    PASSED(setOf(Verdict.PASSED)),
    ATTENTION(setOf(Verdict.ATTENTION)),
    CRITICAL(setOf(Verdict.CRITICAL)),
    UNVERIFIED(setOf(Verdict.UNKNOWN, Verdict.MANUAL_REVIEW, Verdict.NOT_AVAILABLE)),
    MUTED(emptySet()),
    ;

    /**
     * Muted checks show only under [ALL] and [MUTED], so the other counts match the score. A check
     * still running (null verdict) only shows under [ALL].
     */
    fun matches(verdict: Verdict?, muted: Boolean): Boolean = when (this) {
        ALL -> true
        MUTED -> muted
        else -> !muted && verdict in verdicts
    }
}

/** The About page, shown full screen over the tabs. */
private object AboutPage

/** The check catalog, shown full screen over the tabs. */
private object CatalogPage

/** The apps the user trusts, shown full screen over the tabs. */
private object TrustedPage

private object AppsToReviewPage

/** Tags of the scrolling lists and the check search, for UI tests. */
const val CHECKS_LIST_TAG = "checks_list"
const val CATALOG_LIST_TAG = "catalog_list"
const val CHECKS_SEARCH_TAG = "checks_search"
const val DEVICE_LIST_TAG = "device_list"
const val HELP_LIST_TAG = "help_list"

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DroynisApp(
    state: UiState,
    catalog: List<CheckSpec>,
    themeMode: ThemeMode,
    accent: ThemeAccent,
    appIcon: AppIcon,
    appVersion: String,
    messages: Flow<String>,
    actions: AppActions,
    /** Where the app opens; for previews and deep links. */
    initialTab: Tab = Tab.DASHBOARD,
    initialCheckId: String? = null,
) {
    var tab by rememberSaveable { mutableStateOf(initialTab) }
    var openCheckId by rememberSaveable { mutableStateOf(initialCheckId) }
    var query by rememberSaveable { mutableStateOf("") }
    var filter by rememberSaveable { mutableStateOf(CheckFilter.ALL) }
    var category by rememberSaveable { mutableStateOf<Category?>(null) }
    var tier by rememberSaveable { mutableStateOf<Tier?>(null) }
    var showAbout by rememberSaveable { mutableStateOf(false) }
    var showCatalog by rememberSaveable { mutableStateOf(false) }
    var catalogStartsAtChecks by rememberSaveable { mutableStateOf(false) }
    var setupTier by rememberSaveable { mutableStateOf<Tier?>(null) }
    var showTrusted by rememberSaveable { mutableStateOf(false) }
    var showAppsToReview by rememberSaveable { mutableStateOf(false) }
    // Kept while the catalog is closed, so it fades out and reopens on the same tab.
    var catalogTier by rememberSaveable { mutableStateOf(Tier.BASE) }
    var showTheme by rememberSaveable { mutableStateOf(false) }
    var showAppIcon by rememberSaveable { mutableStateOf(false) }
    val snackbar = remember { SnackbarHostState() }
    val tabStates = rememberSaveableStateHolder()

    LaunchedEffect(messages) { messages.collect { snackbar.showSnackbar(it) } }
    val setup = setupTier
    val showsSubpage = showCatalog || showTrusted || showAppsToReview || setup != null
    val openCatalog: (Tier?, Boolean) -> Unit = { initialTier, startAtChecks ->
        if (initialTier != null) catalogTier = initialTier
        catalogStartsAtChecks = startAtChecks
        showCatalog = true
    }
    // Back closes About, then a check, then any page above the tabs, then a tab.
    BackHandler(enabled = openCheckId == null && !showsSubpage && tab != Tab.DASHBOARD) { tab = Tab.DASHBOARD }
    BackHandler(enabled = openCheckId == null && setup != null) { setupTier = null }
    BackHandler(enabled = openCheckId == null && showCatalog) { showCatalog = false }
    BackHandler(enabled = openCheckId == null && showTrusted) { showTrusted = false }
    BackHandler(enabled = openCheckId == null && showAppsToReview && !showTrusted) { showAppsToReview = false }
    BackHandler(enabled = openCheckId != null) { openCheckId = null }
    BackHandler(enabled = showAbout) { showAbout = false }

    val openSpec = catalog.firstOrNull { it.id == openCheckId }
    val issueCount = state.result?.findings?.withoutMuted(state.muted)?.issues()?.size ?: 0
    val matches = (state.apkComparison as? ApkComparison.Complete)?.matches.orEmpty()
    val appReviews = remember(state.result, state.muted, state.trusted, matches) {
        state.result?.let { appsToReview(it.findings, state.muted, state.trusted, matches) }
    }
    val showChecks = { newFilter: CheckFilter, newCategory: Category? ->
        // Clear existing search and tier filters when opening a group of checks.
        query = ""
        filter = newFilter
        category = newCategory
        tier = null
        tab = Tab.CHECKS
    }
    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()

    Scaffold(
        modifier = Modifier.nestedScroll(scrollBehavior.nestedScrollConnection),
        topBar = {
            if (showAbout) {
                TopAppBar(
                    title = { Text(stringResource(R.string.about_title)) },
                    navigationIcon = {
                        IconButton(onClick = { showAbout = false }) {
                            Icon(Icons.AutoMirrored.Rounded.ArrowBack, stringResource(R.string.navigate_back))
                        }
                    },
                    scrollBehavior = scrollBehavior,
                )
            } else if (openSpec != null || showsSubpage) {
                TopAppBar(
                    title = {
                        Text(
                            when {
                                openSpec != null -> stringResource(openSpec.category.labelRes)
                                showTrusted -> stringResource(R.string.trusted_title)
                                showAppsToReview -> stringResource(R.string.app_review_title)
                                setup != null -> stringResource(R.string.help_access_tier_title, stringResource(setup.labelRes))
                                else -> stringResource(R.string.catalog_title)
                            },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                    navigationIcon = {
                        IconButton(
                            onClick = {
                                when {
                                    openSpec != null -> openCheckId = null
                                    showTrusted -> showTrusted = false
                                    showAppsToReview -> showAppsToReview = false
                                    setup != null -> setupTier = null
                                    else -> showCatalog = false
                                }
                            },
                        ) {
                            Icon(Icons.AutoMirrored.Rounded.ArrowBack, stringResource(R.string.navigate_back))
                        }
                    },
                    scrollBehavior = scrollBehavior,
                )
            } else {
                MainTopBar(
                    scanning = state.scanning,
                    reportReady = state.result != null,
                    hidePersonal = state.hidePersonal,
                    actions = actions,
                    onHelp = { tab = Tab.HELP },
                    onTheme = { showTheme = true },
                    onAppIcon = { showAppIcon = true },
                    onAbout = { showAbout = true },
                    onCatalog = { openCatalog(null, false) },
                    onTrusted = { showTrusted = true },
                    scrollBehavior = scrollBehavior,
                )
            }
        },
        bottomBar = {
            if (openSpec == null && !showAbout && !showsSubpage) {
                NavigationBar {
                    for (item in Tab.entries) {
                        NavigationBarItem(
                            selected = tab == item,
                            onClick = { tab = item },
                            icon = {
                                val icon = if (tab == item) item.selectedIcon else item.icon
                                if (item == Tab.CHECKS && issueCount > 0) {
                                    BadgedBox(badge = { Badge { Text("$issueCount") } }) { Icon(icon, null) }
                                } else {
                                    Icon(icon, null)
                                }
                            },
                            label = { Text(stringResource(item.labelRes)) },
                        )
                    }
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Box(Modifier.fillMaxSize().padding(padding)) {
            val screen: Any = when {
                showAbout -> AboutPage
                openSpec != null -> openSpec
                showTrusted -> TrustedPage
                showAppsToReview -> AppsToReviewPage
                setup != null -> setup
                showCatalog -> CatalogPage
                else -> tab
            }
            Crossfade(targetState = screen, label = "screen") { target ->
                when (target) {
                    AboutPage -> AboutScreen(
                        appVersion = appVersion,
                        onOpenLink = actions::openLink,
                        onFeedback = actions::sendFeedback,
                    )
                    CatalogPage -> CatalogScreen(
                        catalog = catalog,
                        findings = state.findings,
                        muted = state.muted,
                        grants = state.grants,
                        shizuku = state.shizuku,
                        root = state.root,
                        selected = catalogTier,
                        startAtChecks = catalogStartsAtChecks,
                        onSelect = {
                            catalogTier = it
                            catalogStartsAtChecks = false
                        },
                        scanning = state.scanning,
                        actions = actions,
                        onOpenCheck = { openCheckId = it },
                    )
                    is Tier -> AccessSetupScreen(target, catalog, state, actions)
                    TrustedPage -> TrustedAppsScreen(
                        trusted = state.trusted,
                        inactive = state.inactiveTrust,
                        labels = state.trustedLabels,
                        findings = state.findings,
                        catalog = catalog,
                        onUntrust = { actions.setTrusted(it, false) },
                        onUntrustAll = actions::untrustAll,
                        onOpenCheck = { openCheckId = it },
                    )
                    AppsToReviewPage -> tabStates.SaveableStateProvider("apps_to_review") {
                        AppsToReviewScreen(
                            review = appReviews,
                            trusted = state.trusted,
                            onTrust = actions::setTrusted,
                            onManageTrusted = { showTrusted = true },
                            comparison = state.apkComparison,
                            onCompare = actions::compareApks,
                            onClear = actions::clearApkComparison,
                            scanning = state.scanning,
                            onOpenCheck = { openCheckId = it },
                            onOpenAppInfo = { actions.openAppSettings(emptyList(), it) },
                        )
                    }
                    is CheckSpec -> CheckDetailScreen(
                        spec = target,
                        finding = state.findings[target.id],
                        onOpenSettings = actions::openSettings,
                        onOpenAppSettings = actions::openAppSettings,
                        onCopy = actions::copy,
                        muted = target.id in state.muted,
                        onMute = { actions.setMuted(target.id, it) },
                        trusted = state.trusted,
                        onTrust = actions::setTrusted,
                        onSetUpTier = if (Capabilities(state.grants).missingFor(target).isEmpty()) {
                            null
                        } else {
                            {
                                openCheckId = null
                                openCatalog(target.requiredTier, false)
                            }
                        },
                    )
                    is Tab -> tabStates.SaveableStateProvider(target.name) {
                        when (target) {
                            Tab.DASHBOARD -> DashboardScreen(
                                state = state,
                                catalog = catalog,
                                onScan = actions::scan,
                                onOpenCheck = { openCheckId = it },
                                onShowChecks = showChecks,
                                onShowTools = { tab = Tab.DEVICE },
                                appReviews = appReviews,
                                onShowAppsToReview = { showAppsToReview = true },
                            )
                            Tab.CHECKS -> ChecksScreen(
                                scanning = state.scanning,
                                trusted = state.trusted,
                                onTrust = actions::setTrusted,
                                onOpenAppInfo = { actions.openAppSettings(emptyList(), it) },
                                catalog = catalog,
                                findings = state.findings,
                                muted = state.muted,
                                query = query,
                                onQuery = { query = it },
                                filter = filter,
                                onFilter = { filter = it },
                                category = category,
                                onCategory = { category = it },
                                tier = tier,
                                onTier = { tier = it },
                                onOpenCheck = { openCheckId = it },
                                onUnmuteAll = {
                                    actions.unmuteAll()
                                    // Nothing is muted any more, so the Muted filter would show nothing.
                                    filter = CheckFilter.ALL
                                },
                            )
                            Tab.DEVICE -> DeviceScreen(state = state, actions = actions)
                            Tab.REPORTS -> ReportsScreen(state = state, catalog = catalog, actions = actions)
                            Tab.HELP -> HelpScreen(
                                catalog = catalog,
                                state = state,
                                appVersion = appVersion,
                                onAbout = { showAbout = true },
                                onCatalog = { openCatalog(null, false) },
                                onTierCatalog = { openCatalog(it, true) },
                                onTierSetup = { setupTier = it },
                                onMutedChecks = { showChecks(CheckFilter.MUTED, null) },
                                onTrustedApps = { showTrusted = true },
                                onAppIcon = { showAppIcon = true },
                                onTheme = { showTheme = true },
                            )
                        }
                    }
                }
            }
        }
    }

    if (showTheme) {
        // Stays open on a pick, so mode and color can both be tried; the app restyles behind it.
        ThemeDialog(
            mode = themeMode,
            accent = accent,
            onMode = actions::setThemeMode,
            onAccent = actions::setAccent,
            onDismiss = { showTheme = false },
        )
    }

    if (showAppIcon) {
        AppIconDialog(selected = appIcon, onSelect = actions::setAppIcon, onDismiss = { showAppIcon = false })
    }

    state.whatsNew?.let { notes ->
        WhatsNewDialog(version = appVersion, notes = notes, onDismiss = actions::dismissWhatsNew)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun MainTopBar(
    scanning: Boolean,
    reportReady: Boolean,
    hidePersonal: Boolean,
    actions: AppActions,
    onHelp: () -> Unit,
    onTheme: () -> Unit,
    onAppIcon: () -> Unit,
    onAbout: () -> Unit,
    onCatalog: () -> Unit,
    onTrusted: () -> Unit,
    scrollBehavior: TopAppBarScrollBehavior,
) {
    var menuOpen by remember { mutableStateOf(false) }
    TopAppBar(
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Image(DroynisLogo, contentDescription = null, modifier = Modifier.size(30.dp))
                Spacer(Modifier.width(10.dp))
                Column {
                    Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge)
                    Text(
                        stringResource(R.string.app_tagline),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        },
        actions = {
            IconButton(onClick = actions::scan, enabled = !scanning) {
                Icon(Icons.Rounded.Refresh, stringResource(R.string.menu_scan_again))
            }
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(Icons.Rounded.MoreVert, stringResource(R.string.more_options))
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    MenuItem(R.string.menu_save_report, Icons.Rounded.Save, enabled = reportReady) {
                        menuOpen = false
                        actions.saveReport(ReportFormat.MARKDOWN)
                    }
                    MenuItem(R.string.menu_save_json, Icons.Rounded.DataObject, enabled = reportReady) {
                        menuOpen = false
                        actions.saveReport(ReportFormat.JSON)
                    }
                    // Keep the menu open so the updated checkbox is visible.
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.menu_hide_personal)) },
                        onClick = { actions.setHidePersonal(!hidePersonal) },
                        leadingIcon = { Icon(Icons.Rounded.VisibilityOff, contentDescription = null) },
                        trailingIcon = { Checkbox(checked = hidePersonal, onCheckedChange = null) },
                        modifier = Modifier.semantics {
                            role = Role.Checkbox
                            toggleableState = ToggleableState(hidePersonal)
                        },
                    )
                    HorizontalDivider()
                    MenuItem(R.string.catalog_title, Icons.AutoMirrored.Rounded.ListAlt) {
                        menuOpen = false
                        onCatalog()
                    }
                    MenuItem(R.string.trusted_title, Icons.Rounded.VerifiedUser) {
                        menuOpen = false
                        onTrusted()
                    }
                    MenuItem(R.string.menu_theme, Icons.Rounded.Palette) {
                        menuOpen = false
                        onTheme()
                    }
                    MenuItem(R.string.menu_app_icon, Icons.Rounded.Apps) {
                        menuOpen = false
                        onAppIcon()
                    }
                    MenuItem(R.string.menu_help, Icons.AutoMirrored.Rounded.Help) {
                        menuOpen = false
                        onHelp()
                    }
                    MenuItem(R.string.menu_about, Icons.Rounded.Info) {
                        menuOpen = false
                        onAbout()
                    }
                }
            }
        },
        scrollBehavior = scrollBehavior,
    )
}

@Composable
private fun MenuItem(labelRes: Int, icon: ImageVector, enabled: Boolean = true, onClick: () -> Unit) {
    DropdownMenuItem(
        text = { Text(stringResource(labelRes)) },
        onClick = onClick,
        leadingIcon = { Icon(icon, contentDescription = null) },
        enabled = enabled,
    )
}

@Composable
private fun ThemeDialog(
    mode: ThemeMode,
    accent: ThemeAccent,
    onMode: (ThemeMode) -> Unit,
    onAccent: (ThemeAccent) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val dark = isDarkTheme
    // Each swatch shows its accent's primary color in the current mode.
    val swatches = remember(dark, context) {
        ThemeAccent.entries.filter { it.available }.map { it to colorSchemeFor(it, dark, context).primary }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.Palette, contentDescription = null) },
        title = { Text(stringResource(R.string.menu_theme)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Column(Modifier.selectableGroup()) {
                    for (item in ThemeMode.entries) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .selectable(selected = item == mode, onClick = { onMode(item) }, role = Role.RadioButton)
                                .padding(vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RadioButton(selected = item == mode, onClick = null)
                            Spacer(Modifier.width(12.dp))
                            Text(
                                stringResource(
                                    when (item) {
                                        ThemeMode.SYSTEM -> R.string.theme_system
                                        ThemeMode.LIGHT -> R.string.theme_light
                                        ThemeMode.DARK -> R.string.theme_dark
                                    },
                                ),
                            )
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Text(stringResource(R.string.theme_accent), style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(8.dp))
                Column(Modifier.selectableGroup()) {
                    for (row in swatches.chunked(SWATCHES_PER_ROW)) {
                        Row(Modifier.fillMaxWidth()) {
                            for ((item, color) in row) {
                                AccentSwatch(
                                    labelRes = item.labelRes,
                                    color = color,
                                    selected = item == accent,
                                    onClick = { onAccent(item) },
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            // Keeps a short last row in the same columns as the rows above.
                            repeat(SWATCHES_PER_ROW - row.size) { Spacer(Modifier.weight(1f)) }
                        }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.dialog_close)) } },
    )
}

private const val SWATCHES_PER_ROW = 3

private val ThemeAccent.labelRes: Int
    get() = when (this) {
        ThemeAccent.TEAL -> R.string.accent_teal
        ThemeAccent.BLUE -> R.string.accent_blue
        ThemeAccent.PURPLE -> R.string.accent_purple
        ThemeAccent.PINK -> R.string.accent_pink
        ThemeAccent.GRAPHITE -> R.string.accent_graphite
        ThemeAccent.WALLPAPER -> R.string.accent_wallpaper
    }

/** A color dot with its name; the picked one has a ring and a tick. */
@Composable
private fun AccentSwatch(labelRes: Int, color: Color, selected: Boolean, onClick: () -> Unit, modifier: Modifier) {
    Column(
        modifier = modifier
            .clip(MaterialTheme.shapes.small)
            .selectable(selected = selected, onClick = onClick, role = Role.RadioButton)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        val ring = if (selected) Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, CircleShape) else Modifier
        Box(modifier = Modifier.size(48.dp).then(ring), contentAlignment = Alignment.Center) {
            Box(
                modifier = Modifier.size(36.dp).clip(CircleShape).background(color),
                contentAlignment = Alignment.Center,
            ) {
                // The picked accent is the one in use, so its dot is the primary color.
                if (selected) {
                    Icon(
                        Icons.Rounded.Check,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(labelRes),
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** Once after an update: this version's changelog. Back or a tap outside closes it too. */
@Composable
private fun WhatsNewDialog(version: String, notes: String, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.NewReleases, contentDescription = null) },
        title = { Text(stringResource(R.string.whats_new_title, version)) },
        text = {
            Text(
                notes,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.whats_new_ok)) } },
    )
}

/** Stays open on a pick, like the theme dialog; the launcher updates behind it. */
@Composable
private fun AppIconDialog(selected: AppIcon, onSelect: (AppIcon) -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.Apps, contentDescription = null) },
        title = { Text(stringResource(R.string.menu_app_icon)) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Column(Modifier.selectableGroup()) {
                    for (row in AppIcon.entries.chunked(SWATCHES_PER_ROW)) {
                        Row(Modifier.fillMaxWidth()) {
                            for (item in row) {
                                AppIconChoice(
                                    icon = item,
                                    selected = item == selected,
                                    onClick = { onSelect(item) },
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            repeat(SWATCHES_PER_ROW - row.size) { Spacer(Modifier.weight(1f)) }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    stringResource(R.string.app_icon_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.dialog_close)) } },
    )
}

/** An icon as a round launcher shows it, with its name; the picked one has a ring and a tick. */
@Composable
private fun AppIconChoice(icon: AppIcon, selected: Boolean, onClick: () -> Unit, modifier: Modifier) {
    Column(
        modifier = modifier
            .clip(MaterialTheme.shapes.small)
            .selectable(selected = selected, onClick = onClick, role = Role.RadioButton)
            .padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        val ring = if (selected) Modifier.border(2.dp, MaterialTheme.colorScheme.primary, CircleShape) else Modifier
        Box(modifier = Modifier.size(64.dp).then(ring), contentAlignment = Alignment.Center) {
            LauncherIcon(icon.foregroundRes, size = 52.dp)
            if (selected) {
                Box(
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .size(20.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        Icons.Rounded.Check,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onPrimary,
                        modifier = Modifier.size(14.dp),
                    )
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(icon.labelRes),
            style = MaterialTheme.typography.labelMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * The two layers of an adaptive icon, cut to a circle. Layers are 108 units across but launchers
 * show only the middle 72, so each is drawn 1.5 times [size] and the circle crops the rest.
 */
@Composable
private fun LauncherIcon(foregroundRes: Int, size: Dp) {
    Box(modifier = Modifier.size(size).clip(CircleShape), contentAlignment = Alignment.Center) {
        val layer = Modifier.requiredSize(size * 1.5f)
        Image(painterResource(R.drawable.ic_launcher_background), contentDescription = null, modifier = layer)
        Image(painterResource(foregroundRes), contentDescription = null, modifier = layer)
    }
}
