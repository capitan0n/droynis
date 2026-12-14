package io.github.capitan0n.droynis

import android.app.Application
import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.capitan0n.droynis.checks.base.DeviceSummary
import io.github.capitan0n.droynis.checks.base.NetworkSnapshot
import io.github.capitan0n.droynis.core.ApkComparison
import io.github.capitan0n.droynis.core.ApkHashes
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Scanner
import io.github.capitan0n.droynis.core.Trust
import io.github.capitan0n.droynis.history.ReportBaseline
import io.github.capitan0n.droynis.history.ReportHistory
import io.github.capitan0n.droynis.history.ReportHistoryStore
import io.github.capitan0n.droynis.history.ReportSnapshot
import io.github.capitan0n.droynis.history.exportFileName
import io.github.capitan0n.droynis.history.exportJson
import io.github.capitan0n.droynis.platform.PermissionOverview
import io.github.capitan0n.droynis.platform.installedBaseApks
import io.github.capitan0n.droynis.platform.root.RootState
import io.github.capitan0n.droynis.platform.root.RootStatus
import io.github.capitan0n.droynis.platform.shizuku.ShizukuState
import io.github.capitan0n.droynis.platform.shizuku.ShizukuStatus
import io.github.capitan0n.droynis.report.DeviceFact
import io.github.capitan0n.droynis.report.HardeningIndex
import io.github.capitan0n.droynis.report.JsonReport
import io.github.capitan0n.droynis.report.MarkdownReport
import io.github.capitan0n.droynis.schedule.ScanHistory
import io.github.capitan0n.droynis.schedule.ScanInterval
import io.github.capitan0n.droynis.schedule.ScanNotifier
import io.github.capitan0n.droynis.schedule.ScanSnapshot
import io.github.capitan0n.droynis.schedule.ScheduleSettings
import io.github.capitan0n.droynis.schedule.ScheduledScans
import io.github.capitan0n.droynis.ui.theme.ThemeAccent
import io.github.capitan0n.droynis.ui.theme.ThemeMode
import java.io.IOException
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/** A finished scan. */
data class ScanResult(
    val context: ScanContext,
    /** In catalog order. */
    val findings: List<Finding>,
    val index: HardeningIndex,
)

enum class ReportFormat(val extension: String, val mimeType: String) {
    MARKDOWN("md", "text/markdown"),
    JSON("json", "application/json"),
}

data class UiState(
    val scanning: Boolean = false,
    val apkComparison: ApkComparison = ApkComparison.NotRun,
    val total: Int = 0,
    /** Results by check id: the scan in progress, or the last one once [scanning] is false. */
    val findings: Map<String, Finding> = emptyMap(),
    /** The last finished scan; null until the first one finishes. */
    val result: ScanResult? = null,
    val device: DeviceSummary? = null,
    /** Null until first read. */
    val network: Reading<NetworkSnapshot?>? = null,
    val permissions: Reading<PermissionOverview>? = null,
    val refreshingTools: Boolean = false,
    /** Grants held right now; a scan uses what was held when it started. */
    val grants: Set<Grant> = emptySet(),
    /** Ids of checks the user muted: they still run, but the score and counts leave them out. */
    val muted: Set<String> = emptySet(),
    /** Packages of apps the user trusts: every check still lists them, but none counts them. */
    val trusted: Set<String> = emptySet(),
    /** Missing, legacy or changed signers. These exceptions are inactive. */
    val inactiveTrust: Set<String> = emptySet(),
    /** Labels of the [trusted] apps by package; the package name when the app is gone. */
    val trustedLabels: Map<String, String> = emptyMap(),
    /** Null until first read. */
    val shizuku: ShizukuStatus? = null,
    /** Null until first read. */
    val root: RootStatus? = null,
    /** Reports leave out IP addresses, DNS and proxy servers and trusted computers; on by default. */
    val hidePersonal: Boolean = true,
    /** Private report history, loaded from disk independently of scheduled scans. */
    val reportHistory: ReportHistory? = null,
    val reportHistoryUnavailable: Boolean = false,
    /** The last completed full foreground scan, and the saved scan it should be compared with. */
    val currentReportScan: ReportSnapshot? = null,
    val previousReportScan: ReportSnapshot? = null,
    /** Original result of the full scan, before any check is re-read or muted from the dashboard. */
    internal val completedReportResult: ScanResult? = null,
    /** How often Droynis scans in the background; off by default. */
    val schedule: ScanInterval = ScanInterval.OFF,
    /** Every scheduled scan notifies; off by default, and the only thing that asks for the permission. */
    val notify: Boolean = false,
    /** The notification lists the changes; otherwise only the score and the previous one. */
    val verbose: Boolean = true,
    /** Whether Android lets Droynis post notifications. */
    val notificationsAllowed: Boolean = true,
    /** When the last scheduled scan finished, in epoch milliseconds; null before the first. */
    val lastScheduledScan: Long? = null,
    /** What the last scheduled scan found, e.g. "Score 78/100, 1 new problem"; null without a score. */
    val lastScheduledResult: String? = null,
    /** A scheduled scan started from the app ("Run one now") is running. */
    val runningScheduledScan: Boolean = false,
    /** Android restricts Droynis in the background, so scheduled scans wait until the app opens. */
    val backgroundRestricted: Boolean = false,
    /** The last scheduled scan ran late, or the next one is overdue. */
    val scheduleLate: Boolean = false,
    /** This version's changelog, shown once after an update; null when there is nothing to show. */
    val whatsNew: String? = null,
) {
    val done: Int get() = findings.size
}

class DroynisViewModel(application: Application) : AndroidViewModel(application) {

    // Shared with scheduled scans in this process, so the two never run separate shells.
    private val platform = SharedPlatform.acquire(application)
    private val prefs = application.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val schedule = ScheduleSettings(application)

    // Each tier module contributes its registry here; checks above the detected tier show as N/A.
    private val checks = allChecks(platform)
    private val scanner = Scanner()

    /** Every check in display order, whether or not it has run. */
    val catalog: List<CheckSpec> = checks.map { it.spec }

    private val _state = MutableStateFlow(
        UiState(
            total = checks.size,
            muted = readMuted(),
            hidePersonal = prefs.getBoolean(KEY_HIDE_PERSONAL, true),
            schedule = schedule.interval,
            notify = schedule.notify,
            verbose = schedule.verbose,
            notificationsAllowed = ScanNotifier.canNotify(application),
            lastScheduledScan = schedule.lastRun,
            lastScheduledResult = scheduledResult(schedule.lastScore, schedule.lastNewIssues),
            backgroundRestricted = ScheduledScans.backgroundRestricted(application),
            scheduleLate = schedule.late(System.currentTimeMillis()),
            whatsNew = WhatsNew.pending(application, prefs),
            // Build constants only, so the dashboard's device card is filled from the start.
            device = platform.build.device(),
        ),
    )
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val _themeMode = MutableStateFlow(readThemeMode())
    val themeMode: StateFlow<ThemeMode> = _themeMode.asStateFlow()

    private val _accent = MutableStateFlow(readAccent())
    val accent: StateFlow<ThemeAccent> = _accent.asStateFlow()

    // Read from the package manager, not saved: the enabled launcher entry is the setting itself.
    private val _appIcon = MutableStateFlow(AppIcon.current(application))
    val appIcon: StateFlow<AppIcon> = _appIcon.asStateFlow()

    /** One icon switch at a time. */
    private val appIconLock = Mutex()
    private val trustLock = Mutex()

    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 4)

    /** One-off messages for the snackbar. */
    val messages: SharedFlow<String> = _messages.asSharedFlow()

    private val reportHistoryLoaded = viewModelScope.launch(Dispatchers.IO) {
        try {
            ReportHistoryStore.update(application) { it }
        } catch (_: IOException) {
            _state.update { if (it.reportHistory == null) it.copy(reportHistoryUnavailable = true) else it }
        }
    }

    private var scanJob: Job? = null
    private var comparisonJob: Job? = null
    private var initialScanStarted = false

    /** Whether Droynis already scanned again for the Shizuku that runs now. */
    private var rescannedForShizuku = false

    /** Shizuku started or stopped, answered the permission request, or connected the shell. */
    private val onShizukuChanged: () -> Unit = {
        viewModelScope.launch {
            if (!initialScanStarted) return@launch
            val status = refreshShizuku()
            when (status.state) {
                // Shizuku just became usable (started, or Droynis was allowed): scan so its checks run.
                ShizukuState.ALLOWED -> if (!rescannedForShizuku) {
                    rescannedForShizuku = true
                    scan()
                }
                ShizukuState.NOT_RUNNING, ShizukuState.NOT_INSTALLED -> rescannedForShizuku = false
                else -> Unit
            }
        }
    }

    init {
        platform.root.enabled = prefs.getBoolean(KEY_ROOT, false)
        platform.shizuku.addListener(onShizukuChanged)
        viewModelScope.launch {
            ReportHistoryStore.history.filterNotNull().collect { history ->
                _state.update { it.copy(reportHistory = history, reportHistoryUnavailable = false) }
            }
        }
    }

    /** Called when the dashboard has drawn, so the first audit does not compete with startup. */
    fun startInitialScan() {
        if (initialScanStarted) return
        initialScanStarted = true
        val application = getApplication<Application>()
        scan()
        // Brings the schedule back after a force stop, which cancels it; a matching job is left alone.
        val interval = schedule.interval
        if (interval != ScanInterval.OFF) {
            viewModelScope.launch(Dispatchers.IO) { ScheduledScans.apply(application, interval) }
        }
        // The Device screen's permission overview loads the label of every app, which needs the same
        // package manager and resource locks as the scan's checks: started together, it slows the
        // first scan. Read it once the first scan is done; the Device screen also refreshes itself
        // whenever it opens.
        val firstScan = scanJob
        viewModelScope.launch {
            firstScan?.join()
            refreshTools()
        }
    }

    override fun onCleared() {
        platform.shizuku.removeListener(onShizukuChanged)
        SharedPlatform.release(platform)
    }

    /** Optional local file. No persisted URI permission, indicator list, report field or score change. */
    fun compareApks(uri: Uri) {
        if (_state.value.scanning || _state.value.result == null) return
        clearApkComparison()
        val app = getApplication<Application>()
        _state.update { it.copy(apkComparison = ApkComparison.Running(0, 0)) }
        comparisonJob = viewModelScope.launch {
            val result = try {
                withContext(Dispatchers.IO) {
                    if (uri.scheme != ContentResolver.SCHEME_CONTENT) return@withContext ApkComparison.Unavailable
                    val input = app.contentResolver.openInputStream(uri) ?: return@withContext ApkComparison.Unavailable
                    val hashes = input.use { ApkHashes.read(it) } ?: return@withContext ApkComparison.InvalidList
                    hashes.compare(installedBaseApks(app)) { done, total ->
                        withContext(Dispatchers.Main.immediate) {
                            _state.update { it.copy(apkComparison = ApkComparison.Running(done, total)) }
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ApkComparison.Unavailable
            }
            _state.update { it.copy(apkComparison = result) }
        }
    }

    fun clearApkComparison() {
        comparisonJob?.cancel()
        comparisonJob = null
        _state.update { it.copy(apkComparison = ApkComparison.NotRun) }
    }

    fun scan(rememberForReports: Boolean = false) {
        clearApkComparison()
        val previous = scanJob
        previous?.cancel()
        // Off the main thread from start to end: when the app opens, the main thread is busy drawing
        // the first frame, and every step of the scan would otherwise wait for it. The state is a
        // StateFlow, safe to update from any thread.
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            // Let a cancelled scan close its root shell first, so it can't close this scan's.
            previous?.join()
            val started = TimeSource.Monotonic.markNow()
            // Starting the Shizuku shell can take a few seconds, so show the scan as running first.
            _state.update { it.copy(scanning = true, findings = emptyMap()) }
            // A scheduled scan may be running on the same platform: wait for it to finish.
            val context = SharedPlatform.scanLock.withLock {
                val trusted = verifiedTrust()
                val scanContext = platform.newScanContext().copy(trustedApps = trusted)
                // Read after newScanContext, which connects Shizuku and opens root, and shown in one update.
                val shizuku = platform.shizuku.status()
                val root = platform.root.status()
                _state.update { it.copy(grants = scanContext.capabilities.grants, shizuku = shizuku, root = root) }
                try {
                    scanner.scan(checks, scanContext).collect { finding ->
                        _state.update { it.copy(findings = it.findings + (finding.spec.id to finding)) }
                    }
                } finally {
                    // The root shell lives only as long as a scan, even a cancelled one.
                    withContext(NonCancellable) { platform.scanFinished() }
                }
                scanContext
            }
            // Cosmetic only: a scan takes a fraction of a second, too short to see that it ran.
            delay(MIN_VISIBLE_SCAN - started.elapsedNow())
            val findings = catalog.mapNotNull { _state.value.findings[it.id] }
            val result = ScanResult(context, findings, HardeningIndex.of(findings, _state.value.muted))
            completeReportScan(result, rememberForReports)
            // What the next scheduled scan compares against: the results the user has seen.
            _state.value.result?.let { recordBaseline(it) }
        }
    }

    private suspend fun completeReportScan(result: ScanResult, rememberForReports: Boolean) {
        reportHistoryLoaded.join()
        val current = ReportSnapshot.of(result, schedule.snapshotKey)
        var previous: ReportSnapshot? = null
        try {
            ReportHistoryStore.update(getApplication()) { history ->
                previous = history.latest
                if (history.rememberPrevious && (rememberForReports || history.latest == null)) {
                    history.copy(latest = current)
                } else {
                    history
                }
            }
        } catch (_: IOException) {
            if (previous != null || _state.value.reportHistory?.rememberPrevious == true) {
                message(R.string.report_history_write_failed)
            }
        }
        _state.update {
            it.copy(
                scanning = false,
                result = result.copy(index = HardeningIndex.of(result.findings, it.muted)),
                currentReportScan = current,
                previousReportScan = previous.takeIf { ReportHistoryStore.history.value?.rememberPrevious == true },
                completedReportResult = result,
            )
        }
    }

    /** Re-reads the device, network, permission and grant facts shown on the Device screen. */
    fun refreshTools() {
        if (_state.value.refreshingTools) return
        _state.update { it.copy(refreshingTools = true) }
        viewModelScope.launch {
            val device = withContext(Dispatchers.IO) { platform.build.device() }
            val network = withContext(Dispatchers.IO) { platform.network.activeNetwork() }
            val permissions = withContext(Dispatchers.IO) { platform.permissionAudit.overview() }
            val grants = withContext(Dispatchers.IO) { platform.detectGrants() }
            refreshShizuku()
            refreshRoot()
            refreshSchedule()
            _state.update {
                it.copy(
                    device = device,
                    network = network,
                    permissions = permissions,
                    grants = grants,
                    refreshingTools = false,
                )
            }
        }
    }

    /** Shows Shizuku's dialog asking to allow Droynis; once allowed, Droynis scans again. */
    fun requestShizuku() {
        viewModelScope.launch {
            val shown = withContext(Dispatchers.IO) { platform.shizuku.requestPermission() }
            if (!shown) message(R.string.shizuku_not_reachable)
        }
    }

    /** Turns the root tier on and scans, so the root manager asks the user. */
    fun enableRoot() {
        prefs.edit().putBoolean(KEY_ROOT, true).apply()
        platform.root.enabled = true
        viewModelScope.launch {
            scan()
            scanJob?.join()
            if (refreshRoot().state != RootState.GRANTED) message(R.string.root_not_granted)
        }
    }

    /**
     * Turns the root tier off: Droynis runs su no more. Scans again, so the root checks show as N/A
     * instead of keeping the results root read, on screen and in reports.
     */
    fun disableRoot() {
        prefs.edit().putBoolean(KEY_ROOT, false).apply()
        viewModelScope.launch {
            withContext(Dispatchers.IO) { platform.root.disable() }
            refreshRoot()
            message(R.string.root_turned_off)
            scan()
        }
    }

    private suspend fun refreshRoot(): RootStatus {
        val (status, grants) = withContext(Dispatchers.IO) { platform.root.status() to platform.detectGrants() }
        _state.update { if (it.scanning) it.copy(root = status) else it.copy(root = status, grants = grants) }
        return status
    }

    /** Re-reads Shizuku's state and the grants it brings. */
    private suspend fun refreshShizuku(): ShizukuStatus {
        val (status, grants) = withContext(Dispatchers.IO) { platform.shizuku.status() to platform.detectGrants() }
        // A running scan keeps the grants it started with.
        _state.update { if (it.scanning) it.copy(shizuku = status) else it.copy(shizuku = status, grants = grants) }
        return status
    }

    /** Mutes or unmutes one check. The score updates at once; no new scan is needed. */
    fun setMuted(checkId: String, muted: Boolean) {
        saveMuted(if (muted) _state.value.muted + checkId else _state.value.muted - checkId)
        message(if (muted) R.string.check_muted else R.string.check_unmuted)
    }

    /** Unmutes every check at once. */
    fun unmuteAll() {
        if (_state.value.muted.isEmpty()) return
        saveMuted(emptySet())
        message(R.string.all_unmuted)
    }

    private fun saveMuted(ids: Set<String>) {
        prefs.edit().putStringSet(KEY_MUTED, ids).apply()
        _state.update { state ->
            state.copy(
                muted = ids,
                result = state.result?.let { it.copy(index = HardeningIndex.of(it.findings, ids)) },
            )
        }
    }

    fun setTrusted(packageName: String, trusted: Boolean) = changeTrust(packageName, trusted)

    fun untrustAll() = changeTrust(null, false)

    private fun changeTrust(pkg: String?, trusted: Boolean) {
        viewModelScope.launch {
            trustLock.withLock {
                val app = getApplication<Application>()
                val saved = withContext(Dispatchers.IO) {
                    if (pkg == null) {
                        AppTrust.clear(app)
                        true
                    } else AppTrust.set(app, pkg, trusted)
                }
                if (!saved) {
                    message(R.string.trust_unavailable)
                    return@withLock
                }
                message(when {
                    pkg == null -> R.string.all_untrusted
                    trusted -> R.string.app_trusted
                    else -> R.string.app_untrusted
                })
                recheckTrust()
            }
        }
    }

    /** Called under the shared scan lock, off the UI thread, including for partial rechecks. */
    private fun verifiedTrust(): Set<String> {
        val verified = AppTrust.verified(getApplication())
        val labels = (verified.active + verified.inactive).associateWith { platform.packages.label(it) }
        _state.update { it.copy(trusted = verified.active, inactiveTrust = verified.inactive, trustedLabels = labels) }
        return verified.active
    }

    /** Ids of the checks whose last result lists one of [packages] as an app it counts or trusts. */
    private fun checksListing(packages: Set<String>): Set<String> =
        _state.value.findings.values
            .filter { finding -> finding.evidence.any { it.trust in TRUSTABLE && it.packageName in packages } }
            .mapTo(HashSet()) { it.spec.id }

    /** Refresh every affected check, even when only the installer was trusted. */
    private fun recheckTrust() {
        if (_state.value.scanning || _state.value.result == null) {
            scan()
            return
        }
        val previous = scanJob
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            // Let an earlier recheck close its root shell first, so it can't close this one's.
            previous?.join()
            val fresh = HashMap<String, Finding>()
            // Like a full scan, it waits for a scheduled scan on the same platform to finish.
            val context = SharedPlatform.scanLock.withLock {
                val trusted = verifiedTrust()
                val scanContext = platform.newScanContext().copy(trustedApps = trusted)
                try {
                    val old = _state.value.result?.context?.trustedApps.orEmpty()
                    val changed = (old - trusted) + (trusted - old)
                    val affected = checksListing(changed) + "SUSP-5004"
                    val subset = checks.filter { it.spec.id in affected }
                    scanner.scan(subset, scanContext).collect { fresh[it.spec.id] = it }
                } finally {
                    withContext(NonCancellable) { platform.scanFinished() }
                }
                scanContext
            }
            _state.update { state ->
                val findings = state.findings + fresh
                val result = state.result?.let { last ->
                    val ordered = catalog.mapNotNull { findings[it.id] }
                    last.copy(
                        // Reports list the trusted apps from the scan's context.
                        context = last.context.copy(trustedApps = context.trustedApps),
                        findings = ordered,
                        index = HardeningIndex.of(ordered, state.muted),
                    )
                }
                state.copy(findings = findings, result = result)
            }
            // Trusting an app is the user's choice, not a change for the next scheduled scan to report.
            _state.value.result?.let { recordBaseline(it) }
        }
    }

    /** Whether saved, shared and copied reports leave out personal details. */
    fun setHidePersonal(hide: Boolean) {
        prefs.edit().putBoolean(KEY_HIDE_PERSONAL, hide).apply()
        _state.update { it.copy(hidePersonal = hide) }
        message(if (hide) R.string.personal_hidden else R.string.personal_included)
    }

    fun setRememberPreviousScan(enabled: Boolean) = editReportHistory { history, state ->
        if (enabled == history.rememberPrevious) history
        else history.copy(rememberPrevious = enabled, latest = state.currentReportScan.takeIf { enabled })
    }

    fun setArchiveScheduledScans(enabled: Boolean) = editReportHistory { history, _ ->
        history.copy(archiveScheduled = enabled)
    }

    fun saveReportBaseline(name: String, replaceId: String?, scanTime: Long) =
        editReportHistory { history, state ->
            val label = name.trim()
            val result = state.completedReportResult
            if (state.scanning || result == null || state.currentReportScan?.scan?.takenAt != scanTime || label.isEmpty() ||
                label.length > ReportHistory.MAX_NAME_LENGTH
            ) {
                message(R.string.report_history_scan_changed)
                return@editReportHistory history
            }
            val baselines = history.baselines
            val replaceIndex = baselines.indexOfFirst { it.id == replaceId }
            val slotAvailable = if (replaceId == null) history.hasFreeSlot else replaceIndex >= 0
            if (!slotAvailable) {
                message(R.string.report_history_archive_changed)
                return@editReportHistory history
            }
            val facts = reportFacts(state.device ?: platform.build.device())
            val baseline = ReportBaseline.capture(label, result, facts, schedule.snapshotKey)
            history.copy(baselines = if (replaceIndex < 0) baselines + baseline else {
                baselines.toMutableList().apply { set(replaceIndex, baseline) }
            })
        }

    fun renameReportBaseline(id: String, name: String) = editReportHistory { history, _ ->
        val label = name.trim()
        if (label.isEmpty() || label.length > ReportHistory.MAX_NAME_LENGTH) history
        else history.copy(baselines = history.baselines.map { if (it.id == id) it.copy(name = label) else it })
    }

    fun deleteReportBaseline(id: String) = editReportHistory { history, _ ->
        history.copy(baselines = history.baselines.filterNot { it.id == id })
    }

    fun deleteAllReportBaselines() = editReportHistory { history, _ ->
        history.copy(baselines = emptyList())
    }

    private fun editReportHistory(change: (ReportHistory, UiState) -> ReportHistory) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                ReportHistoryStore.update(getApplication()) { history -> change(history, _state.value) }
                if (ReportHistoryStore.history.value?.rememberPrevious == false) {
                    _state.update { it.copy(previousReportScan = null) }
                }
            } catch (_: IOException) {
                message(R.string.report_history_write_failed)
            }
        }
    }

    /** The "What's new" dialog was closed: not shown again for this version. */
    fun dismissWhatsNew() {
        WhatsNew.markSeen(prefs)
        _state.update { it.copy(whatsNew = null) }
    }

    /** Turns the scheduled scan on, changes how often it runs, or turns it off. */
    fun setSchedule(interval: ScanInterval) {
        schedule.interval = interval
        _state.update { it.copy(schedule = interval) }
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            if (!ScheduledScans.apply(app, interval)) message(R.string.schedule_failed)
            if (interval == ScanInterval.OFF) {
                // Nothing of the scans is kept while no schedule needs it.
                ScanHistory.clear(app)
            } else {
                // The first scheduled scan compares against the results on screen now.
                _state.value.result?.let { recordBaseline(it) }
            }
            // A new job, or none, starts its timing afresh.
            refreshSchedule()
        }
    }

    /** Turns scheduled scan notifications on or off; the activity asks for the permission first. */
    fun setNotify(on: Boolean) {
        schedule.notify = on
        _state.update { it.copy(notify = on) }
    }

    /** A detailed notification, or only the score and the previous one. */
    fun setVerbose(verbose: Boolean) {
        schedule.verbose = verbose
        _state.update { it.copy(verbose = verbose) }
    }

    /**
     * Runs a scheduled scan now, to see what one does: with notifications on it notifies, with them
     * off its result shows in the snackbar.
     */
    fun runScheduledScan() {
        if (_state.value.runningScheduledScan) return
        _state.update { it.copy(runningScheduledScan = true) }
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val summary = ScheduledScans.runScan(app)
                when {
                    summary.archiveWriteFailed -> message(R.string.report_history_write_failed)
                    !schedule.notify -> scheduledResult(summary.score, summary.newIssues)?.let { _messages.tryEmit(it) }
                    !ScanNotifier.canNotify(app) -> message(R.string.schedule_notifications_off)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                message(R.string.schedule_run_failed)
            } finally {
                _state.update { it.copy(runningScheduledScan = false) }
                refreshSchedule()
            }
        }
    }

    /**
     * Re-reads whether Droynis may notify and run in the background, when the last scheduled scan ran,
     * what it found, and whether scans run late.
     */
    fun refreshSchedule() {
        val app = getApplication<Application>()
        val result = scheduledResult(schedule.lastScore, schedule.lastNewIssues)
        val late = schedule.late(System.currentTimeMillis())
        _state.update {
            it.copy(
                notificationsAllowed = ScanNotifier.canNotify(app),
                lastScheduledScan = schedule.lastRun,
                lastScheduledResult = result,
                backgroundRestricted = ScheduledScans.backgroundRestricted(app),
                scheduleLate = late,
            )
        }
    }

    /** "Score 78/100, 1 new problem" or "Score 78/100, nothing got worse"; null without a score. */
    private fun scheduledResult(score: Int?, newIssues: Int): String? {
        if (score == null) return null
        val res = getApplication<Application>().resources
        return if (newIssues == 0) {
            res.getString(R.string.schedule_result_unchanged, score)
        } else {
            res.getQuantityString(R.plurals.schedule_result_new_issues, newIssues, score, newIssues)
        }
    }

    private fun recordBaseline(result: ScanResult) {
        if (schedule.interval == ScanInterval.OFF) return
        val snapshot = ScanSnapshot.of(result.findings, result.index.score, System.currentTimeMillis(), schedule.snapshotKey)
        ScanHistory.record(getApplication(), snapshot)
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.edit().putString(KEY_THEME, mode.name).apply()
        _themeMode.value = mode
    }

    fun setAccent(accent: ThemeAccent) {
        prefs.edit().putString(KEY_ACCENT, accent.name).apply()
        _accent.value = accent
    }

    /** Switches the launcher icon; the launcher may take a few seconds to show it. */
    fun setAppIcon(icon: AppIcon) {
        if (icon == _appIcon.value) return
        _appIcon.value = icon
        val app = getApplication<Application>()
        viewModelScope.launch(Dispatchers.IO) {
            appIconLock.withLock {
                // Quick taps may get here out of order, so each switch applies the latest pick.
                if (!AppIcon.apply(app, _appIcon.value)) {
                    _appIcon.value = AppIcon.current(app)
                    message(R.string.app_icon_failed)
                }
            }
        }
    }

    /** The last finished scan as a report, or null before the first one finishes. */
    fun report(format: ReportFormat): String? {
        val result = _state.value.result ?: return null
        val facts = reportFacts(_state.value.device ?: platform.build.device())
        val render = when (format) {
            ReportFormat.MARKDOWN -> MarkdownReport::render
            ReportFormat.JSON -> JsonReport::render
        }
        return render(result.context, result.findings, result.index, facts, BuildConfig.VERSION_NAME, _state.value.hidePersonal)
    }

    /** e.g. droynis-report-2026-10-05-1402.json, so several scans a day sort and never collide. */
    fun reportFileName(format: ReportFormat): String {
        val time = _state.value.result?.context?.startedAt ?: ZonedDateTime.now()
        return "droynis-report-${time.format(FILE_TIME)}.${format.extension}"
    }

    /** Writes the report to a document the user picked. */
    fun writeReport(uri: Uri, format: ReportFormat) {
        val text = report(format) ?: return
        viewModelScope.launch {
            saveReportDocument(uri, text)
        }
    }

    fun savedReportFileName(id: String): String? =
        ReportHistoryStore.history.value?.baselines?.firstOrNull { it.id == id }?.exportFileName()

    fun writeSavedReport(uri: Uri, id: String) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                ReportHistoryStore.update(getApplication()) { it }
                val baseline = ReportHistoryStore.history.value?.baselines?.firstOrNull { it.id == id }
                if (baseline == null) message(R.string.report_history_export_missing)
                else saveReportDocument(uri, baseline.exportJson())
            } catch (_: IOException) {
                message(R.string.report_save_failed)
            }
        }
    }

    private suspend fun saveReportDocument(uri: Uri, text: String) {
        val resolver = getApplication<Application>().contentResolver
        val saved = withContext(Dispatchers.IO) {
            val bytes = text.toByteArray()
            // "wt" truncates an existing document, while some providers only accept "w".
            write(resolver, uri, "wt", bytes) || write(resolver, uri, "w", bytes)
        }
        message(if (saved) R.string.report_saved else R.string.report_save_failed)
    }

    /** False on any failure: a document provider's own exception must not crash the app. */
    private fun write(resolver: ContentResolver, uri: Uri, mode: String, bytes: ByteArray): Boolean =
        try {
            resolver.openOutputStream(uri, mode)?.use { it.write(bytes) } != null
        } catch (e: IOException) {
            false
        } catch (e: SecurityException) {
            false
        } catch (e: IllegalArgumentException) {
            false // e.g. a provider that rejects the mode
        } catch (e: UnsupportedOperationException) {
            false
        }

    fun message(resId: Int) {
        _messages.tryEmit(getApplication<Application>().getString(resId))
    }

    /**
     * Ids of checks that no longer exist are dropped, so a removed check can't stay muted. A check
     * that moved to another category stays muted under its new id ([CheckSpec.RENAMED]), which is
     * saved so the old id doesn't linger.
     */
    private fun readMuted(): Set<String> {
        val known = catalog.mapTo(HashSet()) { it.id }
        val stored = prefs.getStringSet(KEY_MUTED, null).orEmpty()
        val muted = stored.map { CheckSpec.currentId(it) }.filterTo(HashSet()) { it in known }
        if (stored.any { it in CheckSpec.RENAMED }) prefs.edit().putStringSet(KEY_MUTED, muted).apply()
        return muted
    }

    private fun readThemeMode(): ThemeMode {
        val name = prefs.getString(KEY_THEME, null)
        return ThemeMode.entries.firstOrNull { it.name == name } ?: ThemeMode.SYSTEM
    }

    private fun readAccent(): ThemeAccent {
        val name = prefs.getString(KEY_ACCENT, null)
        return ThemeAccent.entries.firstOrNull { it.name == name && it.available } ?: ThemeAccent.TEAL
    }

    companion object {
        // Scheduled scans read the same file.
        internal const val PREFS = "settings"
        private const val KEY_THEME = "theme"
        private const val KEY_ACCENT = "accent"
        internal const val KEY_MUTED = "muted_checks"

        /** Evidence whose result changes with trust; a NOT_COUNTED app never counts anyway. */
        private val TRUSTABLE = setOf(Trust.COUNTED, Trust.TRUSTED)
        private const val KEY_HIDE_PERSONAL = "hide_personal"
        internal const val KEY_ROOT = "root_tier"
        private val MIN_VISIBLE_SCAN = 700.milliseconds

        private val FILE_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmm")

        /** Device facts for reports: deliberately no serial number, IMEI, phone number or account. */
        fun reportFacts(device: DeviceSummary): List<DeviceFact> = listOfNotNull(
            DeviceFact("manufacturer", "Manufacturer", device.manufacturer),
            DeviceFact("model", "Model", device.model),
            DeviceFact("androidVersion", "Android", "${device.androidVersion} (API ${device.sdkInt})"),
            DeviceFact("securityPatch", "Security patch", device.securityPatch),
            DeviceFact("buildId", "Build", device.buildId),
            DeviceFact("buildType", "Build type", "${device.buildType} (${device.buildTags})"),
            device.kernel?.let { DeviceFact("kernel", "Kernel", it) },
        )
    }
}
