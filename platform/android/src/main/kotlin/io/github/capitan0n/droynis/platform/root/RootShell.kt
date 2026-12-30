package io.github.capitan0n.droynis.platform.root

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.provider.Telephony
import io.github.capitan0n.droynis.checks.adb.HotspotDump
import io.github.capitan0n.droynis.checks.base.StorageLayout
import io.github.capitan0n.droynis.checks.root.LSPosedCheck
import io.github.capitan0n.droynis.checks.root.MagiskStrings
import io.github.capitan0n.droynis.checks.root.MmsAutoDownloadSetting
import io.github.capitan0n.droynis.checks.root.PremiumSmsCheck
import io.github.capitan0n.droynis.checks.root.ProcNet
import io.github.capitan0n.droynis.checks.root.QuickShareCheck
import io.github.capitan0n.droynis.checks.root.QuickSharePrefs
import io.github.capitan0n.droynis.checks.root.RootManager
import io.github.capitan0n.droynis.checks.root.RootModules
import io.github.capitan0n.droynis.checks.root.RootShellProbe
import io.github.capitan0n.droynis.checks.root.TrustedComputersCheck
import io.github.capitan0n.droynis.checks.root.WirelessDebuggingNetworksCheck
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.platform.HARDENING_COMMAND
import io.github.capitan0n.droynis.platform.SHELL_DUMPSYS_COMMANDS
import io.github.capitan0n.droynis.platform.ShellAccess
import io.github.capitan0n.droynis.platform.TelephonyReader
import io.github.capitan0n.droynis.platform.UsageReader
import io.github.capitan0n.droynis.platform.probe
import io.github.capitan0n.droynis.platform.readDumpsys
import java.io.File
import java.io.IOException
import java.io.Writer
import java.util.UUID
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Where the root tier stands for Droynis. */
enum class RootState {
    /** Off in Droynis, the default: su is never run. */
    OFF,

    /** Turned on; the root manager is asked at the next scan. */
    ON,

    /** The last root shell ran as root. */
    GRANTED,

    /** The root manager refused, or didn't answer in time. */
    DENIED,

    /** There is no su to run. */
    NO_SU,
}

data class RootStatus(
    val state: RootState,
    /** The root manager root itself reported, once a shell ran. */
    val manager: RootManager? = null,
    /** A root manager app Droynis can see without root, by name. */
    val managerApp: String? = null,
    /** An su file Droynis can see without root. */
    val suVisible: Boolean = false,
    /** Why the last attempt failed. */
    val error: String? = null,
)

/**
 * The opt-in root tier: a root shell from `su`, opened for a scan and closed after it, that runs
 * only the fixed, read-only commands below. Nothing outside this class chooses a command or a
 * path; the only arguments, a settings table and key, are checked against a fixed set and a strict
 * pattern.
 */
class RootShell(context: Context) : RootShellProbe, ShellAccess {

    private val app = context.applicationContext
    private val lock = Any()

    /** The user turned the root tier on in Droynis. Until then su is never run. */
    @Volatile
    var enabled = false

    @Volatile
    private var session: Session? = null

    // Cleared with the root session, never reused across scans. Guarded by lock.
    private var configBatch: Map<String, String?>? = null

    @Volatile
    private var lastResult: RootState? = null

    @Volatile
    private var lastError: String? = null

    @Volatile
    private var detected: RootManager? = null

    override val isReady: Boolean get() = session?.alive == true

    /** Root is on and the last shell ran as root, so the root checks can run. */
    val granted: Boolean get() = enabled && lastResult == RootState.GRANTED

    /** The root tier's state, without running su. */
    fun status(): RootStatus {
        val state = if (!enabled) RootState.OFF else lastResult ?: RootState.ON
        return RootStatus(
            state = state,
            manager = detected,
            managerApp = MANAGER_APPS.entries.firstOrNull { app.packageManager.getLaunchIntentForPackage(it.key) != null }?.value,
            suVisible = SU_PATHS.any { File(it).exists() },
            error = lastError.takeIf { state == RootState.DENIED || state == RootState.NO_SU },
        )
    }

    /**
     * Opens the root shell if root is on. The first time, the root manager asks the user, so this
     * waits up to [timeoutMillis]; never call it on the main thread.
     */
    fun open(timeoutMillis: Long = OPEN_TIMEOUT_MILLIS): Boolean {
        if (!enabled) return false
        synchronized(lock) {
            if (session?.alive == true) return true
            val started = try {
                Session.start()
            } catch (e: IOException) {
                lastResult = RootState.NO_SU
                lastError = e.message
                return false
            }
            when (val id = started.run(ID, timeoutMillis)) {
                is Session.Result.Done -> if (id.exit != 0 || id.output.trim() != "0") {
                    started.close()
                    lastResult = RootState.DENIED
                    lastError = "su answered as uid ${id.output.trim().take(20)}, not as root"
                    return false
                }
                is Session.Result.Failed -> {
                    started.close()
                    lastResult = RootState.DENIED
                    lastError = id.reason
                    return false
                }
            }
            session = started
            configBatch = null
            lastResult = RootState.GRANTED
            lastError = null
            detected = (started.run(MANAGER, COMMAND_TIMEOUT_MILLIS) as? Session.Result.Done)?.let { managerOf(it.output) }
            return started.alive
        }
    }

    /** Ends the root shell. Root stays on for the next scan. */
    fun close() {
        synchronized(lock) {
            session?.close()
            session = null
            configBatch = null
        }
    }

    /** Turns root off, ends the shell and forgets the last result. */
    fun disable() {
        enabled = false
        close()
        lastResult = null
        lastError = null
    }

    override fun adbKeys(): Reading<String?> =
        read("cat ${TrustedComputersCheck.ADB_KEYS}", ifExists(TrustedComputersCheck.ADB_KEYS)) { exit, output, source ->
            when (exit) {
                0 -> Reading.Value(output, source)
                MISSING -> Reading.Value(null, source)
                else -> failed(exit, output, source)
            }
        }

    override fun adbWifiKeystore(): Reading<String?> =
        read("read ${WirelessDebuggingNetworksCheck.KEYSTORE}", ADB_WIFI_KEYSTORE) { exit, output, source ->
            when (exit) {
                0 -> Reading.Value(output, source)
                MISSING -> Reading.Value(null, source)
                else -> Reading.Unavailable("keystore read or conversion failed (exit $exit)", source)
            }
        }

    override fun modules(): Reading<String> =
        read("list /data/adb/modules", MODULES) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun manager(): Reading<RootManager> {
        detected?.let { return Reading.Value(it, Source("su: root manager", Grant.ROOT)) }
        return read("root manager", MANAGER) { exit, output, source ->
            if (exit == 0) Reading.Value(managerOf(output), source) else failed(exit, output, source)
        }
    }

    override fun magiskVersion(): Reading<Int> = synchronized(lock) {
        val shell = session?.takeIf { it.alive }
        shell?.magiskVersion ?: read("magisk -V", "magisk -V") { exit, output, source ->
            val version = output.trim().toIntOrNull()
            if (exit == 0 && version != null && version > 0) {
                Reading.Value(version, source).also { shell?.magiskVersion = it }
            } else Reading.Unavailable("could not identify the Magisk daemon version", source)
        }
    }

    override fun magiskPolicies(): Reading<String> =
        read("magisk --sqlite", MAGISK_POLICIES) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun magiskSettings(): Reading<String> =
        read("magisk --sqlite (settings)", MAGISK_SETTINGS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    /** Read only Magisk's manager identity. Never identify a package by its visible label. */
    fun hiddenManagerPackage(): String? {
        if (detected != RootManager.MAGISK) return null
        return (magiskStrings() as? Reading.Value)?.value?.let(MagiskStrings::hiddenManager)
    }

    override fun magiskStrings(): Reading<String> {
        if ((magiskVersion() as? Reading.Value)?.value == 31100) {
            return Reading.Unsupported("Magisk 31.1 removed manager repackaging", Source("su: magisk -V", Grant.ROOT))
        }
        return read("magisk --sqlite (strings)", MAGISK_STRINGS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }
    }

    override fun zygiskDefault(): Reading<Boolean> {
        val command = "magisk -V && getprop ro.product.device && getprop ro.kernel.qemu && getprop ro.boot.qemu"
        return read("Magisk version and emulator properties", command) { exit, output, source ->
            val lines = output.lines()
            val version = lines.firstOrNull()?.toIntOrNull()
            val value = when {
                exit != 0 || lines.size != 4 || version == null -> null
                version in 25200..26400 -> false
                version in 28100..31100 && lines[1].isNotBlank() ->
                    lines[1].contains("vsoc") || lines[2] == "1" || lines[3] == "1"
                else -> null
            }
            if (value == null) Reading.Unavailable("unrecognized Magisk default", source) else Reading.Value(value, source)
        }
    }

    override fun tapjackingProtection(): Reading<Boolean> {
        val identity = magiskStrings()
        val source = Source("su: Magisk manager preferences", Grant.ROOT)
        if (identity !is Reading.Value) return Reading.Unavailable("manager identity unreadable", source)
        val pkg = if (identity.value.trim() in setOf("", "key=requester|value=", "key=requester|value=com.topjohnwu.magisk")) "com.topjohnwu.magisk" else
            MagiskStrings.hiddenManager(identity.value) ?: return Reading.Unavailable("unrecognized manager identity", source)
        if (pkg.length > 255 || '.' !in pkg || !LSPosedCheck.PACKAGE.matches(pkg)) {
            return Reading.Unavailable("invalid manager package", source)
        }
        @Suppress("DEPRECATION")
        val version = try {
            app.packageManager.getPackageInfo(pkg, 0).versionCode
        } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
            return Reading.Unavailable("manager is unavailable in this profile", source)
        }
        val user = Process.myUid() / PER_USER_RANGE
        val result = configReader("Magisk manager preferences", "tapjack $user $pkg $version")
        return when ((result as? Reading.Value)?.value?.trim()) {
            "true" -> Reading.Value(true, source)
            "false" -> Reading.Value(false, source)
            "no-switch" -> Reading.Unsupported("this Magisk manager has no interactive root prompts", source)
            else -> Reading.Unavailable("could not verify this manager version or its preferences", source)
        }
    }

    override fun lsposed(): Reading<String> {
        val result = batchedConfig("Hooking framework configuration and scopes", "lsposed")
        return if (result is Reading.Value && result.value.trim() == "absent") {
            Reading.Unsupported("no supported LSPosed or Vector installation found", result.source)
        } else result
    }

    fun usbDefault(): Reading<String> =
        batchedConfig("UsbManager.getScreenUnlockedFunctions()", "usb")

    override fun mmsAutoDownload(): Reading<List<MmsAutoDownloadSetting>> {
        val label = "AOSP Messaging MMS preferences"
        val source = Source("su: $label", Grant.ROOT)
        return probe(source) {
            val packages = app.packageManager
            if (!packages.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)) {
                return@probe Reading.Unsupported("This device has no mobile messaging hardware", source)
            }
            val pkg = Telephony.Sms.getDefaultSmsPackage(app)
                ?: return@probe Reading.Unavailable("the default SMS app could not be identified", source)
            if (pkg != RootConfigReader.AOSP_MESSAGING) {
                return@probe Reading.Unavailable("$pkg uses a messaging settings format Droynis does not support", source)
            }
            if (app.getSystemService(UserManager::class.java)?.isUserUnlocked != true) {
                return@probe Reading.Unavailable("the Android user is locked", source)
            }

            val resources = packages.getResourcesForApplication(pkg)
            @Suppress("DiscouragedApi") // These named resources belong to the installed SMS app.
            fun resource(name: String, type: String) = resources.getIdentifier(name, type, pkg)
            val mainKey = resource("auto_retrieve_mms_pref_key", "string")
            val roamingKey = resource("auto_retrieve_mms_when_roaming_pref_key", "string")
            val mainDefault = resource("auto_retrieve_mms_pref_default", "bool")
            val roamingDefault = resource("auto_retrieve_mms_when_roaming_pref_default", "bool")
            if (listOf(mainKey, roamingKey, mainDefault, roamingDefault).any { it == 0 } ||
                resources.getString(mainKey) != RootConfigReader.MMS_AUTO_RETRIEVE ||
                resources.getString(roamingKey) != RootConfigReader.MMS_AUTO_RETRIEVE_ROAMING
            ) {
                return@probe Reading.Unavailable("unrecognized AOSP Messaging settings format", source)
            }

            val user = Process.myUid() / PER_USER_RANGE
            val arguments = "mms $user ${resources.getBoolean(mainDefault)} ${resources.getBoolean(roamingDefault)}"
            when (val result = configReader(label, arguments)) {
                is Reading.Unsupported -> result
                is Reading.Unavailable -> result
                is Reading.Value -> {
                    val settings = parseMmsSettings(result.value)
                        ?: return@probe Reading.Unavailable("unrecognized MMS settings from the root reader", result.source)
                    Reading.Value(settings, result.source)
                }
            }
        }
    }

    private fun parseMmsSettings(output: String): List<MmsAutoDownloadSetting>? {
        if (output == "no-sims") return emptyList()
        val settings = output.lines().map { line ->
            val fields = line.split('\t')
            if (fields.size != 3) return null
            val id = fields[0].toIntOrNull()?.takeIf { it in 0 until Int.MAX_VALUE } ?: return null
            val enabled = fields[1].toBooleanStrictOrNull()
            val roaming = fields[2].toBooleanStrictOrNull()
            if ((enabled == null && fields[1] != "?") || (roaming == null && fields[2] != "?")) return null
            MmsAutoDownloadSetting(id, enabled, roaming)
        }.toList()
        return settings.takeIf { it.distinctBy(MmsAutoDownloadSetting::subscriptionId).size == it.size }
    }

    fun hotspotConfiguration(): Reading<HotspotDump.Hotspot> {
        return when (val read = batchedConfig("WifiManager.getSoftApConfiguration()", "hotspot")) {
            is Reading.Unavailable -> read
            is Reading.Unsupported -> read
            is Reading.Value -> {
                val fields = read.value.trim().split('\t')
                val security = fields.getOrNull(0)?.toIntOrNull()
                val password = fields.getOrNull(1)?.toBooleanStrictOrNull()
                val autoShutdown = fields.getOrNull(2)?.toBooleanStrictOrNull()
                val timeout = fields.getOrNull(3)?.toLongOrNull()
                val samsungDefault = fields.getOrNull(4)?.toIntOrNull()?.takeIf { it >= 0 }
                if (fields.size != 5 || security == null || password == null || autoShutdown == null || timeout == null) {
                    Reading.Unavailable("unrecognized saved hotspot settings", read.source)
                } else {
                    Reading.Value(HotspotDump.Hotspot(security, password, autoShutdown, timeout, samsungDefault), read.source)
                }
            }
        }
    }

    private fun batchedConfig(label: String, key: String): Reading<String> = synchronized(lock) {
        val user = Process.myUid() / PER_USER_RANGE
        val source = Source("su: $label", Grant.ROOT)
        // Android 11–13 need the root hotspot fallback and commonly need the USB fallback.
        // On newer devices the Wi-Fi dump already supplies the hotspot configuration.
        if (Build.VERSION.SDK_INT !in 30..33 || key !in CONFIG_BATCH_KEYS ||
            session?.alive != true) return@synchronized configReader(label, "$key $user")
        if (configBatch == null && key == "lsposed") {
            val batch = configReader("saved configuration batch", "config-batch $user")
            if (batch is Reading.Value) configBatch = parseRootConfigBatch(batch.value)
            if (configBatch == null) {
                // Incomplete or incompatible batch: never accept a partial result as a read.
                // The original command remains available if the root session is still alive.
                return@synchronized configReader(label, "$key $user")
            }
        }
        val cached = configBatch ?: return@synchronized configReader(label, "$key $user")
        cached[key]?.let { Reading.Value(it, source) }
            ?: Reading.Unavailable("root configuration reader could not read $key", source)
    }

    private fun configReader(label: String, arguments: String): Reading<String> {
        val apk = app.applicationInfo.sourceDir.orEmpty()
        val main = RootConfigReader::class.java.name
        if (!APK_PATH.matches(apk) || !CLASS_NAME.matches(main)) {
            return Reading.Unavailable("unexpected app path", Source("su: $label", Grant.ROOT))
        }
        // The helper's stdout is a protocol. Runtime startup diagnostics belong on stderr.
        val command = "CLASSPATH='$apk' /system/bin/app_process /system/bin $main $arguments 2>/dev/null"
        return read(label, command, TELEPHONY_TIMEOUT_MILLIS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else Reading.Unavailable("root reader failed (exit $exit)", source)
        }
    }

    override fun bootScripts(): Reading<String> =
        read("stat boot scripts", BOOT_SCRIPTS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun tempFiles(): Reading<String> =
        read("stat /data/local/tmp", TEMP_FILES) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun aslr(): Reading<String> =
        read("cat /proc/sys/kernel/randomize_va_space", "cat /proc/sys/kernel/randomize_va_space") { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun permissiveDomains(): Reading<String> =
        read("getenforce; root context; magiskpolicy --print-rules (live policy, domain inventory)",
            SelinuxDomainCommands.READ, DUMPSYS_TIMEOUT_MILLIS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun procNet(table: ProcNet): Reading<String> {
        val path = "/proc/net/${table.file}"
        return read("cat $path", ifExists(path)) { exit, output, source ->
            when (exit) {
                0 -> Reading.Value(output, source)
                MISSING -> Reading.Unsupported("this kernel has no $path", source)
                else -> failed(exit, output, source)
            }
        }
    }

    override fun premiumSmsPolicy(): Reading<String?> =
        read("cat ${PremiumSmsCheck.POLICY_FILE}", PREMIUM_SMS) { exit, output, source ->
            when (exit) {
                0 -> Reading.Value(output, source)
                MISSING -> Reading.Value(null, source)
                else -> failed(exit, output, source)
            }
        }

    override fun quickShareSettings(): Reading<String?> {
        val user = Process.myUid() / PER_USER_RANGE
        return read("cat Quick Share settings (${QuickShareCheck.GMS})", quickShare(user)) { exit, output, source ->
            when (exit) {
                0 -> Reading.Value(output, source)
                MISSING -> Reading.Value(null, source)
                else -> failed(exit, output, source)
            }
        }
    }

    override fun readSetting(table: String, key: String): Reading<String?> {
        if (table !in TABLES || !KEY.matches(key)) {
            return Reading.Unavailable("not an allowed setting", Source("su: settings get", Grant.ROOT))
        }
        val user = Process.myUid() / PER_USER_RANGE
        return read("settings get $table $key", "settings --user $user get $table $key") { exit, output, source ->
            if (exit == 0) Reading.Value(output.trim().takeUnless { it == "null" }, source) else failed(exit, output, source)
        }
    }

    override fun companionList(): Reading<String> {
        val user = Process.myUid() / PER_USER_RANGE
        return read("companion associations", "cmd companiondevice list $user") { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else Reading.Unavailable("companion service unavailable", source)
        }
    }

    override fun wifiList(): Reading<String> =
        read("cmd wifi list-networks", "cmd wifi list-networks", 5_000L) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else Reading.Unavailable("Wi-Fi list unavailable", source)
        }

    internal fun storageLayout(): Reading<StorageLayout> =
        read("dmctl list devices and status, /proc/self/mountinfo, fstab", STORAGE_LAYOUT_COMMAND, 4_000L) { exit, output, source ->
            val layout = if (exit == 0) parseStorageLayout(output) else null
            if (layout != null) Reading.Value(layout, source)
            else Reading.Unavailable("Incomplete storage inventory", source)
        }

    override fun hardeningProperties(): Reading<String> =
        read("getprop (hardening properties)", HARDENING_COMMAND) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else Reading.Unavailable("Hardening properties unavailable", source)
        }

    override fun oemUnlockSwitch(): Reading<String?> =
        read("getprop sys.oem_unlock_allowed", "getprop sys.oem_unlock_allowed") { exit, output, source ->
            if (exit == 0) Reading.Value(output.trim().takeIf(String::isNotBlank), source) else failed(exit, output, source)
        }

    override fun selinuxMode(): Reading<String> =
        read("getenforce", "getenforce") { exit, output, source ->
            if (exit == 0) Reading.Value(output.trim(), source) else failed(exit, output, source)
        }

    override fun kernelCmdline(): Reading<String> =
        read("cat /proc/cmdline", "cat /proc/cmdline") { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }

    override fun dumpsys(service: String): Reading<String> {
        val arguments = SHELL_DUMPSYS_COMMANDS[service]?.joinToString(" ")
            ?: return Reading.Unavailable("not an allowed dumpsys service", Source("su: dumpsys", Grant.ROOT))
        return read("dumpsys $service", "dumpsys $arguments", DUMPSYS_TIMEOUT_MILLIS) { exit, output, source ->
            val result = readDumpsys(output, source)
            if (exit != 0 && result !is Reading.Unsupported) Reading.Unavailable("dumpsys failed (exit $exit)", source)
            else result
        }
    }

    /**
     * Runs [TelephonyReader] as root in an `app_process` with Droynis' own APK as its class path, the
     * way Shizuku starts its server. The only variable part, the APK path, is Android's own and is
     * checked against a strict pattern.
     */
    override fun telephony(): Reading<String> {
        val apk = app.applicationInfo.sourceDir.orEmpty()
        val main = TelephonyReader::class.java.name
        if (!APK_PATH.matches(apk) || !CLASS_NAME.matches(main)) {
            return Reading.Unavailable("unexpected app path", Source("su: app_process", Grant.ROOT))
        }
        val command = "CLASSPATH='$apk' /system/bin/app_process /system/bin $main"
        return read("app_process (telephony service)", command, TELEPHONY_TIMEOUT_MILLIS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }
    }

    /** Runs [UsageReader] the way [telephony] runs its reader; the start time is a number Droynis made. */
    override fun usage(sinceMillis: Long): Reading<String> {
        val apk = app.applicationInfo.sourceDir.orEmpty()
        val main = UsageReader::class.java.name
        if (!APK_PATH.matches(apk) || !CLASS_NAME.matches(main) || sinceMillis < 0) {
            return Reading.Unavailable("unexpected app path", Source("su: app_process", Grant.ROOT))
        }
        val command = "CLASSPATH='$apk' /system/bin/app_process /system/bin $main $sinceMillis"
        return read("app_process (usage stats service)", command, TELEPHONY_TIMEOUT_MILLIS) { exit, output, source ->
            if (exit == 0) Reading.Value(output, source) else failed(exit, output, source)
        }
    }

    /** Runs one fixed [command] in the open shell and maps its exit code and output. */
    private inline fun <T> read(
        label: String,
        command: String,
        timeoutMillis: Long = COMMAND_TIMEOUT_MILLIS,
        map: (exit: Int, output: String, source: Source) -> Reading<T>,
    ): Reading<T> {
        val source = Source("su: $label", Grant.ROOT)
        synchronized(lock) {
            val shell = session?.takeIf { it.alive } ?: return Reading.Unavailable("the root shell is not open", source)
            return when (val result = shell.run(command, timeoutMillis)) {
                is Session.Result.Done -> map(result.exit, result.output, source)
                is Session.Result.Failed -> {
                    if (!shell.alive) session = null
                    Reading.Unavailable(result.reason, source)
                }
            }
        }
    }

    private fun failed(exit: Int, output: String, source: Source): Reading<Nothing> =
        Reading.Unavailable("exit code $exit: ${output.trim().take(MAX_ERROR)}", source)

    /**
     * One `su` process with a shell reading commands from its stdin. Each command ends with a line
     * holding a random marker and the exit code, which no file Droynis reads can contain.
     */
    private class Session private constructor(private val process: java.lang.Process) {

        sealed interface Result {
            data class Done(val exit: Int, val output: String) : Result

            data class Failed(val reason: String) : Result
        }

        var magiskVersion: Reading.Value<Int>? = null

        private val marker = "@@droynis-${UUID.randomUUID()}"
        private val lines = LinkedBlockingQueue<Any>()
        private val stdin: Writer = process.outputStream.bufferedWriter()

        @Volatile
        var alive = true
            private set

        init {
            thread(name = "droynis-su", isDaemon = true) {
                try {
                    process.inputStream.bufferedReader().use { reader ->
                        while (true) lines.put(reader.readLine() ?: break)
                    }
                } catch (e: IOException) {
                    // The shell ended; the end marker below says so.
                } finally {
                    alive = false
                    lines.put(EOF)
                }
            }
        }

        fun run(command: String, timeoutMillis: Long): Result {
            if (!alive) return Result.Failed("the root shell has ended")
            try {
                // No command may read the session's own stdin, so each gets /dev/null.
                stdin.write("{\n$command\n} </dev/null 2>&1\nprintf '\\n%s %s\\n' '$marker' \"\$?\"\n")
                stdin.flush()
            } catch (e: IOException) {
                close()
                return Result.Failed("the root shell has ended: ${e.message}")
            }
            val collected = ArrayList<String>()
            var chars = 0L
            val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
            while (true) {
                val left = deadline - System.nanoTime()
                val next = if (left > 0) lines.poll(left, TimeUnit.NANOSECONDS) else null
                when {
                    next == null -> {
                        close()
                        return Result.Failed("no answer within ${timeoutMillis / 1000} seconds")
                    }
                    next === EOF -> {
                        alive = false
                        val said = collected.joinToString(" ").trim().take(MAX_ERROR)
                        return Result.Failed(said.ifEmpty { "the root shell ended" })
                    }
                    next is String && next.startsWith("$marker ") -> {
                        val exit = next.removePrefix("$marker ").trim().toIntOrNull()
                            ?: return Result.Failed("unexpected end of output")
                        if (chars > MAX_CHARS) return Result.Failed("output longer than $MAX_CHARS characters")
                        // The marker line starts with a newline of its own; drop the blank line it leaves.
                        if (collected.lastOrNull()?.isEmpty() == true) collected.removeAt(collected.lastIndex)
                        return Result.Done(exit, collected.joinToString("\n"))
                    }
                    next is String -> {
                        chars += next.length + 1
                        if (chars <= MAX_CHARS) collected += next else collected.clear()
                    }
                }
            }
        }

        fun close() {
            alive = false
            try {
                stdin.write("exit\n")
                stdin.flush()
                stdin.close()
            } catch (e: IOException) {
                // Already ended.
            }
            process.destroy()
        }

        companion object {
            private val EOF = Any()

            /** `su` from PATH: Magisk, KernelSU and APatch all answer there. */
            fun start(): Session = Session(ProcessBuilder("su").redirectErrorStream(true).start())
        }
    }

    private companion object {
        const val ID = "id -u"
        const val MANAGER = "if command -v magisk >/dev/null 2>&1; then echo magisk; " +
            "elif [ -e /data/adb/ksud ]; then echo kernelsu; elif [ -e /data/adb/apd ]; then echo apatch; " +
            "else echo other; fi"
        const val MAGISK_POLICIES = "magisk --sqlite 'SELECT uid, policy, until FROM policies'"
        const val MAGISK_SETTINGS = "magisk --sqlite 'SELECT key, value FROM settings'"
        const val MAGISK_STRINGS = "magisk --sqlite \"SELECT key, value FROM strings WHERE key='requester'\""

        /**
         * Stats the boot scripts root runs and the folders that hold them, one per line as
         * `D|F <octal> <owner> <path>`. Paths are fixed; the only variable part is the shell glob.
         */
        val BOOT_SCRIPTS = "for p in /data/adb /data/adb/service.d /data/adb/post-fs-data.d /data/adb/modules/*; do " +
            "[ -d \"\$p\" ] && stat -c \"D %a %U %n\" \"\$p\"; done; " +
            "for f in /data/adb/service.d/* /data/adb/post-fs-data.d/* " +
            "/data/adb/modules/*/post-fs-data.sh /data/adb/modules/*/service.sh; do " +
            "[ -f \"\$f\" ] && stat -c \"F %a %U %n\" \"\$f\"; done; true"

        /** Stats what is staged in /data/local/tmp, one per line as `D|F <octal> <owner> <size> <mtime> <path>`. */
        val TEMP_FILES = "for f in /data/local/tmp/*; do [ -e \"\$f\" ] || continue; " +
            "if [ -d \"\$f\" ]; then stat -c \"D %a %U %s %Y %n\" \"\$f\"; " +
            "else stat -c \"F %a %U %s %Y %n\" \"\$f\"; fi; done; true"

        /** Lists /data/adb/modules in the format [RootModules.parse] reads. */
        val MODULES = "( " +
            "if [ -e /data/adb/modules ]; then " +
            "[ -d /data/adb/modules ] && ls -1 /data/adb/modules >/dev/null || exit 1; " +
            "elif [ -d /data/adb ]; then ls -1 /data/adb >/dev/null || exit 1; fi; " +
            "for d in /data/adb/modules/*; do [ -d \"\$d\" ] || continue; " +
            "echo \"${RootModules.MODULE}\${d##*/}\"; " +
            "[ -e \"\$d/disable\" ] && echo ${RootModules.DISABLED}; " +
            "[ -e \"\$d/remove\" ] && echo ${RootModules.REMOVE}; " +
            "cat \"\$d/module.prop\" 2>/dev/null; echo; done; true )"

        /** Exit code optional file readers use for a missing file. */
        const val MISSING = 3

        /** Prints the file named by the shell variable f, converting Android binary XML to text. */
        const val PRINT_XML = "if [ \"\$(head -c 3 \"\$f\")\" = ABX ]; then abx2xml \"\$f\" -; else cat \"\$f\"; fi"

        // AtomicFile reads a legacy .bak in preference to the base file. A lone .new is an
        // incomplete write. Confirm absence by listing the directory so access denial isn't empty.
        val ADB_WIFI_KEYSTORE = """
            (
                f=${WirelessDebuggingNetworksCheck.KEYSTORE}
                entries=${'$'}(ls -1 "${'$'}{f%/*}") || exit 1
                name="${'$'}{f##*/}"
                if printf '%s\n' "${'$'}entries" | grep -Fxq "${'$'}name.bak"; then
                    f="${'$'}f.bak"
                elif ! printf '%s\n' "${'$'}entries" | grep -Fxq "${'$'}name"; then
                    if printf '%s\n' "${'$'}entries" | grep -Fxq "${'$'}name.new"; then exit 1; fi
                    exit $MISSING
                fi
                $PRINT_XML || exit 1
            )
        """.trimIndent()

        /**
         * Prints the premium SMS settings as text. Android 12+ may keep the file as binary XML, which
         * starts with "ABX"; `abx2xml` turns it back into text. Runs in a subshell, so its `exit` ends
         * only this command.
         */
        val PREMIUM_SMS = "( f=${PremiumSmsCheck.POLICY_FILE}; [ -e \"\$f\" ] || exit $MISSING; $PRINT_XML )"

        /**
         * Prints Play services' Quick Share settings files for [user], each after a
         * [QuickSharePrefs.FILE] line with its name. Paths are fixed; the user id is a number Android
         * gave Droynis, and the only variable part is the shell glob. Binary XML is turned back into
         * text, as for [PREMIUM_SMS].
         */
        fun quickShare(user: Int) = "( d=/data/user/$user/${QuickShareCheck.GMS}/shared_prefs; " +
            "[ -d \"\$d\" ] || exit $MISSING; for f in \"\$d\"/nearbysharing*.xml; do [ -f \"\$f\" ] || continue; " +
            "echo \"${QuickSharePrefs.FILE}\${f##*/}\"; " +
            "if [ \"\$(head -c 3 \"\$f\")\" = ABX ]; then abx2xml \"\$f\" -; else cat \"\$f\"; fi; echo; done; true )"

        fun ifExists(path: String) = "( [ -e $path ] || exit $MISSING; cat $path )"

        fun managerOf(output: String): RootManager = when (output.trim()) {
            "magisk" -> RootManager.MAGISK
            "kernelsu" -> RootManager.KERNELSU
            "apatch" -> RootManager.APATCH
            else -> RootManager.OTHER
        }

        val TABLES = setOf("global", "secure", "system")
        val KEY = Regex("[a-z0-9_.-]{1,100}")
        /** Manager apps by package; a hidden (renamed) Magisk app is not among them. */
        val MANAGER_APPS = linkedMapOf(
            "com.topjohnwu.magisk" to "Magisk",
            "io.github.huskydg.magisk" to "Kitsune Mask",
            "me.weishu.kernelsu" to "KernelSU",
            "com.rifsxd.ksunext" to "KernelSU Next",
            "com.sukisu.ultra" to "SukiSU Ultra",
            "me.bmax.apatch" to "APatch",
        )
        val SU_PATHS = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/debug_ramdisk/su", "/su/bin/su")

        const val OPEN_TIMEOUT_MILLIS = 30_000L
        const val COMMAND_TIMEOUT_MILLIS = 10_000L
        const val DUMPSYS_TIMEOUT_MILLIS = 30_000L

        /** Starting a Java process takes a second or two on older phones. */
        const val TELEPHONY_TIMEOUT_MILLIS = 20_000L

        /**
         * Android installs apps under /data/app, or /mnt/expand/<volume>/app on adopted storage; the path
         * may hold `~`, `=` and base64 characters, never a quote.
         */
        val APK_PATH = Regex("(/data/app|/mnt/expand/[A-Za-z0-9-]+/app)/[A-Za-z0-9._~=+/-]+\\.apk")
        val CLASS_NAME = Regex("[A-Za-z0-9_.$]+")
        const val MAX_CHARS = 16L * 1024 * 1024
        const val MAX_ERROR = 200
        const val PER_USER_RANGE = 100_000
    }
}

private val CONFIG_BATCH_KEYS = setOf("lsposed", "usb", "hotspot")

/** Strict framing prevents a truncated or noisy response from becoming a passing value. */
internal fun parseRootConfigBatch(output: String): Map<String, String?>? {
    val lines = output.trimEnd().lines()
    if (lines.lastOrNull() != "config-batch-end" || lines.size != CONFIG_BATCH_KEYS.size + 1) return null
    val values = mutableMapOf<String, String?>()
    for (line in lines.dropLast(1)) {
        val fields = line.split('\t')
        if (fields.size != 2 || fields[0] !in CONFIG_BATCH_KEYS || fields[0] in values) return null
        val decoded = if (fields[1] == "-") null else try {
            Base64.getDecoder().decode(fields[1]).decodeToString(throwOnInvalidSequence = true).takeIf { it.isNotBlank() }
                ?: return null
        } catch (_: IllegalArgumentException) {
            return null
        } catch (_: java.nio.charset.CharacterCodingException) {
            return null
        }
        values[fields[0]] = decoded
    }
    return values.takeIf { it.keys == CONFIG_BATCH_KEYS }
}
