package io.github.capitan0n.droynis.platform.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.DeadObjectException
import android.os.IBinder
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import io.github.capitan0n.droynis.checks.base.ShizukuServer
import io.github.capitan0n.droynis.checks.base.ShizukuServerProbe
import io.github.capitan0n.droynis.checks.shizuku.PrivilegedShell
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.platform.ShellAccess
import io.github.capitan0n.droynis.platform.probe
import io.github.capitan0n.droynis.platform.readDumpsys
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import rikka.shizuku.Shizuku

/** Where Shizuku stands for Droynis, from not installed to connected. */
enum class ShizukuState {
    /** Neither the Shizuku app nor Sui is installed. */
    NOT_INSTALLED,

    /** Installed, but its service is not running: start it in the Shizuku app. */
    NOT_RUNNING,

    /** Running a version before 11, which Droynis can't use. */
    OUTDATED,

    /** Running; Droynis has not been allowed yet. */
    NOT_ALLOWED,

    /** The user denied Droynis and chose not to be asked again: allow it in the Shizuku app. */
    DENIED,

    /** Allowed, but Droynis' shell is not running yet, or failed to start. */
    ALLOWED,

    /** Allowed, and Droynis' read-only shell is running. */
    CONNECTED,
}

data class ShizukuStatus(
    val state: ShizukuState,
    /** Shizuku's service version, while it runs. */
    val version: Int? = null,
    /** True when Shizuku runs as root rather than as the adb shell user. */
    val asRoot: Boolean = false,
    /** The user Shizuku runs as (0 root, 2000 adb's shell), while it runs and says so; null otherwise. */
    val uid: Int? = null,
    /** Why the shell failed to start last time, if it did. */
    val error: String? = null,
)

/**
 * Droynis' side of Shizuku: its state, the permission request, and the read-only [ShellService],
 * which starts on demand and stops with the app. Shizuku calls back on the main thread.
 */
class ShizukuShell(context: Context) : PrivilegedShell, ShellAccess {

    private val app = context.applicationContext
    private val lock = Any()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    @Volatile
    private var service: IShellService? = null

    @Volatile
    private var lastError: String? = null

    /** Set while a bind is in flight, so concurrent callers wait for the same one. */
    private var pending: CountDownLatch? = null

    private val args = Shizuku.UserServiceArgs(ComponentName(app.packageName, ShellService::class.java.name))
        // Not a daemon: Shizuku stops the shell when Droynis unbinds or its process dies.
        .daemon(false)
        .processNameSuffix("shell")
        .tag("shell")
        .version(SERVICE_VERSION)

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            if (binder != null && binder.pingBinder()) {
                service = IShellService.Stub.asInterface(binder)
                lastError = null
            } else {
                lastError = "Shizuku started the shell, but it did not answer"
            }
            synchronized(lock) { pending?.countDown() }
            notifyChanged()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            service = null
            notifyChanged()
        }
    }

    private val binderReceived = Shizuku.OnBinderReceivedListener { notifyChanged() }
    private val binderDead = Shizuku.OnBinderDeadListener {
        service = null
        notifyChanged()
    }
    private val permissionResult = Shizuku.OnRequestPermissionResultListener { requestCode, _ ->
        if (requestCode == REQUEST_CODE) notifyChanged()
    }

    init {
        Shizuku.addBinderReceivedListenerSticky(binderReceived)
        Shizuku.addBinderDeadListener(binderDead)
        Shizuku.addRequestPermissionResultListener(permissionResult)
    }

    /** True while Droynis' shell is running and reachable. */
    val isConnected: Boolean get() = service?.asBinder()?.isBinderAlive == true

    override val isReady: Boolean get() = isConnected

    /** Called on the main thread whenever Shizuku starts, stops, answers a permission request or connects. */
    fun addListener(listener: () -> Unit) {
        listeners += listener
    }

    fun removeListener(listener: () -> Unit) {
        listeners -= listener
    }

    /** Shizuku's state right now. Asks Shizuku over binder, so call it off the main thread. */
    fun status(): ShizukuStatus {
        if (!Shizuku.pingBinder()) {
            return ShizukuStatus(if (isInstalled()) ShizukuState.NOT_RUNNING else ShizukuState.NOT_INSTALLED)
        }
        return try {
            if (Shizuku.isPreV11()) return ShizukuStatus(ShizukuState.OUTDATED)
            val state = when {
                Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED ->
                    if (Shizuku.shouldShowRequestPermissionRationale()) ShizukuState.DENIED else ShizukuState.NOT_ALLOWED
                isConnected -> ShizukuState.CONNECTED
                else -> ShizukuState.ALLOWED
            }
            // Shizuku 13 sends its uid when the app connects, so this needs no permission; -1 when it didn't.
            val uid = Shizuku.getUid().takeIf { it >= 0 }
            ShizukuStatus(state, Shizuku.getVersion(), asRoot = uid == ROOT_UID, uid = uid, error = lastError)
        } catch (e: RuntimeException) {
            // Shizuku stopped between the ping and these calls.
            ShizukuStatus(ShizukuState.NOT_RUNNING)
        }
    }

    /** Shows Shizuku's own dialog asking the user to allow Droynis; false when it can't be shown. */
    fun requestPermission(): Boolean = try {
        if (Shizuku.pingBinder() && !Shizuku.isPreV11()) {
            Shizuku.requestPermission(REQUEST_CODE)
            true
        } else {
            false
        }
    } catch (e: RuntimeException) {
        false
    }

    /**
     * Starts Droynis' shell when Shizuku allows it and waits up to [timeoutMillis] for it; returns
     * whether it runs. Shizuku reports the connection on the main thread, so this must not run there.
     */
    fun connect(timeoutMillis: Long = CONNECT_TIMEOUT_MILLIS): Boolean {
        check(Looper.myLooper() != Looper.getMainLooper()) { "connect() blocks; call it off the main thread" }
        if (isConnected) return true
        val latch = synchronized(lock) {
            if (isConnected) return true
            pending ?: run {
                if (!allowed()) return false
                val bind = CountDownLatch(1)
                pending = bind
                try {
                    Shizuku.bindUserService(args, connection)
                } catch (e: RuntimeException) {
                    pending = null
                    lastError = "Shizuku refused to start the shell: ${e.message}"
                    return false
                }
                bind
            }
        }
        latch.await(timeoutMillis, TimeUnit.MILLISECONDS)
        synchronized(lock) {
            if (pending === latch) pending = null
        }
        if (!isConnected && lastError == null) {
            lastError = "Droynis' shell did not start within ${timeoutMillis / 1000} seconds"
        }
        return isConnected
    }

    /** Stops the shell and stops listening to Shizuku. */
    fun close() {
        Shizuku.removeBinderReceivedListener(binderReceived)
        Shizuku.removeBinderDeadListener(binderDead)
        Shizuku.removeRequestPermissionResultListener(permissionResult)
        listeners.clear()
        if (service != null) {
            try {
                Shizuku.unbindUserService(args, connection, true)
            } catch (e: RuntimeException) {
                // Shizuku already stopped, and the shell with it.
            }
        }
        service = null
    }

    override fun readSetting(table: String, key: String): Reading<String?> =
        call(Source("settings get $table $key", Grant.SHIZUKU)) { shell, source ->
            Reading.Value(shell.readSetting(table, key, Process.myUid() / PER_USER_RANGE), source)
        }

    override fun companionList(): Reading<String> =
        call(Source("cmd companiondevice list (current profile)", Grant.SHIZUKU)) { shell, source ->
            Reading.Value(shell.companionList(Process.myUid() / PER_USER_RANGE), source)
        }

    override fun wifiList(): Reading<String> =
        call(Source("cmd wifi list-networks", Grant.SHIZUKU)) { shell, source ->
            Reading.Value(shell.wifiList(), source)
        }

    override fun hardeningProperties(): Reading<String> =
        call(Source("getprop (hardening properties)", Grant.SHIZUKU)) { shell, source ->
            Reading.Value(shell.hardeningProperties(), source)
        }

    override fun oemUnlockSwitch(): Reading<String?> =
        call(Source("getprop sys.oem_unlock_allowed", Grant.SHIZUKU)) { shell, source ->
            val api = Source("IOemLockService.isOemUnlockAllowedByUser()", Grant.SHIZUKU)
            when (val value = shell.oemUnlockSwitch()) {
                "0", "1" -> Reading.Value(value, source)
                "user:0", "user:1" -> Reading.Value(value.substringAfter(':'), api)
                "user:denied" -> Reading.Unavailable("Android denied access to the OEM unlocking switch", api)
                else -> Reading.Unavailable("property empty and user switch unavailable", api)
            }
        }

    override fun selinuxMode(): Reading<String> =
        call(Source("getenforce", Grant.SHIZUKU)) { shell, source -> Reading.Value(shell.selinuxMode(), source) }

    override fun kernelCmdline(): Reading<String> =
        call(Source("cat /proc/cmdline", Grant.SHIZUKU)) { shell, source -> Reading.Value(shell.kernelCmdline(), source) }

    fun usbDefault(): Reading<String> =
        call(Source("UsbManager.getScreenUnlockedFunctions()", Grant.SHIZUKU)) { shell, source ->
            Reading.Value(shell.usbDefault(), source)
        }

    override fun telephony(): Reading<String> =
        call(Source(TELEPHONY_SOURCE, Grant.SHIZUKU)) { shell, source -> Reading.Value(shell.telephony().orEmpty(), source) }

    override fun usage(sinceMillis: Long): Reading<String> =
        call(Source(USAGE_SOURCE, Grant.SHIZUKU)) { shell, source -> Reading.Value(shell.usage(sinceMillis).orEmpty(), source) }

    /** Streamed through a pipe: the output can be larger than one binder call carries. */
    override fun dumpsys(service: String): Reading<String> =
        call(Source("dumpsys $service", Grant.SHIZUKU)) { shell, source ->
            val pipe = shell.dumpsys(service) ?: return@call Reading.Unavailable("the shell returned no output", source)
            ParcelFileDescriptor.AutoCloseInputStream(pipe).bufferedReader().use {
                val result = readDumpsys(it, source)
                if (result is Reading.Value) pipe.checkError()
                result
            }
        }

    private inline fun <T> call(source: Source, block: (IShellService, Source) -> Reading<T>): Reading<T> {
        val shell = service ?: return Reading.Unavailable("Shizuku is not connected", source)
        return probe(source) {
            try {
                block(shell, source)
            } catch (e: DeadObjectException) {
                service = null
                Reading.Unavailable("Shizuku stopped during the scan", source)
            }
        }
    }

    private fun allowed(): Boolean = try {
        Shizuku.pingBinder() && !Shizuku.isPreV11() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
    } catch (e: RuntimeException) {
        false
    }

    private fun isInstalled(): Boolean = app.packageManager.getLaunchIntentForPackage(MANAGER_PACKAGE) != null

    private fun notifyChanged() {
        listeners.forEach { it() }
    }

    companion object {
        /** The Shizuku app, to open it or tell whether it is installed. */
        const val MANAGER_PACKAGE = "moe.shizuku.privileged.api"

        /** Bump when [ShellService] changes, so Shizuku replaces a shell left from an older Droynis. */
        private const val SERVICE_VERSION = 11

        private const val REQUEST_CODE = 0x0D50
        private const val CONNECT_TIMEOUT_MILLIS = 10_000L
        private const val ROOT_UID = 0

        /** `UserHandle.PER_USER_RANGE`: uids of each Android user start at a multiple of it. */
        private const val PER_USER_RANGE = 100_000

        /** One read serves the SIM PIN, the 2G and the network security checks: no single getter names it. */
        const val TELEPHONY_SOURCE = "telephony service, read as the shell user"
        const val USAGE_SOURCE = "usage stats service: queryEvents(ACTIVITY_RESUMED), read as the shell user"
    }
}

/**
 * Which user the Shizuku service runs as, for APPS-4016: started with root, every app it allows may
 * do what root can. Read from [ShizukuShell.status], which asks Shizuku itself; Sui answers too.
 */
internal class AndroidShizukuServer(private val shizuku: ShizukuShell) : ShizukuServerProbe {

    override fun server(): Reading<ShizukuServer?> {
        val source = Source("Shizuku.getUid()")
        return probe(source) {
            val status = shizuku.status()
            when (status.state) {
                ShizukuState.NOT_INSTALLED, ShizukuState.NOT_RUNNING -> Reading.Value(null, source)
                ShizukuState.OUTDATED -> Reading.Unavailable("Shizuku is older than version 11", source)
                else -> status.uid?.let { Reading.Value(ShizukuServer(it), source) }
                    ?: Reading.Unavailable("Shizuku didn't say which user it runs as", source)
            }
        }
    }
}
