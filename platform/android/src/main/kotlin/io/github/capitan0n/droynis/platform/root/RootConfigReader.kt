package io.github.capitan0n.droynis.platform.root

import android.annotation.SuppressLint
import android.content.res.AssetManager
import android.database.sqlite.SQLiteDatabase
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.IBinder
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.util.Xml
import io.github.capitan0n.droynis.checks.root.LSPosedCheck
import io.github.capitan0n.droynis.platform.TelephonyReader
import java.io.File
import java.io.InputStream
import java.util.Base64
import org.xmlpull.v1.XmlPullParser
import kotlin.system.exitProcess

/** Fixed read-only queries executed in a short-lived root app_process. */
@SuppressLint("PrivateApi", "DiscouragedPrivateApi", "BlockedPrivateApi")
object RootConfigReader {
    internal const val AOSP_MESSAGING = "com.android.messaging"
    internal const val MMS_AUTO_RETRIEVE = "buglesub_auto_retrieve_mms"
    internal const val MMS_AUTO_RETRIEVE_ROAMING = "buglesub_auto_retrieve_mms_when_roaming"

    private const val MODULES = "/data/adb/modules"
    private const val DATABASE = "/data/adb/lspd/config/modules_config.db"
    private const val MAX_ROWS = 512
    private const val STOCK = "com.topjohnwu.magisk"

    @JvmStatic
    fun main(args: Array<String>) {
        val user = args.getOrNull(1)?.toIntOrNull()
        if (user == null || user < 0) exitProcess(1)
        try {
            when (args.firstOrNull()) {
                "lsposed" -> print(readLSPosed(user))
                "config-batch" -> readConfigBatch(user)
                "usb" -> println(readUsbDefault())
                "hotspot" -> println(readHotspotConfiguration())
                "mms" -> {
                    val enabled = args.getOrNull(2)?.toBooleanStrictOrNull() ?: exitProcess(1)
                    val roaming = args.getOrNull(3)?.toBooleanStrictOrNull() ?: exitProcess(1)
                    readMmsSettings(user, enabled to roaming)
                }
                "tapjack" -> {
                    val pkg = args.getOrNull(2) ?: exitProcess(1)
                    require(pkg.contains('.') && LSPosedCheck.PACKAGE.matches(pkg))
                    val version = args.getOrNull(3)?.toLongOrNull() ?: exitProcess(1)
                    val dir = File("/data/user_de/$user/$pkg")
                    val actualVersion = if (pkg == STOCK) version else hiddenVersion(File(dir, "dyn/current.apk"))
                    println(when (actualVersion) {
                        in 25200L..31000L -> tapjacking(dir, pkg)?.toString() ?: "unknown"
                        31100L -> "no-switch"
                        else -> "unknown"
                    })
                }
                else -> exitProcess(1)
            }
        } catch (_: Exception) {
            exitProcess(1)
        } catch (_: LinkageError) {
            exitProcess(1)
        }
        System.out.flush()
        exitProcess(0)
    }

    private fun readMmsSettings(user: Int, defaults: Pair<Boolean, Boolean>) {
        val subscriptions = TelephonyReader.activeSubscriptionIds()
        require(subscriptions.all { it in 0 until Int.MAX_VALUE })
        if (subscriptions.isEmpty()) {
            println("no-sims")
            return
        }

        // AOSP Messaging uses the regular, credential-protected preferences for this Android user.
        val appDir = File(File("/data/user/$user").canonicalFile, AOSP_MESSAGING)
        require(appDir.isDirectory && appDir.canonicalFile == appDir)
        val prefs = File(appDir, "shared_prefs")
        require(prefs.canonicalFile == prefs && (!exists(prefs.path) || prefs.isDirectory))
        for (id in subscriptions.sorted()) {
            val switches = try {
                val file = File(prefs, "buglesub_$id.xml")
                val backup = File(prefs, "buglesub_$id.xml.bak")
                // SharedPreferencesImpl restores this backup first after an interrupted write.
                val active = if (exists(backup.path)) backup else file
                when {
                    !exists(active.path) -> defaults
                    !active.isFile || active.canonicalFile != active || active.length() > 1_048_576 -> null
                    else -> active.inputStream().buffered().use { parseMmsPreferences(it, defaults) }
                }
            } catch (_: Exception) {
                null
            }
            // Only the local subscription ID and the two setting values leave the root reader.
            println("$id\t${switches?.first ?: "?"}\t${switches?.second ?: "?"}")
        }
    }

    internal fun parseMmsPreferences(input: InputStream, defaults: Pair<Boolean, Boolean>): Pair<Boolean, Boolean>? {
        val xml = Xml.newPullParser()
        xml.setFeature(XmlPullParser.FEATURE_PROCESS_DOCDECL, false)
        xml.setInput(input, null)
        if (xml.nextTag() != XmlPullParser.START_TAG || xml.name != "map") return null
        var enabled: Boolean? = null
        var roaming: Boolean? = null
        while (xml.next() != XmlPullParser.END_DOCUMENT) {
            if (xml.eventType != XmlPullParser.START_TAG) continue
            if (xml.depth == 1) return null
            if (xml.depth != 2) continue
            when (xml.getAttributeValue(null, "name")) {
                MMS_AUTO_RETRIEVE -> {
                    if (xml.name != "boolean" || enabled != null) return null
                    enabled = xml.getAttributeValue(null, "value")?.toBooleanStrictOrNull() ?: return null
                }
                MMS_AUTO_RETRIEVE_ROAMING -> {
                    if (xml.name != "boolean" || roaming != null) return null
                    roaming = xml.getAttributeValue(null, "value")?.toBooleanStrictOrNull() ?: return null
                }
            }
        }
        return (enabled ?: defaults.first) to (roaming ?: defaults.second)
    }

    internal fun readUsbDefault(): String {
        val mask = readService("usb", "android.hardware.usb.IUsbManager", "getScreenUnlockedFunctions") as Long
        if (mask == 0L) return "none"
        var remaining = mask
        val modes = mutableListOf<String>()
        for (name in listOf("MTP", "PTP", "RNDIS", "NCM", "MIDI")) {
            val bit = try {
                UsbManager::class.java.getField("FUNCTION_$name").getLong(null)
            } catch (_: NoSuchFieldException) {
                continue
            }
            if (remaining and bit != 0L) {
                modes += name
                remaining = remaining and bit.inv()
            }
        }
        return if (remaining == 0L) modes.joinToString(",") else "unknown"
    }

    private fun readHotspotConfiguration(): String {
        val config = readService("wifi", "android.net.wifi.IWifiManager", "getSoftApConfiguration")
            ?: error("no saved hotspot configuration")
        val type = config.javaClass
        val security = type.getMethod("getSecurityType").invoke(config) as Int
        // Only the presence of a passphrase leaves this process.
        val hasPassword = !(type.getMethod("getPassphrase").invoke(config) as String?).isNullOrEmpty()
        val autoShutdown = type.getMethod("isAutoShutdownEnabled").invoke(config) as Boolean
        val timeout = type.getMethod("getShutdownTimeoutMillis").invoke(config) as Long
        val samsungDefault = if (Build.MANUFACTURER.equals("samsung", ignoreCase = true)) {
            samsungHotspotDefaultMinutes()
        } else {
            null
        }
        return "$security\t$hasPassword\t$autoShutdown\t$timeout\t${samsungDefault ?: "?"}"
    }

    private fun samsungHotspotDefaultMinutes(): Int? = try {
        val csc = Class.forName("com.samsung.android.feature.SemCscFeature")
        val instance = csc.getMethod("getInstance").invoke(null)
        // Samsung's idle timer reads this carrier setting in seconds with a 20-minute default.
        val seconds = csc.getMethod("getInteger", String::class.java, Int::class.javaPrimitiveType)
            .invoke(instance, "CscFeature_Wifi_ConfigMobileApDefaultTimeOut", 1200) as Int
        seconds.takeIf { it >= 0 }?.div(60)
    } catch (_: ReflectiveOperationException) {
        null
    } catch (_: LinkageError) {
        null
    } catch (_: SecurityException) {
        null
    }

    private fun readService(name: String, interfaceName: String, getter: String): Any? {
        val binder = Class.forName("android.os.ServiceManager").getMethod("getService", String::class.java)
            .invoke(null, name) as? IBinder ?: error("service unavailable")
        val api = Class.forName(interfaceName)
        val manager = Class.forName("$interfaceName\$Stub").getMethod("asInterface", IBinder::class.java)
            .invoke(null, binder)
        return api.getMethod(getter).invoke(manager)
    }

    // Only ENOENT means missing. An unreadable or incompatible layout must never become an empty result.
    private fun exists(path: String): Boolean = try {
        Os.stat(path)
        true
    } catch (e: ErrnoException) {
        if (e.errno != OsConstants.ENOENT) throw e
        false
    }

    /** Fixed reads in one short-lived process on older Android versions. Each record is complete
     * or explicitly unavailable, and a failure in one reader leaves the others usable. */
    private fun readConfigBatch(user: Int) {
        fun emit(key: String, read: () -> String) {
            val value = try {
                read().trim()
            } catch (_: Exception) {
                null
            } catch (_: LinkageError) {
                null
            }
            val encoded = value?.let { Base64.getEncoder().encodeToString(it.encodeToByteArray()) } ?: "-"
            println("$key\t$encoded")
        }
        emit("lsposed") { readLSPosed(user) }
        emit("usb") { if (Build.VERSION.SDK_INT >= 28) readUsbDefault() else error("unsupported") }
        emit("hotspot") { if (Build.VERSION.SDK_INT in 30..33) readHotspotConfiguration() else error("unsupported") }
        println("config-batch-end")
    }

    private fun readLSPosed(user: Int): String = buildString {
        val installs = listOf("$MODULES/zygisk_lsposed", "$MODULES/riru_lsposed", "$MODULES/zygisk_vector").filter(::exists)
        if (installs.isEmpty()) {
            appendLine(if (exists(DATABASE)) "unrecognized installation" else "absent")
            return@buildString
        }
        val vectorPath = "$MODULES/zygisk_vector"
        val vector = vectorPath in installs
        val enabled = installs.filterNot { exists("$it/disable") }
        val lsposedEnabled = enabled.any { it != vectorPath }
        appendLine("policy=" + when {
            lsposedEnabled -> policyTest()
            vectorPath in enabled -> "not-applicable"
            else -> "disabled"
        })
        if (vector && installs.size > 1) {
            appendLine("mixed\t$lsposedEnabled\t${vectorPath in enabled}")
        } else {
            appendLine("framework=" + if (vector) "Vector" else "LSPosed")
        }
        val rows = try {
            // Vector's reader also accepts the older LSPosed schema versions in the shared file.
            moduleScopes(user, DATABASE, vector)
        } catch (_: Exception) {
            null
        }
        if (rows == null) appendLine("inventory=unknown") else rows.forEach { appendLine(it) }
        appendLine("end")
    }

    private fun policyTest(): String = try {
        val api = Class.forName("android.os.SELinux")
        val check = api.getMethod("checkSELinuxAccess", String::class.java, String::class.java,
            String::class.java, String::class.java)
        val enforcing = api.getMethod("isSELinuxEnforced").invoke(null) == true
        // A failed access query is also returned as false. Verify a standard init permission first.
        when {
            !enforcing || check.invoke(null, "u:r:init:s0", "u:r:init:s0", "process", "fork") != true -> "unknown"
            check.invoke(null, "u:r:dex2oat:s0", "u:object_r:dex2oat_exec:s0", "file", "execute_no_trans") == true -> "allowed"
            else -> "denied"
        }
    } catch (_: ReflectiveOperationException) {
        "unknown"
    }

    internal fun moduleScopes(user: Int, database: String, vector: Boolean = false): List<String>? {
        // A no-op corruption handler prevents Android's default handler deleting another app's database.
        val flags = SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS
        return SQLiteDatabase.openDatabase(database, null, flags) { _ -> }.use { db ->
            val schema = db.version
            // Vector schema 5 moves auto-inclusion settings; the saved scope columns are unchanged.
            if (schema !in 1..(if (vector) 5 else 4)) return null
            // Modules are enabled globally. On secondary profiles expose only modules scoped to that profile.
            val sql = """SELECT m.module_pkg_name, s.app_pkg_name FROM modules AS m
                LEFT JOIN scope AS s ON s.mid = m.mid AND s.user_id = ?
                WHERE m.enabled = 1 AND m.module_pkg_name != 'lspd' AND (? = '0' OR s.mid IS NOT NULL)
                ORDER BY m.module_pkg_name, s.app_pkg_name LIMIT ${MAX_ROWS + 1}"""
            db.rawQuery(sql, arrayOf(user.toString(), user.toString())).use { cursor ->
                val rows = mutableListOf<String>()
                while (cursor.moveToNext()) {
                    val module = cursor.getString(0) ?: return null
                    val target = cursor.getString(1)
                    if (rows.size >= MAX_ROWS || !validName(module) || (target != null && !validName(target))) return null
                    // In schema 3, LSPosed migrated the framework target from "android" to "system".
                    val scope = if (schema < 3 && target == "android") "system" else target.orEmpty()
                    rows += "module\t$module\t$scope"
                }
                rows
            }
        }
    }

    private fun validName(name: String) = name.length <= 255 && LSPosedCheck.PACKAGE.matches(name)

    // Magisk 25.2–31.0 reads su_tapjack and defaults it to true.
    private fun tapjacking(dir: File, pkg: String): Boolean? {
        if (!dir.isDirectory || dir.canonicalFile != dir) return null
        val prefs = File(dir, "shared_prefs/${pkg}_preferences.xml")
        val backup = File(prefs.path + ".bak")
        // Android restores the backup first after an interrupted SharedPreferences write.
        val active = if (exists(backup.path)) backup else prefs
        if (!exists(active.path)) return true
        if (!active.isFile || active.canonicalFile != active || active.length() > 1_048_576) return null
        return active.inputStream().buffered().use { stream ->
            val xml = Xml.newPullParser()
            xml.setInput(stream, null)
            if (xml.nextTag() != XmlPullParser.START_TAG || xml.name != "map") return null
            var saved: Boolean? = null
            while (xml.next() != XmlPullParser.END_DOCUMENT) {
                if (xml.eventType == XmlPullParser.START_TAG && xml.depth == 2 && xml.getAttributeValue(null, "name") == "su_tapjack") {
                    if (xml.name != "boolean" || saved != null) return null
                    saved = xml.getAttributeValue(null, "value")?.toBooleanStrictOrNull() ?: return null
                }
            }
            saved ?: true
        }
    }

    /** A renamed manager runs the full APK behind a stub. Read its manifest without loading app code. */
    private fun hiddenVersion(apk: File): Long {
        if (!apk.isFile || apk.canonicalFile != apk) return -1
        return AssetManager::class.java.getDeclaredConstructor().newInstance().use { assets ->
            val cookie = AssetManager::class.java.getMethod("addAssetPath", String::class.java)
                .invoke(assets, apk.path) as Int
            if (cookie == 0) return -1
            assets.openXmlResourceParser(cookie, "AndroidManifest.xml").use { xml ->
                var event = xml.next()
                while (event != XmlPullParser.START_TAG && event != XmlPullParser.END_DOCUMENT) event = xml.next()
                if (event != XmlPullParser.START_TAG || xml.name != "manifest" ||
                    xml.getAttributeValue(null, "package") != STOCK) return -1
                xml.getAttributeIntValue("http://schemas.android.com/apk/res/android", "versionCode", -1).toLong()
            }
        }
    }
}
