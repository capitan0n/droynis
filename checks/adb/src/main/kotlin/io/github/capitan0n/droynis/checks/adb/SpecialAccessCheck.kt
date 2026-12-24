package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.checks.base.UnknownSourceAppsCheck
import io.github.capitan0n.droynis.checks.base.count
import io.github.capitan0n.droynis.checks.base.joinNames
import io.github.capitan0n.droynis.checks.base.onlyTrusted
import io.github.capitan0n.droynis.checks.base.splitTrusted
import io.github.capitan0n.droynis.checks.base.withTrustNote
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Trust
import io.github.capitan0n.droynis.core.toEvidence
import kotlin.time.Duration.Companion.seconds

/**
 * One "special app access" switch from Settings › Apps › Special app access, or an app-op that only
 * adb can set (screen capture). Android stores these as app-ops, outside the runtime permissions the
 * base tier can see.
 */
class SpecialAccessCheck(
    private val access: Access,
    private val dumpsys: Dumpsys,
    private val packages: PackageInventory,
) : Check {

    enum class Access(
        val id: String,
        /** App-op name as dumpsys prints it. */
        val op: String,
        /** The switch's name in Settings, or what the access allows when Settings has no switch. */
        val label: String,
        val title: String,
        /** Completes "3 apps …" and "No app …". */
        val phrase: String,
        val explanation: String,
        val remediation: Remediation,
        val minSdk: Int,
        val failsWhen: String,
        /** Apps that need the access to do their job: never a failure. */
        val expected: Set<String> = emptySet(),
        /** INFO for switches worth knowing about that can't hurt much: listed, but not in the score. */
        val severity: Severity = Severity.NOTICE,
        /**
         * Privacy for access to files and media; Suspicious apps for screen capture access that
         * only adb can give. Other special app permissions are in App security.
         */
        val category: Category = Category.APPS,
        /**
         * The app-op modes that count. Most switches are off by default, so being allowed is the
         * finding; "Pause app activity if unused" is on by default, so there it is `ignore`.
         */
        val modes: Set<String> = AppOpModes.ALLOWING,
        /** Label of the evidence row that counts system apps. */
        val systemLabel: String = "System apps allowed",
    ) {
        OVERLAY(
            id = "APPS-4102",
            op = "SYSTEM_ALERT_WINDOW",
            label = "Display over other apps",
            title = "Apps that can draw over other apps",
            phrase = "can draw over other apps",
            explanation = "Apps allowed to \"Display over other apps\" (on Samsung: \"Appear on top\") can put " +
                "windows on top of anything on the screen. Chat bubbles and screen filters use this; malware uses it to cover real apps " +
                "with fake login forms or to trick you into tapping something else.",
            remediation = Remediation(
                text = "Open Settings › Apps › Special app access › Display over other apps and turn it " +
                    "off for every app listed that doesn't need it. Uninstall apps you don't recognize.",
                settingsActions = listOf(SettingsActions.OVERLAY),
            ),
            minSdk = 29,
            failsWhen = "a user app may display over other apps",
        ),
        ALL_FILES(
            id = "APPS-4103",
            op = "MANAGE_EXTERNAL_STORAGE",
            label = "All files access",
            title = "Apps with access to all files",
            phrase = "can read and change all your files",
            explanation = "\"All files access\" lets an app read, change and delete every file in shared " +
                "storage: photos, downloads and documents, whatever app made them. File managers and " +
                "backup apps need it; most other apps don't.",
            remediation = Remediation(
                text = "Open Settings › Apps › Special app access › All files access and turn it off for " +
                    "every app listed that doesn't manage or back up your files.",
                settingsActions = listOf(SettingsActions.ALL_FILES_ACCESS),
                appSettingsActions = listOf(SettingsActions.APP_ALL_FILES_ACCESS),
            ),
            minSdk = 30,
            failsWhen = "a user app has all files access",
            category = Category.PRIVACY,
        ),
        INSTALL_APPS(
            id = "APPS-4104",
            op = "REQUEST_INSTALL_PACKAGES",
            label = "Install unknown apps",
            title = "Apps that can install other apps",
            phrase = "can install other apps",
            explanation = "Apps allowed to \"Install unknown apps\" can offer you APK files to install. You " +
                "still confirm each one, but a malicious or hacked app with this right can push malware " +
                "at you. App stores need it and don't count.",
            remediation = Remediation(
                text = "Open Settings › Apps › Special app access › Install unknown apps and turn it off " +
                    "for the apps listed. Turn it on again only while you install something you trust.",
                settingsActions = listOf(SettingsActions.UNKNOWN_APP_SOURCES),
                appSettingsActions = listOf(SettingsActions.UNKNOWN_APP_SOURCES),
            ),
            minSdk = 29,
            failsWhen = "a user app other than a known app store may install apps",
            expected = UnknownSourceAppsCheck.KNOWN_STORES,
        ),
        USAGE(
            id = "APPS-4105",
            op = "GET_USAGE_STATS",
            label = "Usage access",
            title = "Apps with usage access",
            phrase = "can see which apps you use",
            explanation = "\"Usage access\" (on Samsung: \"Usage data access\") shows an app which other apps " +
                "you use, when and for how long. " +
                "Launchers and digital wellbeing apps use it; so does stalkerware, to follow what you " +
                "do on the phone.",
            remediation = Remediation(
                text = "Open Settings › Apps › Special app access › Usage access and turn it off for every " +
                    "app listed that doesn't need it.",
                settingsActions = listOf(SettingsActions.USAGE_ACCESS),
                appSettingsActions = listOf(SettingsActions.USAGE_ACCESS),
            ),
            minSdk = 29,
            failsWhen = "a user app has usage access",
        ),
        WRITE_SETTINGS(
            id = "APPS-4106",
            op = "WRITE_SETTINGS",
            label = "Modify system settings",
            title = "Apps that can change system settings",
            phrase = "can change system settings",
            explanation = "\"Modify system settings\" (on Samsung: \"Change system settings\") lets an app " +
                "change everyday settings such as brightness, ringtone and screen timeout. It can't reach " +
                "security settings, so this check is for your information and doesn't count in the score.",
            remediation = Remediation(
                text = "Open Settings › Apps › Special app access › Modify system settings and turn it off " +
                    "for apps you don't expect there.",
                settingsActions = listOf(SettingsActions.WRITE_SETTINGS),
                appSettingsActions = listOf(SettingsActions.WRITE_SETTINGS),
            ),
            minSdk = 29,
            failsWhen = "a user app may change system settings (information only)",
            severity = Severity.INFO,
        ),
        MANAGE_MEDIA(
            id = "APPS-4107",
            op = "MANAGE_MEDIA",
            label = "Media management apps",
            title = "Apps that can manage your media",
            phrase = "can change or delete photos and videos without asking",
            explanation = "\"Media management\" (on Samsung: \"Manage media\") lets an app that can see your " +
                "photos, videos and audio also change, move or delete them without asking you each time. " +
                "Gallery apps use it. This check is for your information and doesn't count in the score.",
            remediation = Remediation(
                text = "Open Settings › Apps › Special app access › Media management apps and turn it off " +
                    "for apps that don't organize your media.",
                settingsActions = listOf(SettingsActions.MANAGE_MEDIA),
                appSettingsActions = listOf(SettingsActions.MANAGE_MEDIA),
            ),
            minSdk = 31,
            failsWhen = "a user app may change or delete media without asking (information only)",
            severity = Severity.INFO,
            category = Category.PRIVACY,
        ),
        UNUSED_APPS(
            // APPS-4108 was screen capture and is retired, so this is 4109.
            id = "APPS-4109",
            op = "AUTO_REVOKE_PERMISSIONS_IF_UNUSED",
            label = "Keeps permissions while unused",
            title = "Apps that keep their permissions while unused",
            phrase = "can keep permissions while unused",
            explanation = "Android takes permissions back from an app you haven't opened for a few months " +
                "and stops its background work, so a forgotten app can't go on reading your location, " +
                "contacts or files. Turning off \"Pause app activity if unused\" for an app (\"Remove " +
                "permissions if app isn't used\" on Android 11, \"Manage app if unused\" on newer " +
                "releases) exempts it. Apps that must work unattended, such as a tracker for a lost phone, " +
                "need the exemption; an app you no longer use shouldn't have it. This check is for your " +
                "information and doesn't count in the score.",
            remediation = Remediation(
                text = "Open Settings › Apps › the app and turn \"Pause app activity if unused\" (or " +
                    "\"Manage app if unused\") back on for apps that don't need to work while you never " +
                    "open them. Uninstall apps you no longer use.",
                settingsActions = listOf(SettingsActions.APPS),
            ),
            // Unused-app permission reset arrived with Android 11.
            minSdk = 30,
            failsWhen = "a user app is exempt from having its permissions removed while unused (information only)",
            severity = Severity.INFO,
            modes = setOf("ignore"),
            systemLabel = "System apps exempt",
        ),
        MOCK_LOCATION(
            id = "APPS-4111",
            op = "MOCK_LOCATION",
            label = "Mock location access",
            title = "Apps allowed to fake location",
            phrase = "can supply mock locations",
            explanation = "Android can let a testing or navigation app supply simulated locations. " +
                "This check shows apps with that permission.",
            remediation = Remediation(
                text = "In Developer options, open Select mock location app and clear an app you no longer use.",
                settingsActions = listOf(SettingsActions.DEVELOPER_OPTIONS),
            ),
            minSdk = 29,
            failsWhen = "a user app has mock location access",
            modes = setOf("allow"),
        ),
        SCREEN_CAPTURE(
            // APPS-4108 until it moved to Suspicious apps.
            id = "SUSP-5103",
            op = "PROJECT_MEDIA",
            label = "Screen capture without asking",
            title = "Apps that can record the screen without asking",
            phrase = "can record the screen without asking",
            explanation = "Android asks each time an app wants to record or cast the screen. An app whose " +
                "PROJECT_MEDIA app-op is set to allow skips that question, and can capture everything on the " +
                "screen, passwords and messages included, whenever it likes. Settings has no switch for this: " +
                "it is set from a computer with adb, the way stalkerware and remote-access tools are often " +
                "set up on someone else's phone.",
            remediation = Remediation(
                text = "Uninstall apps listed that you don't recognize. For an app you keep, take the access " +
                    "back from a computer with adb: put the app's package name, shown in the evidence, in the " +
                    "command below. The app then asks again before each recording.",
                command = "adb shell appops set <package> PROJECT_MEDIA ignore",
            ),
            minSdk = 29,
            failsWhen = "a user app may record or cast the screen without asking",
            severity = Severity.WARNING,
            category = Category.SUSPICIOUS_APPS,
        ),
    }

    override val spec = CheckSpec(
        id = access.id,
        category = access.category,
        title = access.title,
        severity = access.severity,
        explanation = access.explanation + " Android keeps this in its app-ops service, which only " +
            "the ADB or Shizuku tier can read.",
        remediation = access.remediation,
        // The dump's op lines have this shape from Android 10; older output is not parsed.
        minSdk = access.minSdk,
        requires = setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS),
        timeout = 15.seconds,
        failsWhen = access.failsWhen,
    )

    override suspend fun run(context: ScanContext): Outcome {
        val dump = when (val reading = dumpsys.dump(BackgroundSensorUseCheck.SERVICE)) {
            is Reading.Value -> reading
            is Reading.Unsupported -> return Outcome.unsupported(
                "The app-ops service is not available (${reading.reason})",
                listOf(reading.toEvidence("App-op modes")),
            )
            is Reading.Unavailable -> return Outcome.unknown(
                "App-op modes could not be read (${reading.reason})",
                listOf(reading.toEvidence("App-op modes")),
            )
        }
        val source = dump.source
        val parsed = when (val result = AppOpModes.inModes(dump.value, setOf(access.op), access.modes)) {
            is AppOpModes.Result.Failed -> return Outcome.unknown(
                "App-op modes are in a format Droynis doesn't recognize (${result.reason})",
                listOf(Evidence("App-op modes", null, source, note = result.reason)),
            )
            is AppOpModes.Result.Parsed -> result
        }
        val checked = Evidence("App-op package entries in this profile", parsed.packages.toString(), source)
        if (parsed.grants.isEmpty()) return Outcome.pass("No app ${access.phrase}", listOf(checked))

        // Only now are system apps worth telling apart; without the app list that is impossible.
        val installed = when (val apps = packages.installedApps()) {
            is Reading.Value -> apps.value
            else -> return Outcome.unknown(
                "Some apps ${access.phrase}, but the app list to tell system apps apart could not be read",
                listOf(checked, apps.toEvidence("Installed apps") { "${it.size} apps" }),
            )
        }
        val byPackage = installed.associateBy { it.packageName }
        val byUid by lazy(LazyThreadSafetyMode.NONE) { installed.groupBy { it.uid } }

        // A uid-wide grant with no package in the dump still names the app through its uid.
        val holders = parsed.grants.flatMap { grant ->
            val named = grant.packageName?.let(::listOf)
                ?: AppOpModes.uidOf(grant.uid)?.let { uid -> byUid[uid]?.map { it.packageName } }
            named.orEmpty().ifEmpty { listOf(null) }.map { it to grant }
        }.distinctBy { it.first ?: it.second.uid }

        val own = holders.filter { it.first != null && it.first == context.appPackage }
        val expected = holders.filter { it.first in access.expected }
        val system = holders.filter { (pkg, _) -> pkg != null && byPackage[pkg]?.isSystem == true }
        // Keep grants that cannot be matched to this profile's installed-app inventory.
        val (trusted, flagged) = context.splitTrusted(holders - own.toSet() - expected.toSet() - system.toSet()) { it.first }

        val evidence = buildList {
            add(checked)
            flagged.forEach { (pkg, grant) ->
                add(holderEvidence(pkg, grant, source, note = modeNote(grant), trust = Trust.COUNTED.takeIf { pkg != null }))
            }
            trusted.forEach { (pkg, grant) ->
                add(holderEvidence(pkg, grant, source, note = withTrustNote(modeNote(grant), trusted = true), trust = Trust.TRUSTED))
            }
            val notCounted = { pkg: String? -> Trust.NOT_COUNTED.takeIf { pkg != null } }
            expected.forEach { (pkg, grant) -> add(holderEvidence(pkg, grant, source, note = "an app store; not counted", trust = notCounted(pkg))) }
            own.forEach { (pkg, grant) -> add(holderEvidence(pkg, grant, source, note = "Droynis itself; not counted", trust = notCounted(pkg))) }
            if (system.isNotEmpty()) add(Evidence(access.systemLabel, system.size.toString(), source))
        }
        if (flagged.isEmpty() && expected.isNotEmpty()) {
            val allowed = (expected + trusted).mapNotNull { (pkg, _) -> pkg?.let(packages::label) }.distinct()
            return Outcome.pass("Allowed to install apps: ${allowed.joinNames()}. No unexpected user apps found.", evidence)
        }
        if (flagged.isEmpty() && trusted.isNotEmpty()) {
            return Outcome.pass(onlyTrusted(access.phrase, trusted.mapNotNull { it.first?.let(packages::label) }), evidence)
        }
        if (flagged.isEmpty()) return Outcome.pass("No user app ${access.phrase}", evidence)

        val names = flagged.map { (pkg, grant) -> pkg?.let(packages::label) ?: "an app with uid ${grant.uid}" }.distinct()
        return Outcome.fail("${count(names.size, "app")} ${access.phrase}: ${names.joinNames()}", evidence)
    }

    private fun holderEvidence(pkg: String?, grant: OpGrant, source: Source, note: String?, trust: Trust? = null) =
        Evidence(
            access.label,
            pkg?.let { "${packages.label(it)} ($it)" } ?: "unknown app (uid ${grant.uid})",
            source,
            note = note,
            packageName = pkg,
            trust = trust,
        )

    private fun modeNote(grant: OpGrant): String? =
        if (grant.mode == "foreground") "only while the app is in use" else null
}
