package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.evaluate

private const val PRIVAPP = "ro.control_privapp_permissions"
private const val METADATA = "ro.crypto.metadata.enabled"
private const val VERITY = "ro.boot.veritymode"
private const val DONE = "odsign.verification.done"
private const val SUCCESS = "odsign.verification.success"
private const val MTE_SUPPORT = "ro.arm64.memtag.bootctl_supported"
private const val MTE_MODE = "arm64.memtag.bootctl"
private const val MTE_LOADED = "arm64.memtag.bootctl_loaded"
private val overrides = listOf(
    "persist.arm64.memtag.system_server",
    "persist.arm64.memtag.app.com.android.nfc",
    "persist.arm64.memtag.app.com.android.se",
    "persist.arm64.memtag.app.com.google.android.bluetooth",
)
private val mteKeys = listOf(MTE_SUPPORT, MTE_MODE, MTE_LOADED) + overrides

/** The privileged readers share this closed list. Never enumerate user-installed apps or identifiers. */
val HARDENING_KEYS: List<String> = listOf(PRIVAPP, METADATA, VERITY, DONE, SUCCESS) + mteKeys

private fun SystemProperties.report(
    keys: List<String>,
    describe: (Map<String, String>) -> String?,
): Outcome {
    val read = all()
    val values = (read as? Reading.Value)?.value.orEmpty().filterKeys { it in keys }
        .mapValues { it.value.trim() }.filterValues { it.isNotEmpty() }
    val evidence = keys.map { key ->
        val value = values[key]
        Evidence(key, value, read.source, note = if (value == null) "Not reported or inaccessible" else null)
    }
    return read.evaluate("System properties", evidence) {
        val summary = describe(values)
        when {
            summary != null -> Outcome.pass(summary, evidence)
            values.isEmpty() -> Outcome.unknown("Android did not expose the requested properties", evidence)
            else -> Outcome.unknown("The reported values are incomplete or unrecognized", evidence)
        }
    }
}

private fun String?.flag(): Boolean? = when (this) {
    "1", "true" -> true
    "0", "false" -> false
    else -> null
}

class PrivilegedPermissionsCheck(private val properties: SystemProperties) : Check {
    override val spec = CheckSpec(
        id = "INTG-1061",
        category = Category.DEVICE_INTEGRITY,
        title = "Privileged app permission allowlist",
        severity = Severity.INFO,
        informationalOnly = true,
        explanation = "Android can restrict which privileged permissions preinstalled apps receive. " +
            "This check reads the system's enforcement mode. It cannot verify the contents of the allowlist.",
        remediation = Remediation("If the mode is unexpected, check the firmware documentation and available system updates."),
        failsWhen = "never (reports the allowlist enforcement mode)",
    )

    override suspend fun run(context: ScanContext) = properties.report(listOf(PRIVAPP)) {
        when (it[PRIVAPP]) {
            "enforce" -> "Android enforces the privileged permission allowlist"
            "log" -> "Android logs privileged permission violations without enforcing the allowlist"
            "disable" -> "Privileged permission allowlist enforcement is disabled"
            else -> null
        }
    }
}

class MetadataEncryptionCheck(
    private val properties: SystemProperties,
    private val rootLayout: () -> Reading<StorageLayout>? = { null },
) : Check {
    override val spec = CheckSpec(
        id = "INTG-1062",
        category = Category.DEVICE_INTEGRITY,
        title = "Storage metadata encryption",
        severity = Severity.INFO,
        informationalOnly = true,
        minSdk = 28,
        explanation = "File sizes and timestamps can reveal information even when file contents are encrypted. " +
            "With root, Droynis can also check the device mounted at /data and its storage configuration. " +
            "Vendor-specific encryption may be invisible to this check.",
        remediation = Remediation("Review storage encryption in the phone manufacturer's security documentation."),
        failsWhen = "never (reports metadata encryption evidence)",
    )

    override suspend fun run(context: ScanContext) = properties.report(listOf(METADATA)) {
        when (it[METADATA].flag()) {
            true -> "Android reports metadata encryption enabled"
            false -> "Android reports metadata encryption disabled"
            null -> null
        }
    }.withStorageFallback(context, rootLayout, metadata = true)
}

class VerityModeCheck(
    private val properties: SystemProperties,
    private val rootLayout: () -> Reading<StorageLayout>? = { null },
) : Check {
    override val spec = CheckSpec(
        id = "INTG-1063",
        category = Category.DEVICE_INTEGRITY,
        title = "Partition verification (dm-verity)",
        severity = Severity.INFO,
        informationalOnly = true,
        explanation = "Android can check system blocks as it reads them. This boot property describes how " +
            "the system handles verification errors. With root, Droynis can also look for active " +
            "verity targets when the boot mode is unavailable.",
        remediation = Remediation("Compare this mode with the bootloader result and the installed OS documentation."),
        failsWhen = "never (reports dm-verity mode or active targets)",
    )

    override suspend fun run(context: ScanContext) = properties.report(listOf(VERITY)) {
        when (it[VERITY]) {
            "enforcing" -> "dm-verity reports enforcing mode"
            "eio" -> "dm-verity returns an I/O error for corrupt blocks"
            "logging" -> "dm-verity reports logging mode"
            "disabled" -> "Android reports dm-verity disabled"
            "panicking" -> "dm-verity reports panic mode"
            else -> null
        }
    }.withStorageFallback(context, rootLayout, metadata = false)
}

class CompiledCodeCheck(private val properties: SystemProperties) : Check {
    override val spec = CheckSpec(
        id = "INTG-1064",
        category = Category.DEVICE_INTEGRITY,
        title = "Compiled system code verification (odsign)",
        severity = Severity.INFO,
        informationalOnly = true,
        minSdk = 31,
        explanation = "Android's odsign service checks compiled runtime files during boot. " +
            "These flags describe its last reported result and cover only the files it checks.",
        remediation = Remediation("If verification was unsuccessful, check for system updates and scan again after a restart."),
        failsWhen = "never (reports odsign completion and result)",
    )

    override suspend fun run(context: ScanContext) = properties.report(listOf(DONE, SUCCESS)) {
        when (it[DONE].flag()) {
            true -> when (it[SUCCESS].flag()) {
                true -> "odsign reports successful verification of compiled system code"
                false -> "odsign reports unsuccessful verification of compiled system code"
                null -> null
            }
            false -> if (SUCCESS !in it || it[SUCCESS].flag() == false) "odsign has not finished verification" else null
            null -> null
        }
    }
}

class MemoryTaggingCheck(private val properties: SystemProperties) : Check {
    override val spec = CheckSpec(
        id = "INTG-1065",
        category = Category.DEVICE_INTEGRITY,
        title = "Memory Tagging Extension (MTE)",
        severity = Severity.INFO,
        informationalOnly = true,
        minSdk = 33,
        explanation = "Memory tagging can catch memory access errors. Droynis reads the boot configuration and " +
            "selected process overrides. These settings cannot establish which processes use MTE right now.",
        remediation = Remediation("Review the boot mode and individual overrides below. Device defaults vary by build."),
        failsWhen = "never (reports MTE boot controls and selected overrides)",
    )

    override suspend fun run(context: ScanContext) = properties.report(mteKeys) { values ->
        val support = values[MTE_SUPPORT].flag()
        val mode = values[MTE_MODE]
        val modes = mode?.split(',').orEmpty()
        val validModes = setOf("memtag", "memtag-once", "memtag-kernel", "memtag-kernel-once")
        val boot = when {
            MTE_SUPPORT in values && support == null -> return@report null
            mode != null && support == false -> return@report null
            mode == "default" -> "MTE boot mode uses the device default"
            mode == "memtag-off" -> "MTE boot mode requests tagging off"
            mode != null && modes.all { it in validModes } -> "Requested MTE boot mode is $mode"
            mode != null -> return@report null
            support == true -> "MTE boot controls are supported"
            support == false -> "MTE boot controls are unsupported"
            else -> return@report null
        }
        val off = overrides.count { values[it] == "off" }
        when (off) {
            0 -> boot
            1 -> "$boot. One selected process setting is off"
            else -> "$boot. $off selected process settings are off"
        }
    }
}

class ScreenShareProtectionsCheck(private val settings: SystemSettings) : Check {
    override val spec = CheckSpec(
        id = "ACCS-2017",
        category = Category.ACCESS_CONTROL,
        title = "Screen sharing protections",
        severity = Severity.INFO,
        informationalOnly = true,
        minSdk = 35,
        explanation = "Android can hide sensitive notifications and app content during screen sharing. " +
            "This developer switch can disable those protections. Some recording apps are exempt.",
        remediation = Remediation(
            "In Developer options, turn off “Disable screen share protections” when you finish testing.",
            settingsActions = listOf(SettingsActions.DEVELOPER_OPTIONS),
        ),
        failsWhen = "never (reports the screen sharing protection override)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val read = settings.global(KEY)
        val evidence = listOf(read.settingEvidence(KEY))
        return read.evaluate("Screen sharing override", evidence) {
            when (switchState(it)) {
                SwitchState.ON -> Outcome.pass("Developer options disable screen sharing protections", evidence)
                SwitchState.OFF -> Outcome.pass("The override to disable screen sharing protections is off", evidence)
                SwitchState.UNSET -> Outcome.pass("No override set. Android defaults to protecting shared content", evidence)
                SwitchState.UNEXPECTED -> Outcome.unknown("Unrecognized screen sharing override", evidence)
            }
        }
    }

    companion object {
        const val KEY = "disable_screen_share_protections_for_apps_and_notifications"
    }
}
