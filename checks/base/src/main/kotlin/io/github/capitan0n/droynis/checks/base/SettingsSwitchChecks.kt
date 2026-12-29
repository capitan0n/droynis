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

class PasswordVisibilityCheck(private val settings: SystemSettings) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2003",
        category = Category.ACCESS_CONTROL,
        title = "Password visibility",
        severity = Severity.NOTICE,
        explanation = "With \"Show passwords\" on, each character you type into a password field stays " +
            "visible for a moment. Someone looking over your shoulder, a screen recording or a malicious " +
            "accessibility service can pick it up.",
        remediation = Remediation(
            text = "Turn off \"Show passwords\" (Settings › Privacy on most phones, Settings › Security on " +
                "older ones).",
            settingsActions = listOf(SettingsActions.PRIVACY, SettingsActions.SECURITY),
            highlightKey = "show_password",
        ),
        failsWhen = "typed password characters are shown",
    )

    override suspend fun run(context: ScanContext): Outcome =
        settings.system(TEXT_SHOW_PASSWORD).failWhenSwitchIsOn(
            key = TEXT_SHOW_PASSWORD,
            subject = "Password visibility",
            onSummary = "Typed password characters are shown briefly",
            offSummary = "Password characters stay hidden while you type",
            // TextKeyListener defaults to showing passwords when this key is unset.
            whenUnset = { Outcome.fail("Typed password characters are shown briefly (Android default)", it) },
        )

    companion object {
        /** `Settings.System.TEXT_SHOW_PASSWORD` */
        const val TEXT_SHOW_PASSWORD = "show_password"
    }
}

/**
 * Android 11+ notification history. While it is on, system_server saves each notification's app,
 * title, text and icon to /data/system_ce/<user>/notification_history and keeps 24 hours of it.
 * That copy outlives the notification and the app's own copy of the message, like the iOS
 * notification store the FBI read deleted Signal messages from.
 */
class NotificationHistoryCheck(private val settings: SystemSettings) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2008",
        category = Category.ACCESS_CONTROL,
        title = "Notification history",
        severity = Severity.NOTICE,
        explanation = "With notification history on, Android saves the text of every notification from the " +
            "last 24 hours, message previews and one-time login codes included. The copy stays after you " +
            "dismiss the notification and after the app deletes the message or makes it disappear. Anyone " +
            "who gets into the unlocked phone can scroll through it, and forensic tools can extract it.",
        remediation = Remediation(
            text = "Turn off notification history (Settings › Notifications › Notification history); Android " +
                "then deletes what it saved. In messaging apps, also hide message content in notifications, " +
                "for example in Signal under Settings › Notifications › Show.",
            settingsActions = listOf(
                SettingsActions.NOTIFICATION_HISTORY,
                SettingsActions.NOTIFICATIONS,
            ),
        ),
        minSdk = 30,
        failsWhen = "notification history is on, keeping 24 hours of notification text",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val offSummary = "Notification history is off"
        return settings.secure(NOTIFICATION_HISTORY_ENABLED).failWhenSwitchIsOn(
            key = NOTIFICATION_HISTORY_ENABLED,
            subject = "Notification history setting",
            onSummary = "Notification history is on",
            offSummary = offSummary,
            // NotificationHistoryManager defaults to off when this key is unset.
            whenUnset = { Outcome.pass(offSummary, it) },
        )
    }

    companion object {
        /** `Settings.Secure.NOTIFICATION_HISTORY_ENABLED` (hidden, readable) */
        const val NOTIFICATION_HISTORY_ENABLED = "notification_history_enabled"
    }
}

class WirelessDebuggingCheck(private val settings: SystemSettings) : Check {

    override val spec = CheckSpec(
        id = "ACCS-2012",
        category = Category.ACCESS_CONTROL,
        title = "Wireless debugging",
        severity = Severity.WARNING,
        explanation = "Wireless debugging exposes adb on the Wi-Fi network. Any computer you have paired " +
            "can then install apps and control the phone over the network, without a cable.",
        remediation = Remediation(
            text = "Turn off Wireless debugging in Developer options and remove paired devices you no " +
                "longer use. Android also turns it off when you leave the Wi-Fi network.",
            settingsActions = listOf(SettingsActions.DEVELOPER_OPTIONS),
            highlightKey = "toggle_adb_wireless",
        ),
        minSdk = 30,
        failsWhen = "adb over Wi-Fi is on",
    )

    override suspend fun run(context: ScanContext): Outcome =
        settings.global(ADB_WIFI_ENABLED).failWhenSwitchIsOn(
            key = ADB_WIFI_ENABLED,
            subject = "Wireless debugging state",
            onSummary = "Wireless debugging is on",
            offSummary = "Wireless debugging is off",
        )

    companion object {
        const val ADB_WIFI_ENABLED = "adb_wifi_enabled"
    }
}

class BluetoothCheck(private val settings: SystemSettings) : Check {

    override val spec = CheckSpec(
        id = "NETW-3004",
        category = Category.NETWORK,
        title = "Bluetooth",
        severity = Severity.INFO,
        informationalOnly = true,
        explanation = "A radio that is on can be attacked: Bluetooth flaws such as BlueBorne and BLUFFS " +
            "let nearby attackers reach a phone without pairing. Leaving it on also makes the device " +
            "easier to notice and track nearby.",
        remediation = Remediation(
            text = "Turn Bluetooth off when you are not using headphones, a watch or a car.",
            settingsActions = listOf(SettingsActions.BLUETOOTH),
        ),
        failsWhen = "never (reports the Bluetooth state)",
    )

    override suspend fun run(context: ScanContext): Outcome =
        settings.global(BLUETOOTH_ON).failWhenSwitchIsOn(
            key = BLUETOOTH_ON,
            subject = "Bluetooth state",
            onSummary = "Bluetooth is on",
            offSummary = "Bluetooth is off",
            // 2 also means on while in airplane mode.
            onValues = setOf("1", "2"),
            informationalOnly = spec.informationalOnly,
        )

    companion object {
        /** `Settings.Global.BLUETOOTH_ON` */
        const val BLUETOOTH_ON = "bluetooth_on"
    }
}

private fun Reading<String?>.failWhenSwitchIsOn(
    key: String,
    subject: String,
    onSummary: String,
    offSummary: String,
    onValues: Set<String> = setOf("1"),
    informationalOnly: Boolean = false,
    whenUnset: (List<Evidence>) -> Outcome = { Outcome.unknown("$key is not set", it) },
): Outcome {
    val evidence = listOf(settingEvidence(key))
    return evaluate(subject, evidence) { raw ->
        when (switchState(raw, on = onValues)) {
            SwitchState.ON -> if (informationalOnly) Outcome.pass(onSummary, evidence) else Outcome.fail(onSummary, evidence)
            SwitchState.OFF -> Outcome.pass(offSummary, evidence)
            SwitchState.UNSET -> whenUnset(evidence)
            SwitchState.UNEXPECTED -> Outcome.unknown("Unexpected value \"$raw\" for $key", evidence)
        }
    }
}
