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

/** Separate verifier settings from consent. Consent alone cannot establish current scanning. */
class PlayProtectCheck(
    private val settings: SystemSettings,
    private val safety: SafetyCenterProbe? = null,
) : Check {

    override val spec = CheckSpec(
        id = "APPS-4015",
        category = Category.APPS,
        title = "App scanning (Play Protect)",
        severity = Severity.WARNING,
        explanation = "Checks the Android package verifier, the stored verification consent and the separate ADB switch. " +
            "Safety Center can report a past scan. Neither a past scan nor stored consent proves scanning is still on. " +
            "Device policy can require ADB verification even when that switch is off.",
        remediation = Remediation(
            text = "Check that scanning is enabled in Play Protect (Play Store › your profile › Play Protect › Settings › " +
                "Scan apps with Play Protect), or under Settings › Security. The verifier only scans; it still " +
                "lets you install an app it warns about. For ADB installs, turn on Verify apps over USB in Developer options.",
            settingsActions = listOf(SettingsActions.SECURITY),
        ),
        failsWhen = "the verifier or the ADB verification switch is off, or verification consent was declined",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val verifier = settings.global(PACKAGE_VERIFIER_ENABLE)
        val consent = settings.global(PACKAGE_VERIFIER_USER_CONSENT)
        val adb = settings.global(PACKAGE_VERIFIER_INCLUDE_ADB)
        val center = safety.availableCenter(context)
        val scan = center?.value?.playScan
        val warning = center?.value?.playWarning == true
        val evidence = mutableListOf(
            verifier.settingEvidence(PACKAGE_VERIFIER_ENABLE),
            consent.settingEvidence(PACKAGE_VERIFIER_USER_CONSENT),
            adb.settingEvidence("Verify apps installed through ADB"),
        )
        if (center != null) {
            if (scan != null) evidence += Evidence("Last reported Play Protect scan", scan, center.source)
            if (warning) evidence += Evidence("Play Protect", "Review the Safety Center warning", center.source)
        }
        val master = (verifier as? Reading.Value)?.let { switchState(it.value) }
        val consentState = (consent as? Reading.Value)?.let { switchState(it.value, on = CONSENT_GIVEN, off = CONSENT_DECLINED) }
        return when {
            master == SwitchState.OFF -> Outcome.fail("The Android package verifier switch is off", evidence)
            consentState == SwitchState.OFF -> Outcome.fail("App verification consent was declined", evidence)
            (adb as? Reading.Value)?.let { switchState(it.value) } == SwitchState.OFF ->
                Outcome.fail("The switch to verify apps installed through ADB is off", evidence)
            warning -> Outcome.manualReview("Safety Center reports a Play Protect issue. Review it in Play Store.", evidence)
            master == SwitchState.ON -> Outcome.pass("The Android package verifier switch is on", evidence)
            scan != null -> Outcome.manualReview("$scan. Check whether scanning is still on.", evidence)
            consentState == SwitchState.ON -> Outcome.manualReview(
                "Verification consent is recorded. Check the current scanning switch in Play Protect.", evidence,
            )
            else -> verifier.evaluate("The app verifier setting", evidence) {
                Outcome.unknown("Could not tell whether app scanning is on", evidence)
            }
        }
    }

    companion object {
        /** `Settings.Global.PACKAGE_VERIFIER_ENABLE`: the master switch for the install-time verifier. */
        const val PACKAGE_VERIFIER_ENABLE = "package_verifier_enable"

        /** Stored verification consent. Only explicit acceptance or refusal is interpreted. */
        const val PACKAGE_VERIFIER_USER_CONSENT = "package_verifier_user_consent"

        const val PACKAGE_VERIFIER_INCLUDE_ADB = "verifier_verify_adb_installs"

        private val CONSENT_GIVEN = setOf("1")
        private val CONSENT_DECLINED = setOf("-1")
    }
}
