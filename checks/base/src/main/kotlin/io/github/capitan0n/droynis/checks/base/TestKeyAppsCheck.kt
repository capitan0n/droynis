package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.SettingsActions
import io.github.capitan0n.droynis.core.Severity
import kotlin.time.Duration.Companion.seconds

/** Compare current signing certificates. Debug certificate names are only a supporting clue. */
class TestKeyAppsCheck(
    private val footprints: AppFootprintProbe,
    private val packages: PackageInventory,
) : Check {

    override val spec = CheckSpec(
        id = "SUSP-5006",
        category = Category.SUSPICIOUS_APPS,
        title = "Public test certificates and debug builds",
        severity = Severity.NOTICE,
        explanation = "Droynis compares the SHA-256 of current signing certificates with public Android test " +
            "certificates. Anyone can sign a build with the published test keys. A debuggable build with " +
            "the usual Android Debug certificate name gets a notice. Each developer can generate their own debug key.",
        remediation = Remediation(
            text = "Uninstall apps listed here unless you built them yourself or know where they came from, and " +
                "install them again from the developer or an app store.",
            settingsActions = listOf(SettingsActions.APPS),
        ),
        timeout = 30.seconds,
        failsWhen = "a user app matches a public AOSP test certificate (warning) or is debuggable " +
            "and uses the standard Android Debug certificate name",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val apps = readSightings(footprints, packages) { return it }
        val evidence = mutableListOf(apps.inspected(withDisabled = true))
        val inventory = packages.byPackage().orEmpty()
        val unread = apps.installed.count { it.footprint.signerSha256.isEmpty() }
        val found = apps.installed.mapNotNull { app ->
            val footprint = app.footprint
            val test = footprint.signerSha256.firstOrNull { it in TEST_CERTIFICATES }
            when {
                test != null -> app to test
                inventory[app.packageName]?.isDebuggable == true && footprint.signerSubjects.any { attributes(it) == DEBUG } ->
                    app to null
                else -> null
            }
        }
        val (trusted, counted) = context.splitTrusted(found) { it.first.packageName }
        evidence += found.map { item ->
            val (app, digest) = item
            val details = if (digest == null) "debuggable build with an Android Debug certificate name"
                else "public AOSP test certificate (SHA-256 $digest)"
            app.evidence("Signing certificate", apps.source, details, item in trusted, counted = true, showVisibility = false)
        }
        if (unread > 0) {
            evidence += Evidence("Signing certificates", null, apps.source,
                note = "Unavailable for ${count(unread, "app")}")
            if (counted.isEmpty()) return Outcome.unknown("Some signing certificates could not be read", evidence)
        }
        if (found.isEmpty()) return Outcome.pass(NONE, evidence)
        if (counted.isEmpty()) {
            return Outcome.pass(onlyTrusted("match the test or debug criteria", trusted.map { it.first.name }), evidence)
        }
        return Outcome.fail(
            "${count(counted.size, "app")} matching the test or debug criteria: ${counted.map { it.first }.names()}",
            evidence,
            escalation = Severity.WARNING.takeIf { counted.any { it.second != null } },
        )
    }

    internal companion object {
        const val NONE = "No matching test certificates or debug builds found"

        /** The debug keystore Android's build tools create: `CN=Android Debug, O=Android, C=US`. */
        private val DEBUG = mapOf("CN" to "Android Debug", "O" to "Android", "C" to "US")

        // SHA-256 of DER, from AOSP platform/build/target/product/security/*.x509.pem.
        // Git tree 9900c158ef61e0200ad034d0b80f6f79cd16d738. Subjects alone are not unique.
        private val TEST_CERTIFICATES = setOf(
            "a6ccc500ff0e7421200eb66a7fe174ef1b00e52ca91727070cbedf061ff76c35", // bluetooth
            "ce7b2b47ae2b7552c8f92cc29124279883041fb623a5f194a82c9bf15d492aa0", // cts_uicc_2021
            "465983f7791f2abeb43ea2cbdc7f21a8260b72bc08a55c839fc1a43bc741a81e", // media
            "e1dbadce60dc080d15b58a014b0dcf9400e24de23fa00b287a5a982bfebda2ee", // networkstack
            "fae9122a8721d6e2a196d2224dffcf773c9127e2bb956cbddb40b009192ffdfd", // nfc
            "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8", // platform
            "abf21f9e2af1d881cc673fddcefa6ed9c269a437bd64b279cf45844cfd589126", // sdk_sandbox
            "28bbfe4a7b97e74681dc55c2fbb6ccb8d6c74963733f6af6ae74d8c3a6e879fd", // shared
            "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc", // testkey
        )

        /**
         * An RFC 2253 name's attributes by type, e.g. "C=US,O=Android,CN=Android Debug". Attributes
         * printed as OIDs (emailAddress) are dropped, so the AOSP keys' email doesn't matter.
         */
        fun attributes(subject: String): Map<String, String> =
            subject.split(Regex("""(?<!\\),"""))
                .mapNotNull { part ->
                    val type = part.substringBefore('=', "").trim()
                    val value = part.substringAfter('=', "").trim().replace("\\", "")
                    if (type.isEmpty() || type.first().isDigit()) null else type.uppercase() to value
                }
                .toMap()
    }
}
