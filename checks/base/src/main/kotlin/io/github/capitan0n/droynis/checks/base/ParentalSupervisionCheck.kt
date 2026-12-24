package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.toEvidence

class ParentalSupervisionCheck(
    private val familyLinkProfileOwner: () -> Reading<Boolean>,
    private val supervisionDump: () -> Reading<String>,
) : Check {
    override val spec = CheckSpec(
        id = "ACCS-2022",
        category = Category.ACCESS_CONTROL,
        title = "Parental supervision",
        severity = Severity.INFO,
        explanation = "Parental supervision can set limits on apps, screen time and content. " +
            "Droynis checks for an active Family Link profile owner. On Android 16 and later, it can also " +
            "read Android's supervision state when the scan has ADB, Shizuku or root access. Controls set " +
            "only in a Google account, Google Play or a third-party app can be outside these Android signals.",
        remediation = Remediation(
            "Search Settings for Parental controls. On older phones, also look under Settings › Google " +
                "or Digital Wellbeing & parental controls. If Family Link is in use, review the controls " +
                "with the person who manages them.",
        ),
        failsWhen = "Android reports active supervision or the Family Link profile owner is active (information only)",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val familyLink = familyLinkProfileOwner()
        val familyEvidence = familyLink.toEvidence("Family Link profile owner") {
            if (it) "active" else "absent"
        }
        if (familyLink is Reading.Value && familyLink.value) {
            return Outcome.fail("Family Link is the active profile owner for this profile", listOf(familyEvidence))
        }

        val android = androidSupervision(context)
        val evidence = listOf(familyEvidence, android.toEvidence("Android supervision") { if (it) "on" else "off" })
        return when {
            android is Reading.Value && android.value ->
                Outcome.fail("Android reports active parental supervision for this profile", evidence)
            android is Reading.Value && (familyLink is Reading.Value || familyLink is Reading.Unsupported) ->
                Outcome.pass("Android reports supervision off and no Family Link profile owner was detected", evidence)
            android is Reading.Unsupported && familyLink is Reading.Value ->
                Outcome.unknown("No Family Link profile owner detected. Other parental controls need manual review", evidence)
            else -> Outcome.unknown("Could not verify parental supervision for this profile", evidence)
        }
    }

    private fun androidSupervision(context: ScanContext): Reading<Boolean> {
        // These early outcomes are prerequisites, not evidence that DUMP was used.
        val source = Source("Android supervision prerequisites (service not queried)")
        if (context.sdkInt < 36) return Reading.Unsupported("requires Android 16 or later", source)
        if (!context.capabilities.has(Grant.DUMP)) {
            return Reading.Unavailable("needs ADB, Shizuku or root access", source)
        }
        val userId = context.appUid?.div(100_000)
            ?: return Reading.Unavailable("could not identify the scanned profile", source)
        return when (val dump = supervisionDump()) {
            is Reading.Value -> parseSupervision(dump.value, userId)?.let { Reading.Value(it, dump.source) }
                ?: Reading.Unavailable("no unambiguous supervision state for this profile", dump.source)
            is Reading.Unavailable -> Reading.Unavailable("could not read the supervision service", dump.source)
            is Reading.Unsupported -> Reading.Unsupported("supervision service unavailable", dump.source)
        }
    }

    private companion object {
        val USER_HEADER = Regex("""^[ \t]*User (\d+):[ \t]*\r?$""", RegexOption.MULTILINE)
        val ENABLED_FIELD = Regex("""^[ \t]*supervisionEnabled:[ \t]*([^\r\n]*)""", RegexOption.MULTILINE)

        // AOSP SupervisionUserData.dump() prints separate blocks for every Android user.
        // Require one matching user and one explicit boolean. Never infer "off" from an absent field.
        fun parseSupervision(text: String, userId: Int): Boolean? {
            if (text.lineSequence().firstOrNull { it.isNotBlank() }?.trim() != "SupervisionService state:") return null
            val users = USER_HEADER.findAll(text).toList()
            val index = users.indices.singleOrNull { users[it].groupValues[1].toIntOrNull() == userId } ?: return null
            val end = users.getOrNull(index + 1)?.range?.first ?: text.length
            val block = text.substring(users[index].range.last + 1, end)
            return ENABLED_FIELD.findAll(block).singleOrNull()?.groupValues?.get(1)?.trim()?.toBooleanStrictOrNull()
        }
    }
}
