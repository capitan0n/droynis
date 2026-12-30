package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext

/** Optional extra evidence for ordinary checks. The platform caches only the parsed snapshot. */
interface SafetyCenterProbe {
    fun safetyCenter(): Reading<SafetyCenterSnapshot>? = null
}

internal fun SafetyCenterProbe?.availableCenter(context: ScanContext): Reading.Value<SafetyCenterSnapshot>? {
    if (context.sdkInt < 33 || !context.capabilities.has(Grant.DUMP)) return null
    return (this?.safetyCenter() as? Reading.Value)?.takeIf { it.value.enabled }
}

enum class TrackerSwitch { ON, OFF, UNVERIFIED }

data class SafetyCenterSnapshot(
    val enabled: Boolean,
    val lockType: String? = null,
    val fingerprintEnrolled: Boolean? = null,
    val faceEnrolled: Boolean? = null,
    val playScan: String? = null,
    val playWarning: Boolean = false,
    val findHubWarning: String? = null,
    val trackerSwitch: TrackerSwitch = TrackerSwitch.UNVERIFIED,
    val trackerReport: String? = null,
)

/**
 * The dump also contains the configuration, past issues, timestamps and other users' data.
 * Read only current source rows for this profile. No free-form issue text, account details,
 * tracker identifiers or pending intents are retained.
 */
object SafetyCenterDump {
    private val service = Regex("""SafetyCenterService\{.*\}""")
    private val supports = Regex("""\bmDeviceSupportsSafetyCenter=(true|false)\b""")
    private val config = Regex("""\bmConfigAvailable=(true|false)\b""")
    private val enabled = Regex("""safety_center_is_enabled=(true|false)""")
    // Android's ICU requires the literal closing brace to be escaped.
    private val key = Regex("""^(?:\[\d+\]\s+)?SafetySourceKey\{mSourceId='(\w+)', mUserId=(\d+)\}""")
    private val wanted = setOf(
        "AndroidLockScreen", "AndroidFaceUnlock", "AndroidFingerprintUnlock",
        "GooglePlayProtect", "GoogleFindMyDevice", "GoogleRogueTag",
    )
    private val scan = Regex(
        """(?:Play Protect scanned|Last scanned) (?:today|yesterday|just now|\d{1,3} (?:minute|hour|day)s? ago)""",
        RegexOption.IGNORE_CASE,
    )

    fun parse(dump: Reading<String>, uid: Int): Reading<SafetyCenterSnapshot> {
        when (dump) {
            is Reading.Unavailable -> return dump
            is Reading.Unsupported -> return dump
            is Reading.Value -> Unit
        }
        val source = dump.source
        val rows = mutableMapOf<String, Entry>()
        val seen = mutableSetOf<String>()
        val rejected = mutableSetOf<String>()
        var header: String? = null
        var flag: Boolean? = null
        var errors = false
        for (raw in dump.value.lineSequence()) {
            val line = raw.trim()
            if (line.startsWith("SafetyCenterService{") && service.matches(line)) {
                if (header != null) return Reading.Unavailable("Ambiguous Safety Center service", source)
                header = line
            } else if (line.startsWith("safety_center_is_enabled=")) {
                if (flag != null) return Reading.Unavailable("Ambiguous Safety Center flags", source)
                flag = enabled.matchEntire(line)?.groupValues?.get(1)?.toBooleanStrictOrNull()
            } else if (line.startsWith("SOURCE ERRORS (")) {
                errors = true
            } else if (line.startsWith("LAST UPDATED (") || line.startsWith("SOURCE STATES (")) {
                errors = false
            } else if ("SafetySourceKey{" in line) {
                val match = key.find(line) ?: continue
                val id = match.groupValues[1]
                if (id !in wanted || uid < 0 || match.groupValues[2].toIntOrNull() != uid / 100_000) continue
                if (errors) {
                    rejected += id
                    continue
                }
                val data = line.substring(match.range.last + 1)
                if (!data.startsWith(" -> SafetySourceData{")) continue
                if (!seen.add(id)) rejected += id
                entry(data)?.let { rows[id] = it }
            }
        }
        rows.keys.removeAll(rejected)
        val info = header.orEmpty()
        val supported = supports.find(info)?.groupValues?.get(1)?.toBooleanStrictOrNull()
        val configured = config.find(info)?.groupValues?.get(1)?.toBooleanStrictOrNull()
        if (supported == false) return Reading.Unsupported("This firmware does not support Safety Center", source)
        if (supported != true || configured == null || flag == null) {
            return Reading.Unavailable("Safety Center service state could not be verified", source)
        }
        if (!configured) return Reading.Unavailable("Safety Center configuration is unavailable", source)
        if (!flag) return Reading.Value(SafetyCenterSnapshot(false), source)
        val play = rows["GooglePlayProtect"]
        val hub = rows["GoogleFindMyDevice"]
        val tracker = rows["GoogleRogueTag"]
        val summary = tracker?.summary?.lowercase()?.removeSuffix(".")
        val snapshot = SafetyCenterSnapshot(
            enabled = true,
            lockType = rows["AndroidLockScreen"]?.takeIf { it.normal }?.summary
                ?.takeIf { it in setOf("PIN", "Pattern", "Password") },
            fingerprintEnrolled = rows["AndroidFingerprintUnlock"]?.enrolled("Add fingerprint", "Set up fingerprint"),
            faceEnrolled = rows["AndroidFaceUnlock"]?.enrolled("Add face", "Set up face unlock"),
            playScan = play?.summary?.takeIf(scan::matches),
            playWarning = play?.warning == true,
            findHubWarning = when {
                hub == null -> null
                hub.locationIssue || hub.summary == "Location is off" -> "Find Hub reports that Location is off"
                hub.warning -> "Find Hub reports a problem. Review it in Settings"
                else -> null
            },
            // mEnabled controls the Settings entry. A clear alert history says nothing about the switch.
            trackerSwitch = when (summary) {
                "on", "unknown tracker alerts are on", "tracker alerts are on" -> TrackerSwitch.ON
                "off", "unknown tracker alerts are off", "tracker alerts are off" -> TrackerSwitch.OFF
                else -> TrackerSwitch.UNVERIFIED
            },
            trackerReport = when {
                tracker == null -> null
                summary in setOf(
                    "unknown tracker detected", "tracker detected", "tracker traveling with you", "tracker travelling with you",
                    "unknown tracker traveling with you", "unknown tracker travelling with you",
                ) ->
                    "Safety Center reports an unknown tracker"
                tracker.warning -> "Check the tracker warning in Safety Center"
                summary == "no tracker alerts" && tracker.normal -> "No tracker alerts reported"
                else -> null
            },
        )
        return Reading.Value(snapshot, source)
    }

    private data class Entry(
        val summary: String,
        val severity: Int,
        val hasIssues: Boolean,
        val locationIssue: Boolean,
    ) {
        val normal get() = severity == 200 && !hasIssues
        val warning get() = severity >= 300 || hasIssues

        // Only the two separate AOSP biometric sources use these values for enrollment.
        // Require an explicit enrollment prompt before treating an unspecified status as absent.
        fun enrolled(vararg prompts: String): Boolean? = when {
            normal && summary !in prompts -> true
            severity == 100 && !hasIssues && summary in prompts -> false
            else -> null
        }
    }

    private fun entry(data: String): Entry? {
        if (!data.endsWith('}')) return null
        // Some sources publish a warning without a dashboard entry. Never infer switch state from it.
        if (data.startsWith(" -> SafetySourceData{mStatus=null, mIssues=[SafetySourceIssue{")) {
            return Entry("", 100, true, "mId=LocationDisabledIssue" in data)
        }
        if (!data.startsWith(" -> SafetySourceData{mStatus=SafetySourceStatus{")) return null
        val status = data.substringBefore("}, mIssues=[", "")
        if (!status.endsWith(", mEnabled=true")) return null
        val fields = status.substringBefore(", mPendingIntent=", "")
        val level = fields.substringAfterLast(", mSeverityLevel=", "").toIntOrNull() ?: return null
        if (level !in setOf(100, 200, 300, 400)) return null
        val summary = fields.substringBeforeLast(", mSeverityLevel=").substringAfter(", mSummary=", "").trim()
        val issues = data.substringAfter("}, mIssues=[", "")
        if (!issues.startsWith(']') && !issues.startsWith("SafetySourceIssue{")) return null
        return Entry(summary, level, issues.startsWith("SafetySourceIssue{"), "mId=LocationDisabledIssue" in issues)
    }
}
