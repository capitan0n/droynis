package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.RadioProbe
import io.github.capitan0n.droynis.checks.base.SafetyCenterDump
import io.github.capitan0n.droynis.checks.base.SafetyCenterProbe
import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class SafetyCenterChecksTest {
    private val context = ScanContext(ZonedDateTime.now(), 37, Capabilities(setOf(Grant.ROOT)), appUid = 10123)
    private val source = Source("dumpsys safety_center", Grant.ROOT)
    private val header = "SafetyCenterService{mDeviceSupportsSafetyCenter=true, mConfigAvailable=true}\n" +
        "safety_center_is_enabled=true\n"
    private val radios = object : RadioProbe {
        override fun locationEnabled() = Reading.Value(false, source)
        override fun nfcEnabled() = error("unused")
        override fun secureNfcEnabled() = error("unused")
    }
    private fun probe(text: String) = object : SafetyCenterProbe {
        override fun safetyCenter() = SafetyCenterDump.parse(Reading.Value(text, source), 10123)
    }

    @Test
    fun `unsupported firmware is not a disabled dashboard`() = runTest {
        val unsupported = header.replace("true", "false") + "SOURCE DATA (0)"
        val check = SafetyCenterCheck(probe(unsupported))
        assertEquals(Severity.INFO, check.spec.severity)
        assertTrue(check.spec.informationalOnly)
        assertEquals(Status.UNSUPPORTED, check.run(context).status)
        assertEquals("Safety Center is off", SafetyCenterCheck(probe(header.replace("is_enabled=true", "is_enabled=false"))).run(context).summary)
        assertEquals("Safety Center is on", SafetyCenterCheck(probe(header)).run(context).summary)
        assertEquals(Status.UNKNOWN, SafetyCenterCheck(probe("permission denied")).run(context).status)
    }

    @Test
    fun `only an explicit switch settles on or off and location limits automatic alerts`() = runTest {
        suspend fun check(text: String) = TrackerAlertsCheck(
            probe(header + "[9] SafetySourceKey{mSourceId='GoogleRogueTag', mUserId=0} -> SafetySourceData{" +
                "mStatus=SafetySourceStatus{mTitle=Unknown tracker alerts, mSummary=$text, mSeverityLevel=200, " +
                "mPendingIntent=null, mIconAction=null, mEnabled=true}, mIssues=[]}"), radios,
        ).run(context)
        val empty = check("No tracker alerts")
        assertEquals(Status.MANUAL_REVIEW, empty.status)
        assertTrue(empty.summary.contains("No tracker alerts reported"))
        assertTrue(check("Unknown tracker alerts are on").summary.contains("Location"))
        assertEquals("Tracker alerts are off", check("Off").summary)
        assertTrue(check("Unknown tracker detected").summary.contains("reports an unknown tracker"))
        assertEquals(Status.MANUAL_REVIEW, check("Unrecognized text").status)
    }
}
