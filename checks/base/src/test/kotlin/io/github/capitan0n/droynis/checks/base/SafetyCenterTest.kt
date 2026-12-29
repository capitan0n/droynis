package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class SafetyCenterTest {
    private val context = scanContext().copy(appUid = 10123, capabilities = Capabilities(setOf(Grant.SHIZUKU)))
    private val header = "SafetyCenterService{mDeviceSupportsSafetyCenter=true, mConfigAvailable=true}\n" +
        "safety_center_is_enabled=true\n"

    private fun row(id: String, summary: String, severity: Int = 200, user: Int = 0, issues: String = "") =
        "[2] SafetySourceKey{mSourceId='$id', mUserId=$user} -> SafetySourceData{mStatus=SafetySourceStatus{" +
            "mTitle=Test, mSummary=$summary, mSeverityLevel=$severity, mPendingIntent=PendingIntent{abc}, " +
            "mIconAction=null, mEnabled=true}, mIssues=[$issues]}\n"

    private val pixel = header + "SOURCE DATA (6)\n" +
        row("AndroidFingerprintUnlock", "Fingerprint added") + row("AndroidFaceUnlock", "Add face", 100) +
        row("AndroidLockScreen", "PIN") + row("GooglePlayProtect", "Play Protect scanned yesterday") +
        row("GoogleFindMyDevice", "Location is off", 300, issues = "SafetySourceIssue{mId=LocationDisabledIssuemTitle=Location is off}") +
        row("GoogleRogueTag", "No tracker alerts")

    private fun read(text: String, uid: Int = 10123) = SafetyCenterDump.parse(value(text), uid)
    private fun snapshot(text: String) = (read(text) as Reading.Value).value
    private fun probe(text: String) = object : SafetyCenterProbe {
        override fun safetyCenter() = read(text)
    }

    @Test
    fun `Pixel alerts history does not set the tracker switch`() {
        val result = snapshot(pixel)
        assertTrue(result.enabled)
        assertEquals(TrackerSwitch.UNVERIFIED, result.trackerSwitch)
        assertEquals("No tracker alerts reported", result.trackerReport)
        assertEquals("PIN", result.lockType)
        assertEquals(true, result.fingerprintEnrolled)
        assertEquals(false, result.faceEnrolled)
        assertEquals("Play Protect scanned yesterday", result.playScan)
        assertEquals("Find Hub reports that Location is off", result.findHubWarning)
    }

    @Test
    fun `source keys are profile specific and timestamp rows are not source data`() {
        val text = pixel + row("AndroidLockScreen", "Password", user = 10) +
            "LAST UPDATED (1)\n[0] SafetySourceKey{mSourceId='GooglePlayProtect', mUserId=0} -> 123\n"
        val other = (read(text, 1010123) as Reading.Value).value
        assertEquals("Password", other.lockType)
        assertEquals(null, other.playScan)
        assertEquals("PIN", snapshot(text).lockType)
        assertEquals(null, snapshot(pixel + row("AndroidLockScreen", "Pattern")).lockType)
        assertEquals(null, snapshot(pixel + "SOURCE ERRORS (1)\n[0] SafetySourceKey{mSourceId='AndroidLockScreen', mUserId=0}").lockType)
    }

    @Test
    fun `disabled unsupported and unreadable are distinct and never use old rows`() {
        assertTrue(read("SafetyCenterService{mDeviceSupportsSafetyCenter=false, mConfigAvailable=false}\n" +
            "safety_center_is_enabled=false\nSOURCE DATA (0)") is Reading.Unsupported)
        assertTrue(read("Permission Denial") is Reading.Unavailable)
        assertTrue(read(header.substringBefore('\n')) is Reading.Unavailable)
        assertEquals(SafetyCenterSnapshot(false), snapshot(pixel.replace("is_enabled=true", "is_enabled=false")))
        assertEquals(null, snapshot(pixel.replace("mEnabled=true", "mEnabled=false")).fingerprintEnrolled)
        assertEquals(null, snapshot(header + row("GooglePlayProtect", "a private account name")).playScan)
        assertEquals(null, snapshot(header + row("AndroidFaceUnlock", "Face", 100)).faceEnrolled)
    }

    @Test
    fun `a warning without a status stays distinct from a switch or a confirmed tracker`() {
        val issue = "[1] SafetySourceKey{mSourceId='GoogleRogueTag', mUserId=0} -> SafetySourceData{" +
            "mStatus=null, mIssues=[SafetySourceIssue{mId=Example, mTitle=Private details, mSeverityLevel=300}]}"
        val result = snapshot(header + issue)
        assertEquals(TrackerSwitch.UNVERIFIED, result.trackerSwitch)
        assertEquals("Check the tracker warning in Safety Center", result.trackerReport)
        assertTrue("Private details" !in result.toString())
    }

    @Test
    fun `screen lock type only supplements a secure lock`() = runTest {
        val secure = LockScreenCheck(FakeKeyguard(value(true)), probe(pixel)).run(context)
        assertEquals("Screen lock type is PIN", secure.summary)
        assertEquals(Status.FAIL, LockScreenCheck(FakeKeyguard(value(false)), probe(pixel)).run(context).status)
        val gated = object : SafetyCenterProbe {
            override fun safetyCenter(): Reading<SafetyCenterSnapshot> = error("No eligible route")
        }
        assertEquals(Status.PASS, LockScreenCheck(FakeKeyguard(value(true)), gated).run(scanContext()).status)
        assertEquals(Status.PASS, LockScreenCheck(FakeKeyguard(value(true)), gated).run(context.copy(sdkInt = 32)).status)
    }

    @Test
    fun `only complete enrollment data and corroborating strong biometric can resolve ambiguity`() = runTest {
        val ok = BiometricAvailability.ENROLLED
        val state = biometrics(ok, ok, BiometricModality.FINGERPRINT, BiometricModality.FACE)
        suspend fun check(text: String) =
            BiometricUnlockCheck(FakeKeyguard(value(true)), FakeBiometrics(state), probe(text)).run(context)
        assertEquals(Status.PASS, check(pixel).status)
        assertEquals(Status.UNKNOWN, check(header).status)
        assertEquals(Status.UNKNOWN, check(pixel.replace("Add face", "Unknown")).status)
        assertEquals(Status.UNKNOWN, check(pixel.replace("Add face, mSeverityLevel=100", "Face added, mSeverityLevel=200")).status)
        val weak = biometrics(ok, BiometricAvailability.NONE_ENROLLED, BiometricModality.FINGERPRINT, BiometricModality.FACE)
        assertEquals(Status.FAIL, BiometricUnlockCheck(FakeKeyguard(value(true)), FakeBiometrics(weak), probe(pixel)).run(context).status)
    }

    @Test
    fun `a previous scan does not override an explicit verification switch or prove it is on`() = runTest {
        val observed = PlayProtectCheck(FakeSettings(), probe(pixel)).run(context)
        assertEquals(Status.MANUAL_REVIEW, observed.status)
        assertTrue(observed.summary.contains("scanned yesterday"))
        val settings = FakeSettings(global = mapOf(PlayProtectCheck.PACKAGE_VERIFIER_INCLUDE_ADB to value("0")))
        assertEquals(Status.FAIL, PlayProtectCheck(settings, probe(pixel)).run(context).status)
    }

    @Test
    fun `Find Hub location warning is independent of Remote Lock activation`() = runTest {
        val play = InstalledApp("com.google.android.gms", true, false, null, 37)
        val result = RemoteLockCheck(FakePolicy(), FakePackages(value(listOf(play))), probe(pixel)).run(context)
        assertEquals(Status.MANUAL_REVIEW, result.status)
        assertTrue(result.summary.contains("Location is off"))
    }
}
