package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import java.time.ZonedDateTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

class ParentalSupervisionCheckTest {
    @Test
    fun `reads only the scanned profile and reports explicit on or off`() = runTest {
        val dump = """
            SupervisionService state:

              User 0:
                supervisionEnabled: true
                supervisionAppPackage: com.example.supervisor
                supervisionLockScreenEnabled: false

              User 10:
                supervisionEnabled: false
                supervisionLockScreenEnabled: true
        """.trimIndent()

        val primary = run(reading(dump), uid = 10_001)
        assertEquals(Status.FAIL, primary.status)
        assertEquals(listOf("absent", "on"), primary.evidence.map { it.value })
        val secondary = run(reading(dump), uid = 1_010_001)
        assertEquals(Status.PASS, secondary.status)
        assertEquals(listOf("absent", "off"), secondary.evidence.map { it.value })
        assertEquals(Status.UNKNOWN, run(reading(dump), uid = 1_110_001).status)
        assertEquals(Status.UNKNOWN, run(reading(dump), uid = null).status)
    }

    @Test
    fun `missing services unreadable results and ambiguous fields stay unknown`() = runTest {
        val outputs = listOf(
            Reading.Unsupported("service missing", dumpSource),
            Reading.Unavailable("permission denied", dumpSource),
            reading("Supervision enabled: false"),
            reading("SupervisionService state:\n User 0:\n  supervisionLockScreenEnabled: false"),
            reading("SupervisionService state:\n User 0:\n  supervisionEnabled: unknown"),
            reading("SupervisionService state:\n User 0:\n  supervisionEnabled: true\n  supervisionEnabled: false"),
            reading("SupervisionService state:\n User 0:\n  supervisionEnabled: true\n User 0:\n  supervisionEnabled: false"),
        )

        for (dump in outputs) assertEquals(Status.UNKNOWN, run(dump).status)
        val androidOff = reading("SupervisionService state:\n User 0:\n  supervisionEnabled: false")
        val ambiguousOwner = Reading.Unavailable("ambiguous owner", ownerSource)
        assertEquals(Status.UNKNOWN, run(androidOff, owner = ambiguousOwner).status)
    }

    @Test
    fun `detects an active Family Link owner in a base scan`() = runTest {
        val owner = Reading.Value(true, ownerSource)
        val legacy = run(owner = owner, sdk = 35, grants = emptySet())
        assertEquals(Status.FAIL, legacy.status)
        assertEquals("active", legacy.evidence.single().value)
        assertEquals(Status.UNKNOWN, run(sdk = 35).status)
        assertEquals(Status.FAIL, run(owner = owner, grants = emptySet()).status)
        assertEquals(Status.UNKNOWN, run(grants = emptySet()).status)
    }

    @Test
    fun `reads the supervision service when a privileged shell covers DUMP`() = runTest {
        val dump = reading("SupervisionService state:\n User 0:\n  supervisionEnabled: true")
        val unknownOwner = Reading.Unavailable("could not read active admins", ownerSource)
        for (grant in listOf(Grant.SHIZUKU, Grant.ROOT)) {
            assertEquals(Status.FAIL, run(dump, grants = setOf(grant), owner = unknownOwner).status)
        }
    }

    @Test
    fun `prerequisites do not claim a grant was used and real reads retain actual source`() = runTest {
        val legacy = run(sdk = 33, grants = setOf(Grant.SHIZUKU))
        assertEquals(null, legacy.evidence.single { it.label == "Android supervision" }.source.grant)
        val noGrant = run(grants = emptySet())
        assertEquals(null, noGrant.evidence.single { it.label == "Android supervision" }.source.grant)
        val source = Source("dumpsys supervision", Grant.SHIZUKU)
        val actual = run(Reading.Value("SupervisionService state:\n User 0:\n  supervisionEnabled: false", source),
            grants = setOf(Grant.SHIZUKU))
        assertEquals(source, actual.evidence.single { it.label == "Android supervision" }.source)
    }

    private suspend fun run(
        dump: Reading<String>? = null,
        uid: Int? = 10_001,
        sdk: Int = 37,
        owner: Reading<Boolean> = Reading.Value(false, ownerSource),
        grants: Set<Grant> = setOf(Grant.DUMP),
    ): Outcome {
        return ParentalSupervisionCheck({ owner }) { checkNotNull(dump) { "unexpected supervision service read" } }
            .run(ScanContext(ZonedDateTime.now(), sdk, Capabilities(grants), appUid = uid))
    }

    private companion object {
        val dumpSource = Source("dumpsys supervision", Grant.DUMP)
        val ownerSource = Source("DevicePolicyManager")

        fun reading(text: String) = Reading.Value(text, dumpSource)
    }
}
