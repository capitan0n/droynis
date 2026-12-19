package io.github.capitan0n.droynis.history

import io.github.capitan0n.droynis.ScanResult
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.report.HardeningIndex
import java.time.ZonedDateTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportArchiveTest {
    @Test
    fun scheduledArchiveIsOptIn() {
        val history = ReportHistory()
        assertSame(history, history.withScheduledBaseline { error("Disabled archive must skip capture") })
    }

    @Test
    fun scheduledScansUseFreeSlotsAndNeverReplaceAnEntry() {
        val full = (1..ReportHistory.MAX_BASELINES).fold(ReportHistory(archiveScheduled = true)) { history, index ->
            history.withScheduledBaseline { capture("Auto-scan $index") }
        }
        assertEquals((1..ReportHistory.MAX_BASELINES).map { "Auto-scan $it" }, full.baselines.map { it.name })
        assertSame(full, full.withScheduledBaseline { error("Full archive must skip capture") })

        val freed = full.copy(baselines = full.baselines.drop(1))
        val refilled = freed.withScheduledBaseline { capture("Next scan") }
        assertEquals(freed.baselines, refilled.baselines.dropLast(1))
        assertEquals("Next scan", refilled.baselines.last().name)
    }

    @Test
    fun archivedReportExportsTheOriginalRedactedJson() {
        val baseline = capture("Daily driver")
        val archivedJson = baseline.exportJson()
        assertTrue("\"schema\": \"droynis-report\"" in archivedJson)
        assertTrue("\"schemaVersion\": 2" in archivedJson)
        assertTrue("\"personalDetails\": \"hidden\"" in archivedJson)
        assertTrue("\"startedAt\": \"2026-12-01T10:00:00.000Z\"" in archivedJson)
        assertTrue("Wi-Fi network" in archivedJson)
        assertFalse("PrivateWifi" in archivedJson)
        assertEquals(archivedJson, baseline.copy(name = "Renamed").exportJson())
        assertTrue(baseline.exportFileName().startsWith("droynis-Daily-driver-"))
        assertTrue(baseline.exportFileName().endsWith(".json"))
    }

    @Test
    fun archivedVersionOneReportStillExportsAsSaved() {
        val legacyJson = """{"schema":"droynis-report","schemaVersion":1,"findings":[]}""" + "\n"
        val baseline = capture("Old scan").copy(reportJson = legacyJson)

        assertEquals(legacyJson, baseline.exportJson())
    }

    private fun capture(name: String): ReportBaseline {
        val context = ScanContext(ZonedDateTime.parse("2026-12-01T12:00:00+02:00"), sdkInt = 37)
        val finding = Finding(
            spec = CheckSpec("NETW-3001", Category.NETWORK, "Wi-Fi", Severity.WARNING, "Why.", Remediation("Fix.")),
            status = Status.PASS,
            severity = Severity.WARNING,
            summary = "Connected to PrivateWifi",
            evidence = listOf(Evidence("Wi-Fi network", "PrivateWifi", Source("Wi-Fi"), personal = true)),
            elapsedMillis = 1,
        )
        val findings = listOf(finding)
        return ReportBaseline.capture(name, ScanResult(context, findings, HardeningIndex.of(findings)), emptyList(), ByteArray(32))
    }
}
