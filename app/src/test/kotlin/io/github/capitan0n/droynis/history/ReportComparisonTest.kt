package io.github.capitan0n.droynis.history

import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Tier
import io.github.capitan0n.droynis.schedule.CheckState
import io.github.capitan0n.droynis.schedule.ScanSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportComparisonTest {
    private val pass = CheckState(Status.PASS, Severity.WARNING)
    private val fail = CheckState(Status.FAIL, Severity.WARNING)
    private val critical = CheckState(Status.FAIL, Severity.CRITICAL)
    private val unknown = CheckState(Status.UNKNOWN, Severity.WARNING)
    private val unavailable = CheckState(Status.UNSUPPORTED, Severity.WARNING)

    @Test
    fun lossOfAccessDoesNotCountAsAFix() {
        val before = snapshot("A" to fail, "B" to pass).copy(tier = Tier.SHIZUKU, grants = setOf(Grant.SHIZUKU))
        val current = snapshot("A" to unavailable, "B" to unknown)
        val comparison = ReportComparison.between(before, current)

        assertEquals(listOf("A", "B"), comparison.couldNotVerify)
        assertTrue(comparison.fixed.isEmpty())
        assertEquals(0, comparison.comparedCount)
        assertTrue(comparison.scoreCoverageChanged)
    }

    @Test
    fun checksNewlyAvailableAndRemovedAreReportedApartFromRegressions() {
        val before = snapshot("A" to unknown, "C" to pass, "D" to pass, "E" to fail, "F" to critical)
        val current = snapshot("A" to critical, "B" to fail, "D" to critical, "E" to pass, "F" to fail)
        val comparison = ReportComparison.between(before, current)

        assertEquals(listOf("A", "B"), comparison.newlyChecked)
        assertEquals(listOf("C"), comparison.removed)
        assertEquals(listOf("D"), comparison.newIssues)
        assertEquals(listOf("E"), comparison.fixed)
        assertEquals(listOf("F"), comparison.lessSevere)
        assertEquals(3, comparison.comparedCount)
        assertTrue(comparison.scoreCoverageChanged)
    }

    @Test
    fun checksMutedInEitherScanAreExcluded() {
        val before = snapshot("A" to fail, "B" to pass, "C" to pass).copy(muted = setOf("A"))
        val current = snapshot("A" to pass, "B" to fail, "C" to pass).copy(muted = setOf("B"))
        val comparison = ReportComparison.between(before, current)

        assertTrue(comparison.fixed.isEmpty())
        assertTrue(comparison.newIssues.isEmpty())
        assertEquals(1, comparison.comparedCount)
        assertTrue(comparison.scoreCoverageChanged)
        assertFalse(ReportComparison.between(current, current).scoreCoverageChanged)
    }

    private fun snapshot(vararg checks: Pair<String, CheckState>) =
        ReportSnapshot(ScanSnapshot(1, 80, linkedMapOf(*checks)), "1.2.0", 37, Tier.BASE, emptySet(), emptySet())
}
