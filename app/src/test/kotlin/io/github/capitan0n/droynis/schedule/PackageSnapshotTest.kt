package io.github.capitan0n.droynis.schedule

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Trust
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PackageSnapshotTest {
    private val id = "APPS-4001"
    private val key = ByteArray(32) { it.toByte() }
    private val a = row("com.example.first")
    private val b = row("com.example.second")

    private fun row(pkg: String) = Evidence("Access", "App name", Source("Android"), packageName = pkg, trust = Trust.COUNTED)

    private fun snapshot(vararg rows: Evidence, secret: ByteArray = key, checkId: String = id): ScanSnapshot {
        val spec = CheckSpec(checkId, Category.APPS, "Title", Severity.NOTICE, "Explanation", Remediation("Fix"))
        val finding = Finding(spec, Status.FAIL, spec.severity, "Summary", rows.toList(), 0)
        return ScanSnapshot.of(listOf(finding), 90, 100, secret)
    }

    @Test
    fun equalSeverityDetectsAdditionAndReplacementButNotRemovalOrReordering() {
        val before = snapshot(a)
        val both = snapshot(a, b, b)
        val added = ScanChanges.between(before, both, emptySet())
        assertEquals(listOf(id), added.newIssues)
        assertEquals(mapOf(id to 1), added.addedApps)
        assertEquals(listOf(id), ScanChanges.between(before, snapshot(b), emptySet()).newIssues)
        assertFalse(ScanChanges.between(both, before, emptySet()).worse)
        assertFalse(ScanChanges.between(both, snapshot(b, a), emptySet()).worse)
        assertFalse(ScanChanges.between(before, both, setOf(id)).worse)
    }

    @Test
    fun oldBaselineAndUncountedRowsDoNotCauseSpuriousAlerts() {
        val old = ScanSnapshot.decode("droynis-snapshot 1\ntime 1\nscore 90\n$id FAIL NOTICE\n")!!
        assertFalse(ScanChanges.between(old, snapshot(a), emptySet()).worse)
        val other = snapshot(a, b.copy(trust = Trust.TRUSTED), b.copy(trust = Trust.NOT_COUNTED),
            b.copy(trust = null), b.copy(value = null), b.copy(personal = true))
        assertEquals(snapshot(a), other)
        val unavailable = ScanSnapshot(100, null, mapOf(id to CheckState(Status.UNKNOWN, Severity.WARNING)))
        assertEquals(listOf(id), ScanChanges.between(unavailable.carryingOver(snapshot(a)), snapshot(b), emptySet()).newIssues)
    }

    @Test
    fun roundTripHidesNamesAndSeparatesInstallationsAndChecks() {
        val before = snapshot(a)
        val encoded = before.encode()
        assertFalse(encoded.contains("com.example.first") || encoded.contains("App name"))
        assertEquals(before, ScanSnapshot.decode(encoded))
        val token = before.checks.getValue(id).appTokens!!.single()
        assertNotEquals(token, snapshot(a, secret = ByteArray(32)).checks.getValue(id).appTokens!!.single())
        assertNotEquals(token, snapshot(a, checkId = "APPS-4002").checks.values.single().appTokens!!.single())
        assertNull(ScanSnapshot.decode(encoded.replace(token, "bad")))
    }
}
