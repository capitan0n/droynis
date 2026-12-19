package io.github.capitan0n.droynis.ui

import io.github.capitan0n.droynis.core.AppAssessment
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
import org.junit.Assert.assertTrue
import org.junit.Test

class AppTrustActionsTest {
    private val first = "org.example.first"
    private val other = "org.example.second"

    private fun row(pkg: String) = Evidence("App", "Maps ($pkg)", Source("test"), packageName = pkg, trust = Trust.COUNTED)

    private fun finding(id: String, vararg rows: Evidence, status: Status = Status.FAIL): Finding {
        val spec = CheckSpec(id, Category.SUSPICIOUS_APPS, id, Severity.WARNING, "Why", Remediation("Fix"))
        return Finding(spec, status, spec.severity, "Result", rows.toList(), 0)
    }

    @Test
    fun groupsByPackageAcrossChecksIncludingSingleFindingsAndDuplicateLabels() {
        val result = suspiciousAppRows(
            listOf(
                finding("SUSP-5001", row(first), row(other)),
                finding("SUSP-5102", row(first), row(first)),
            ),
            emptySet(),
        )
        assertEquals(listOf(
            SuspiciousAppRow(first, "Maps", listOf("SUSP-5001", "SUSP-5102")),
            SuspiciousAppRow(other, "Maps", listOf("SUSP-5001")),
        ), result)
    }

    @Test
    fun bothFiltersIncludeAnAppWithBothLabels() {
        val result = suspiciousAppRows(
            listOf(
                finding("SUSP-5001", row(first)),
                finding("SUSP-5006", row(first), row(other)),
            ),
            emptySet(),
        )
        assertEquals(setOf(AppAssessment.SUSPICIOUS, AppAssessment.RISKY), result.first().assessments)
        assertEquals(listOf(first), result.filter { it.matches(AppAssessment.SUSPICIOUS) }.map { it.pkg })
        assertEquals(listOf(first, other), result.filter { it.matches(AppAssessment.RISKY) }.map { it.pkg })
        assertEquals(result, result.filter { it.matches(null) })
    }

    @Test
    fun trustedAppCanBeRestoredEvenAfterAPassButAnInstallerExceptionIsNotADirectPin() {
        val passed = finding("SUSP-5004", row(first).copy(trust = Trust.TRUSTED),
            row(other).copy(trust = Trust.TRUSTED), status = Status.PASS)
        assertEquals(first, suspiciousAppRows(listOf(passed), setOf(first)).single().pkg)
        assertTrue(suspiciousAppRows(listOf(passed), emptySet()).isEmpty())
    }

    @Test
    fun neverOffersTrustOnNonCountedPrivateMissingOrUnknownEvidence() {
        val app = row(first)
        val skipped = finding("SUSP-5102", app.copy(trust = Trust.NOT_COUNTED), app.copy(personal = true),
            app.copy(value = null), app.copy(trust = null), app.copy(trust = null, packageName = null))
        val unknown = finding("SUSP-5001", app, status = Status.UNKNOWN)
        val otherCategory = skipped.copy(spec = skipped.spec.copy(category = Category.PRIVACY), evidence = listOf(app))
        assertTrue(suspiciousAppRows(listOf(skipped, unknown, otherCategory), emptySet()).isEmpty())
    }
}
