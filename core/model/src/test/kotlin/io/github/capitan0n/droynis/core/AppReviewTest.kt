package io.github.capitan0n.droynis.core

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AppReviewTest {
    @Test
    fun `groups each app independently and sorts strong combinations first`() {
        val result = review(
            finding("SUSP-5001", row()),
            finding("APPS-4001", row(), row("org.example.second")),
            finding("APPS-4005", row("org.example.second")),
            finding("SUSP-5004", row("org.example.third")),
            finding("APPS-4013", row()),
        )

        assertEquals(listOf(PACKAGE, "org.example.second"), result.apps.map { it.packageName })
        assertEquals(listOf(AppReviewReason.HIDDEN_WITH_ACCESS, AppReviewReason.SEVERAL_FINDINGS), result.apps.map { it.reasons.single() })
        assertEquals(listOf("SUSP-5001", "APPS-4001", "APPS-4013"), result.apps.first().findings.map { it.spec.id })
        assertEquals("Example", result.apps.first().label)
    }

    @Test
    fun `multiple clues for the same behavior and context alone do not add up`() {
        val result = review(
            finding("SUSP-5001", row()), finding("SUSP-5002", row()), finding("SUSP-5003", row()),
            finding("APPS-4004", row()), finding("APPS-4013", row()), finding("SUSP-5005", row()),
        )
        assertTrue(result.apps.isEmpty())
    }

    @Test
    fun `filters muted trusted unknown and not counted evidence`() {
        val results = listOf(
            finding("SUSP-5001", row(), row("org.example.trusted", Trust.TRUSTED), row("org.example.default")),
            finding("APPS-4001", row(), row("org.example.trusted", Trust.TRUSTED), row("org.example.default", Trust.NOT_COUNTED)),
            finding("APPS-4002", row(), status = Status.UNKNOWN),
            finding("APPS-4005", row(trust = Trust.TRUSTED)),
        )
        assertTrue(appsToReview(results, muted = setOf("APPS-4001"), trusted = setOf("org.example.trusted")).apps.isEmpty())
        assertEquals(listOf(PACKAGE), appsToReview(results, emptySet(), setOf("org.example.trusted")).apps.map { it.packageName })
    }

    @Test
    fun `a trusted package with newly counted evidence is still reviewable`() {
        val results = listOf(finding("APPS-4001", row()), finding("APPS-4002", row()))
        assertEquals(listOf(PACKAGE), appsToReview(results, emptySet(), setOf(PACKAGE)).apps.map { it.packageName })
    }

    @Test
    fun `joins screen capture only when a single profile was confirmed`() {
        val hidden = finding("SUSP-5001", row())
        val screen = finding("SUSP-5105", row(trust = null))
        val ambiguous = review(hidden, screen)
        assertTrue(ambiguous.apps.isEmpty())
        assertTrue(ambiguous.unattributedFindings)

        val confirmed = review(hidden, screen, singleUser())
        assertEquals(AppReviewReason.HIDDEN_WITH_ACCESS, confirmed.apps.single().reasons.single())
        assertFalse(confirmed.unattributedFindings)
    }

    @Test
    fun `reports unexpected installer with accessibility as a priority combination`() {
        val result = review(finding("SUSP-5004", row()), finding("APPS-4001", row(), row()))
        val app = result.apps.single()
        assertEquals(AppReviewReason.INSTALL_OR_IMPERSONATION_WITH_ACCESS, app.reasons.single())
        assertEquals(1, app.findings.last().evidence.size)
    }

    @Test
    fun `access alone and actual sensitive activity use different groups`() {
        val control = finding("APPS-4001", row())
        val access = finding("APPS-4002", row())
        val use = finding("SUSP-5102", row())
        assertEquals(setOf(AppAssessment.RISKY), review(control, access).apps.single().assessments)
        assertEquals(setOf(AppAssessment.SUSPICIOUS), review(control, use, singleUser()).apps.single().assessments)
        assertEquals(setOf(AppAssessment.SUSPICIOUS), review(control, finding("SUSP-5001", row())).apps.single().assessments)
        assertTrue(review(control, use).apps.isEmpty())
        val ordinary = review(finding("APPS-4012", row()), use, singleUser())
        assertEquals(setOf(AppAssessment.RISKY), ordinary.apps.single().assessments)
    }

    @Test
    fun `an app with suspicious behavior and risky permissions gets both labels in one entry`() {
        val result = review(
            finding("SUSP-5001", row()),
            finding("APPS-4001", row()),
            finding("APPS-4002", row()),
        )
        val app = result.apps.single()
        assertEquals(setOf(AppAssessment.SUSPICIOUS, AppAssessment.RISKY), app.assessments)
        assertEquals(listOf(AppReviewReason.HIDDEN_WITH_ACCESS, AppReviewReason.COMBINED_APP_CONTROL), app.reasons)
        assertEquals(3, app.findings.size)
    }

    @Test
    fun `inactive checks and debug evidence alone do not qualify for the combined review`() {
        assertTrue(review(finding("SUSP-5007", row()), finding("SUSP-5006", row())).apps.isEmpty())
    }

    private fun review(vararg findings: Finding) = appsToReview(findings.toList(), emptySet(), emptySet())

    private fun singleUser() = finding(
        "APPS-4017", Evidence("Users and profiles of the phone", "1", source), status = Status.PASS,
    )

    private fun row(pkg: String = PACKAGE, trust: Trust? = Trust.COUNTED) =
        Evidence("Clue", "Example ($pkg)", source, packageName = pkg, trust = trust)

    private fun finding(id: String, vararg rows: Evidence, status: Status = Status.FAIL): Finding {
        val spec = CheckSpec(id, Category.APPS, id, Severity.WARNING, "Explanation", Remediation("Review"))
        return Finding(spec, status, spec.severity, id, rows.toList(), 0)
    }

    private companion object {
        const val PACKAGE = "org.example.app"
        val source = Source("test")
    }
}
