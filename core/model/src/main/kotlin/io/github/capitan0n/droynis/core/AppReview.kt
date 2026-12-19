package io.github.capitan0n.droynis.core

/** Review labels. An app can qualify for both. */
enum class AppAssessment { SUSPICIOUS, RISKY }

/** A reason to look at the app sooner. This is separate from check severity. */
enum class AppReviewReason(val assessment: AppAssessment) {
    HIDDEN_WITH_ACCESS(AppAssessment.SUSPICIOUS),
    SENSITIVE_ACTIVITY(AppAssessment.SUSPICIOUS),
    INSTALL_OR_IMPERSONATION_WITH_ACCESS(AppAssessment.SUSPICIOUS),
    COMBINED_APP_CONTROL(AppAssessment.RISKY),
    SEVERAL_FINDINGS(AppAssessment.RISKY),
}

data class AppReviewFinding(val spec: CheckSpec, val evidence: List<Evidence>)

data class AppReview(
    val packageName: String,
    val label: String,
    val reasons: List<AppReviewReason>,
    val findings: List<AppReviewFinding>,
) {
    val assessments: Set<AppAssessment> = reasons.mapTo(linkedSetOf()) { it.assessment }
    val reviewFirst: Boolean get() = reasons.any { it != AppReviewReason.SEVERAL_FINDINGS }
}

data class AppReviews(val apps: List<AppReview>, val unattributedFindings: Boolean)

/** Correlates positive, app-specific evidence from one completed scan. No score or probe changes. */
fun appsToReview(
    findings: List<Finding>,
    muted: Set<String>,
    trusted: Set<String>,
): AppReviews {
    val singleUser = findings.any { finding ->
        finding.spec.id == "APPS-4017" && finding.status == Status.PASS &&
            finding.evidence.any { it.label == "Users and profiles of the phone" && it.value == "1" }
    }
    val byPackage = mutableMapOf<String, MutableList<AppReviewFinding>>()
    var unattributedFindings = false
    for (finding in findings) {
        val id = finding.spec.id
        if (id !in signalsByCheck || id in muted || finding.status != Status.FAIL) continue
        val rows = finding.evidence.filter { row ->
            row.packageName != null && row.packageName !in trusted && row.value != null && !row.personal &&
                (row.trust == Trust.COUNTED || (id == "SUSP-5105" && row.trust == null))
        }
        if (rows.isEmpty()) continue
        // These diagnostics can name the same package in multiple profiles without identifying it
        // in Evidence. Only join them to profile-local readings when the user inventory confirms one user.
        if (!singleUser && id in deviceWideChecks) {
            unattributedFindings = true
            continue
        }
        for ((pkg, evidence) in rows.groupBy { requireNotNull(it.packageName) }) {
            byPackage.getOrPut(pkg) { mutableListOf() }.add(AppReviewFinding(finding.spec, evidence.distinct()))
        }
    }

    val apps = byPackage.mapNotNull { (pkg, evidence) ->
        val ids = evidence.mapTo(mutableSetOf()) { it.spec.id }
        val signals = ids.mapNotNullTo(mutableSetOf()) { signalsByCheck[it] }
        val suspicious = suspiciousReason(ids, signals)
        // A suspicious combination gets a second label when its permissions and settings
        // qualify on their own. Keep the existing review threshold for other apps.
        val riskSignals = if (suspicious == null) signals else ids.asSequence()
            .filter { it != "SUSP-5105" }
            .mapNotNull { signalsByCheck[it] }
            .filter { it in configurationSignals }
            .toSet()
        val reasons = listOfNotNull(suspicious, riskyReason(riskSignals))
        if (reasons.isEmpty()) return@mapNotNull null
        val label = evidence.asSequence().flatMap { it.evidence.asSequence() }.mapNotNull { row ->
            // Most rows use "Label (package)"; accessibility uses "Label (package/Service)".
            row.value?.substringBeforeLast(" ($pkg")?.takeIf { it.isNotBlank() && it != row.value }
        }.firstOrNull() ?: pkg
        AppReview(pkg, label, reasons, evidence) to (signals - Signal.CONTEXT).size
    }.sortedWith(
        compareByDescending<Pair<AppReview, Int>> { AppAssessment.SUSPICIOUS in it.first.assessments }
            .thenByDescending { it.first.reviewFirst }
            .thenByDescending { it.second }
            .thenBy { it.first.label.lowercase() }
            .thenBy { it.first.packageName },
    ).map { it.first }
    return AppReviews(apps, unattributedFindings)
}

private fun suspiciousReason(ids: Set<String>, signals: Set<Signal>): AppReviewReason? {
    val accessibility = Signal.ACCESSIBILITY in signals
    val admin = Signal.ADMIN in signals
    val screen = Signal.SCREEN in signals
    val observed = Signal.BACKGROUND_ACCESS in signals || "SUSP-5105" in ids
    val powerfulAccess = accessibility || admin || screen || Signal.SHELL in signals
    return when {
        "SUSP-5001" in ids && (powerfulAccess || observed || Signal.NOTIFICATIONS in signals) ->
            AppReviewReason.HIDDEN_WITH_ACCESS
        (Signal.INSTALLER in signals || Signal.IMPERSONATION in signals) && (powerfulAccess || observed) ->
            AppReviewReason.INSTALL_OR_IMPERSONATION_WITH_ACCESS
        observed && (accessibility || admin || Signal.CONCEALMENT in signals || Signal.SHELL in signals ||
            Signal.OVERLAY in signals || Signal.NOTIFICATIONS in signals) -> AppReviewReason.SENSITIVE_ACTIVITY
        else -> null
    }
}

private fun riskyReason(signals: Set<Signal>): AppReviewReason? {
    val accessibility = Signal.ACCESSIBILITY in signals
    val admin = Signal.ADMIN in signals
    val screen = Signal.SCREEN in signals
    val powerfulAccess = accessibility || admin || screen || Signal.SHELL in signals
    val independentSignals = (signals - Signal.CONTEXT).size
    return when {
        accessibility && (admin || screen ||
            (Signal.OVERLAY in signals && (Signal.NOTIFICATIONS in signals || Signal.MESSAGES in signals))) ->
            AppReviewReason.COMBINED_APP_CONTROL
        independentSignals >= 3 ||
            (independentSignals >= 2 && (powerfulAccess || Signal.BACKGROUND_ACCESS in signals)) -> AppReviewReason.SEVERAL_FINDINGS
        else -> null
    }
}

private enum class Signal(vararg val checks: String) {
    CONCEALMENT("SUSP-5001", "SUSP-5002", "SUSP-5003", "SUSP-5101"),
    ACCESSIBILITY("APPS-4001"),
    ADMIN("APPS-4002"),
    NOTIFICATIONS("APPS-4005"),
    MESSAGES("APPS-4008", "APPS-4009"),
    LOCATION("APPS-4012"),
    SHELL("APPS-4016", "APPS-4020", "APPS-4301"),
    OVERLAY("APPS-4102"),
    ALL_FILES("APPS-4103"),
    INSTALL_PERMISSION("APPS-4104"),
    INSTALLER("SUSP-5004"),
    IMPERSONATION("SUSP-5008", "SUSP-5009"),
    BACKGROUND_ACCESS("SUSP-5102", "SUSP-5104"),
    SCREEN("SUSP-5103", "SUSP-5105"),
    // These can explain a finding but never qualify an app or raise its priority on their own.
    CONTEXT("APPS-4004", "APPS-4013", "APPS-4105", "APPS-4109", "SUSP-5005"),
}

private val signalsByCheck = Signal.entries.flatMap { signal -> signal.checks.map { it to signal } }.toMap()

private val configurationSignals = setOf(
    Signal.ACCESSIBILITY, Signal.ADMIN, Signal.NOTIFICATIONS, Signal.MESSAGES, Signal.LOCATION,
    Signal.SHELL, Signal.OVERLAY, Signal.ALL_FILES, Signal.INSTALL_PERMISSION, Signal.SCREEN,
)

private val deviceWideChecks = setOf(
    "APPS-4102", "APPS-4103", "APPS-4104", "APPS-4105", "APPS-4109", "APPS-4301",
    "SUSP-5101", "SUSP-5102", "SUSP-5103", "SUSP-5104", "SUSP-5105",
)
