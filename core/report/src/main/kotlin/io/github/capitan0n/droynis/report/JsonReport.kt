package io.github.capitan0n.droynis.report

import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Status
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale

/**
 * Machine-readable report, meant for diffing scans and for tools such as jq. The layout is
 * versioned by [SCHEMA_VERSION]; findings keep catalog order so two reports line up line by line.
 * Same content rules as [MarkdownReport]: only what the scan observed plus the facts passed in.
 */
object JsonReport {

    const val SCHEMA = "droynis-report"
    const val SCHEMA_VERSION = 2

    /** Always three fraction digits: ISO_OFFSET_DATE_TIME drops trailing zeros, so the length would vary. */
    private val STARTED_AT = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.ROOT)

    /** Key next to the verdict names in "verdicts": how many findings the user muted. */
    const val MUTED = "MUTED"

    fun render(
        context: ScanContext,
        findings: List<Finding>,
        index: HardeningIndex,
        facts: List<DeviceFact>,
        appVersion: String,
        /** Leave out what identifies the user and their network: [PersonalDetails]. */
        hidePersonal: Boolean = false,
    ): String {
        val counts = findings.withoutMuted(index.muted).countByVerdict()
        val shown = if (hidePersonal) PersonalDetails.hide(findings) else findings
        // Whole milliseconds: the clock's precision differs between Android versions, and reports are diffed.
        val started = context.startedAt.truncatedTo(ChronoUnit.MILLIS)
        val startedAt = if (hidePersonal) started.withZoneSameInstant(ZoneOffset.UTC) else started
        // Muted checks are in no verdict's count, so they get their own: the counts add up to the findings.
        // Manual reviews count as UNKNOWN in JSON. The finding flag identifies a manual step.
        // Schema 2 uses PASSED for informational observations and ATTENTION for INFO failures.
        val verdicts = counts.entries.filter { it.key !in setOf(Verdict.MANUAL_REVIEW, Verdict.INFORMATIONAL) }
            .associateTo(linkedMapOf<String, Any?>()) { (verdict, count) ->
                verdict.name to when (verdict) {
                    Verdict.UNKNOWN -> count + index.manualReview
                    Verdict.PASSED -> index.passed
                    Verdict.ATTENTION -> count + index.failed.getOrDefault(Severity.INFO, 0)
                    else -> count
                }
            }
        verdicts[MUTED] = index.muted.size
        val root = linkedMapOf(
            "schema" to SCHEMA,
            "schemaVersion" to SCHEMA_VERSION,
            "generator" to linkedMapOf("app" to "Droynis", "version" to appVersion),
            "personalDetails" to if (hidePersonal) "hidden" else "included",
            // What "hidden" covers and what it doesn't, so nobody shares a report believing it says nothing about them.
            "personalDetailsNote" to if (hidePersonal) "Left out: ${PersonalDetails.DESCRIPTION}. ${PersonalDetails.KEPT}." else null,
            "scan" to linkedMapOf(
                "startedAt" to startedAt.format(STARTED_AT),
                "sdkInt" to context.sdkInt,
                "tier" to context.capabilities.tier.name,
                "grants" to context.capabilities.grants.map { it.name }.sorted(),
                // Apps the user trusts: listed in the evidence of every check, but not counted.
                "trustedApps" to context.trustedApps.sorted(),
            ),
            "device" to facts.associateTo(linkedMapOf()) { it.key to it.value },
            "score" to linkedMapOf(
                "value" to index.score,
                "uncapped" to index.uncappedScore,
                "grade" to index.grade?.name,
                "cappedBy" to index.cappedBy,
                "passed" to index.passed,
                "failed" to index.failed.entries.sortedByDescending { it.key }.associate { it.key.name to it.value },
                "unknown" to (index.unknown + index.manualReview),
                "unsupported" to index.unsupported,
                "muted" to index.muted,
            ),
            "verdicts" to verdicts,
            "findings" to shown.map { finding ->
                val manualReview = finding.status == Status.MANUAL_REVIEW
                buildMap<String, Any?> {
                    put("id", finding.spec.id)
                    put("title", finding.spec.title)
                    put("category", finding.spec.category.name)
                    put("status", if (manualReview) Status.UNKNOWN.name else finding.status.name)
                    put("verdict", when {
                        manualReview -> Verdict.UNKNOWN.name
                        finding.status == Status.PASS -> Verdict.PASSED.name
                        finding.verdict == Verdict.INFORMATIONAL -> Verdict.ATTENTION.name
                        else -> finding.verdict.name
                    })
                    put("severity", finding.severity.name)
                    if (finding.spec.severity != finding.severity) {
                        put("declaredSeverity", finding.spec.severity.name)
                    }
                    if (finding.spec.id in index.muted) put("muted", true)
                    put("summary", finding.summary)
                    if (finding.evidence.isNotEmpty()) {
                        put("evidence", finding.evidence.map { evidence ->
                            buildMap<String, Any?> {
                                put("label", evidence.label)
                                put("value", evidence.value)
                                put("source", evidence.source.method)
                                evidence.source.grant?.let { put("grant", it.name) }
                                evidence.note?.let { put("note", it) }
                                if (evidence.personal) put("personal", true)
                                evidence.trust?.let { put("trust", it.name) }
                            }
                        })
                    }
                    put("elapsedMillis", finding.elapsedMillis)
                    if (manualReview) put("manualReview", true)
                }
            },
        )
        return buildString { write(root, indent = 0) }.trimEnd() + "\n"
    }

    private fun StringBuilder.write(value: Any?, indent: Int) {
        when (value) {
            null -> append("null")
            is String -> string(value)
            is Boolean, is Int, is Long -> append(value.toString())
            is Map<*, *> -> block('{', '}', value.entries.toList(), indent) { entry ->
                string(entry.key.toString())
                append(": ")
                write(entry.value, indent + 1)
            }
            is List<*> -> block('[', ']', value, indent) { write(it, indent + 1) }
            else -> error("Unsupported JSON value: ${value::class.simpleName}")
        }
    }

    private fun <T> StringBuilder.block(open: Char, close: Char, items: List<T>, indent: Int, item: StringBuilder.(T) -> Unit) {
        if (items.isEmpty()) {
            append(open).append(close)
            return
        }
        append(open).append('\n')
        items.forEachIndexed { i, element ->
            append("  ".repeat(indent + 1))
            item(element)
            if (i < items.lastIndex) append(',')
            append('\n')
        }
        append("  ".repeat(indent)).append(close)
    }

    private fun StringBuilder.string(text: String) {
        append('"')
        for (c in text) {
            when (c) {
                '"' -> append("\\\"")
                '\\' -> append("\\\\")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (c < ' ') append("\\u%04x".format(c.code)) else append(c)
            }
        }
        append('"')
    }
}
