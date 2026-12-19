package io.github.capitan0n.droynis.report

import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Trust
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class JsonReportTest {

    private val context = ScanContext(ZonedDateTime.of(2026, 10, 5, 14, 2, 0, 0, ZoneOffset.ofHours(3)), sdkInt = 36)

    private fun finding(
        id: String,
        status: Status,
        severity: Severity,
        summary: String,
        evidence: List<Evidence>,
        command: String? = null,
        declaredSeverity: Severity = severity,
    ) = Finding(
        spec = CheckSpec(id, Category.DEVICE_INTEGRITY, "Title of $id", declaredSeverity, "Why.", Remediation("Fix \"it\".", command = command)),
        status = status,
        severity = severity,
        summary = summary,
        evidence = evidence,
        elapsedMillis = 12,
    )

    private val findings = listOf(
        finding(
            "INTG-1040", Status.FAIL, Severity.CRITICAL, "The bootloader is unlocked",
            listOf(Evidence("Device locked (attested)", "false", Source("Key attestation"), note = "line 1\nline 2")),
            command = "fastboot flashing lock",
            declaredSeverity = Severity.NOTICE,
        ),
        finding(
            "ACCS-2011", Status.PASS, Severity.WARNING, "Path C:\\temp \"quoted\"\ttab",
            listOf(Evidence("adb_enabled", null, Source("Settings.Global", Grant.DUMP), note = "bell\u0007", personal = true)),
        ),
    )

    private val json = JsonReport.render(
        context,
        findings,
        HardeningIndex.of(findings),
        listOf(DeviceFact("model", "Model", "FP6")),
        "0.4.0",
    )

    @Test
    fun `report is valid JSON with the documented layout`() {
        val root = MiniJson.parse(json) as Map<*, *>

        assertEquals("droynis-report", root["schema"])
        assertEquals(2L, root["schemaVersion"])
        val scan = root["scan"] as Map<*, *>
        assertEquals("2026-10-05T14:02:00.000+03:00", scan["startedAt"])
        assertEquals("BASE", scan["tier"])
        assertEquals(emptyList<Any>(), scan["grants"])
        assertEquals(mapOf("model" to "FP6"), root["device"])

        val score = root["score"] as Map<*, *>
        assertEquals(40L, score["value"])
        assertEquals(71L, score["uncapped"]) // 5 / 7 before the cap for the effective CRITICAL severity
        assertEquals("D", score["grade"])
        assertEquals(listOf("INTG-1040"), score["cappedBy"])
        assertEquals(mapOf("CRITICAL" to 1L), score["failed"])

        val first = (root["findings"] as List<*>).first() as Map<*, *>
        assertEquals("INTG-1040", first["id"])
        assertEquals("CRITICAL", first["verdict"])
        assertEquals("CRITICAL", first["severity"])
        assertEquals("NOTICE", first["declaredSeverity"])
        assertFalse("remediation" in first)
        assertFalse("remediationCommand" in first)
        assertFalse("muted" in first)
        assertFalse("manualReview" in first)
        assertEquals(emptyList<Any>(), score["muted"])

        val evidence = (first["evidence"] as List<*>).single() as Map<*, *>
        assertEquals(
            mapOf("label" to "Device locked (attested)", "value" to "false", "source" to "Key attestation", "note" to "line 1\nline 2"),
            evidence,
        )
    }

    @Test
    fun `muted checks are flagged, listed and left out of the score and verdict counts`() {
        val index = HardeningIndex.of(findings, muted = setOf("INTG-1040"))
        val root = MiniJson.parse(JsonReport.render(context, findings, index, emptyList(), "0.6.0")) as Map<*, *>

        val score = root["score"] as Map<*, *>
        assertEquals(100L, score["value"])
        assertEquals(listOf("INTG-1040"), score["muted"])
        assertEquals(0L, (root["verdicts"] as Map<*, *>)["CRITICAL"])
        // The muted check has a count of its own, so the verdict counts add up to the findings.
        val verdicts = root["verdicts"] as Map<*, *>
        assertEquals(1L, verdicts["MUTED"])
        assertEquals(findings.size.toLong(), verdicts.values.sumOf { it as Long })
        val results = (root["findings"] as List<*>).map { it as Map<*, *> }
        assertEquals(true, results[0]["muted"])
        assertEquals("FAIL", results[0]["status"])
        assertFalse("muted" in results[1])
    }

    @Test
    fun `trusted apps are listed with the scan, and trusted evidence is marked`() {
        val trusting = context.copy(trustedApps = setOf("org.example.watch", "org.example.reader"))
        val withApp = listOf(
            finding(
                "APPS-4005", Status.PASS, Severity.NOTICE, "Only apps you trust can read your notifications: Watch",
                listOf(
                    Evidence(
                        "Notification listener", "Watch (org.example.watch)", Source("Settings.Secure"),
                        packageName = "org.example.watch", trust = Trust.TRUSTED,
                    ),
                ),
            ),
        )
        val root = MiniJson.parse(JsonReport.render(trusting, withApp, HardeningIndex.of(withApp), emptyList(), "0.16.0")) as Map<*, *>

        val trusted = (root["scan"] as Map<*, *>)["trustedApps"] as List<*>
        assertEquals(listOf("org.example.reader", "org.example.watch"), trusted)
        val evidence = (((root["findings"] as List<*>).single() as Map<*, *>)["evidence"] as List<*>).single() as Map<*, *>
        assertEquals("TRUSTED", evidence["trust"])
        val untrusted = MiniJson.parse(json) as Map<*, *>
        assertEquals(emptyList<Any>(), (untrusted["scan"] as Map<*, *>)["trustedApps"])
    }

    @Test
    fun `strings are escaped and unreadable values are null`() {
        val second = ((MiniJson.parse(json) as Map<*, *>)["findings"] as List<*>)[1] as Map<*, *>
        val evidence = (second["evidence"] as List<*>).single() as Map<*, *>

        assertEquals("Path C:\\temp \"quoted\"\ttab", second["summary"])
        assertTrue("value" in evidence)
        assertEquals(null, evidence["value"])
        assertEquals("DUMP", evidence["grant"])
        assertEquals("bell\u0007", evidence["note"])
        assertEquals(true, evidence["personal"])
        assertTrue("\\u0007" in json)
    }

    @Test
    fun `manual review is unscored and keeps the existing JSON status names`() {
        val review = finding("ACCS-2021", Status.MANUAL_REVIEW, Severity.INFO, "Review in Settings", emptyList())
        val index = HardeningIndex.of(listOf(review))
        assertEquals(0, index.unknown)
        assertEquals(1, index.manualReview)
        assertEquals(null, index.score)
        val root = MiniJson.parse(JsonReport.render(context, listOf(review), index, emptyList(), "test")) as Map<*, *>
        val item = (root["findings"] as List<*>).single() as Map<*, *>
        assertEquals("UNKNOWN", item["status"])
        assertEquals("UNKNOWN", item["verdict"])
        assertEquals(true, item["manualReview"])
        assertFalse("evidence" in item)
        assertFalse("declaredSeverity" in item)
        assertEquals(1L, (root["score"] as Map<*, *>)["unknown"])
        assertEquals(1L, (root["verdicts"] as Map<*, *>)["UNKNOWN"])
    }

    @Test
    fun `output is stable and line-oriented for diffing`() {
        assertEquals(json, JsonReport.render(context, findings, HardeningIndex.of(findings), listOf(DeviceFact("model", "Model", "FP6")), "0.4.0"))
        assertTrue("\n    \"schemaVersion\"" !in json) // two-space indent at the top level
        assertTrue("\n  \"schemaVersion\": 2,\n" in json)
        assertTrue(json.endsWith("}\n"))
    }
}

/** A strict little JSON parser, so the test checks well-formedness without a library. */
private object MiniJson {
    fun parse(text: String): Any? {
        val parser = Parser(text)
        val value = parser.value()
        parser.skipSpace()
        check(parser.pos == text.length) { "trailing data at ${parser.pos}" }
        return value
    }

    private class Parser(val s: String) {
        var pos = 0

        fun skipSpace() {
            while (pos < s.length && s[pos] in " \n\r\t") pos++
        }

        fun value(): Any? {
            skipSpace()
            return when (val c = s[pos]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                else -> if (c == '-' || c.isDigit()) num() else error("unexpected '$c' at $pos")
            }
        }

        private fun literal(word: String, result: Any?): Any? {
            check(s.startsWith(word, pos)) { "bad literal at $pos" }
            pos += word.length
            return result
        }

        private fun num(): Long {
            val start = pos
            if (s[pos] == '-') pos++
            while (pos < s.length && s[pos].isDigit()) pos++
            return s.substring(start, pos).toLong()
        }

        private fun str(): String {
            pos++ // opening quote
            val out = StringBuilder()
            while (true) {
                val c = s[pos++]
                when {
                    c == '"' -> return out.toString()
                    c == '\\' -> when (val e = s[pos++]) {
                        '"', '\\', '/' -> out.append(e)
                        'n' -> out.append('\n')
                        'r' -> out.append('\r')
                        't' -> out.append('\t')
                        'u' -> out.append(s.substring(pos, pos + 4).toInt(16).toChar()).also { pos += 4 }
                        else -> error("bad escape \\$e")
                    }
                    c < ' ' -> error("raw control character in string at ${pos - 1}")
                    else -> out.append(c)
                }
            }
        }

        private fun arr(): List<Any?> {
            pos++
            val items = mutableListOf<Any?>()
            skipSpace()
            if (s[pos] == ']') return items.also { pos++ }
            while (true) {
                items += value()
                skipSpace()
                when (s[pos++]) {
                    ',' -> continue
                    ']' -> return items
                    else -> error("expected , or ] at ${pos - 1}")
                }
            }
        }

        private fun obj(): Map<String, Any?> {
            pos++
            val map = linkedMapOf<String, Any?>()
            skipSpace()
            if (s[pos] == '}') return map.also { pos++ }
            while (true) {
                skipSpace()
                val key = str()
                skipSpace()
                check(s[pos++] == ':') { "expected : at ${pos - 1}" }
                map[key] = value()
                skipSpace()
                when (s[pos++]) {
                    ',' -> continue
                    '}' -> return map
                    else -> error("expected , or } at ${pos - 1}")
                }
            }
        }
    }
}
