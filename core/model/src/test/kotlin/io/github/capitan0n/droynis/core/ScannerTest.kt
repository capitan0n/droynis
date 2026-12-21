package io.github.capitan0n.droynis.core

import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext

class ScannerTest {

    private val context = ScanContext(
        startedAt = ZonedDateTime.of(2026, 10, 1, 12, 0, 0, 0, ZoneOffset.UTC),
        sdkInt = 37,
    )

    @Test
    fun `only previously reviewed evidence can be discounted`() = runTest {
        val pkg = "org.example.watch"
        val approved = Evidence("Access", "notification access", Source("fake"), packageName = pkg, trust = Trust.COUNTED)
        val newAccess = approved.copy(value = "accessibility service")
        var rows = listOf(approved)
        val check = object : Check {
            override val spec = spec("APPS-4001")
            override suspend fun run(context: ScanContext): Outcome {
                val trusted = context.trusts(pkg)
                val evidence = rows.map { it.copy(trust = if (trusted) Trust.TRUSTED else Trust.COUNTED) }
                return if (trusted) Outcome.pass("reviewed", evidence) else Outcome.fail("review needed", evidence)
            }
        }
        val scoped = context.copy(trustedApps = setOf(pkg), approvedTrust = mapOf(pkg to setOf(trustFingerprint(check.spec.id, approved))))
        assertEquals(Status.PASS, scanner().scan(listOf(check), scoped).toList().single().status)
        rows = listOf(approved, newAccess)
        val finding = scanner().scan(listOf(check), scoped).toList().single()
        assertEquals(Status.FAIL, finding.status)
        assertTrue(finding.evidence.all { it.trust == Trust.COUNTED })
    }

    @Test
    fun `passes the outcome through with the spec severity`() = runTest {
        val check = FakeCheck(spec(severity = Severity.WARNING)) {
            Outcome.fail("broken", listOf(Evidence("key", "1", Source("fake"))))
        }

        val finding = scanner().scanOne(check)

        assertEquals(Status.FAIL, finding.status)
        assertEquals(Severity.WARNING, finding.severity)
        assertEquals("broken", finding.summary)
        assertEquals(listOf(Evidence("key", "1", Source("fake"))), finding.evidence)
    }

    @Test
    fun `a FAIL can escalate severity but never lower it`() = runTest {
        val escalated = FakeCheck(spec("TEST-0001", Severity.WARNING)) {
            Outcome.fail("very old", escalation = Severity.CRITICAL)
        }
        val lowered = FakeCheck(spec("TEST-0002", Severity.WARNING)) {
            Outcome.fail("minor", escalation = Severity.NOTICE)
        }

        val findings = scanner().scan(listOf(escalated, lowered), context).toList().associateBy { it.spec.id }

        assertEquals(Severity.CRITICAL, findings.getValue("TEST-0001").severity)
        assertEquals(Severity.WARNING, findings.getValue("TEST-0002").severity)
    }

    @Test
    fun `only a FAIL may escalate`() {
        assertFailsWith<IllegalArgumentException> { Outcome(Status.PASS, "fine", escalation = Severity.CRITICAL) }
    }

    @Test
    fun `a throwing check becomes UNKNOWN without affecting the others`() = runTest {
        val crashing = FakeCheck(spec("TEST-0001")) { throw SecurityException("denied by OEM") }
        val linkage = FakeCheck(spec("TEST-0002")) { throw NoSuchMethodError("isDeviceSecure") }
        val healthy = FakeCheck(spec("TEST-0003")) { Outcome.pass("fine") }

        val findings = scanner().scan(listOf(crashing, linkage, healthy), context).toList().associateBy { it.spec.id }

        assertEquals(Status.UNKNOWN, findings.getValue("TEST-0001").status)
        assertTrue("SecurityException" in findings.getValue("TEST-0001").summary)
        assertEquals(Status.UNKNOWN, findings.getValue("TEST-0002").status)
        assertTrue("NoSuchMethodError" in findings.getValue("TEST-0002").summary)
        assertEquals(Status.PASS, findings.getValue("TEST-0003").status)
    }

    @Test
    fun `a check exceeding its timeout becomes UNKNOWN`() = runTest {
        val hanging = FakeCheck(spec(timeout = 2.seconds)) {
            delay(1.hours)
            Outcome.pass("too late")
        }

        val finding = scanner().scanOne(hanging)

        assertEquals(Status.UNKNOWN, finding.status)
        assertTrue("Timed out" in finding.summary)
    }

    @Test
    fun `a blocked thread does not hold the scan open`(): Unit = runBlocking {
        val release = CountDownLatch(1)
        val blocked = FakeCheck(spec("TEST-0001", timeout = 200.milliseconds)) {
            release.await() // like a binder call that never returns; not interruptible
            Outcome.pass("too late")
        }
        val healthy = FakeCheck(spec("TEST-0002")) { Outcome.pass("fine") }

        try {
            val findings = Scanner().scan(listOf(blocked, healthy), context).toList().associateBy { it.spec.id }

            assertEquals(Status.UNKNOWN, findings.getValue("TEST-0001").status)
            assertEquals(Status.PASS, findings.getValue("TEST-0002").status)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun `a busy collecting thread neither delays the checks nor counts as their time`(): Unit = runBlocking {
        // Like Android's main thread drawing a frame: the collector is slow to take each finding.
        val collector = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        try {
            // Check n takes n × 60 ms, so most of them finish while the collector is busy.
            val checks = (1..5).map { n -> FakeCheck(spec("TEST-000$n")) { Thread.sleep(n * 60L); Outcome.pass("fine") } }
            val findings = withContext(collector) {
                Scanner().scan(checks, context).onEach { Thread.sleep(200) }.toList()
            }

            assertEquals(5, findings.size)
            for (finding in findings) {
                val work = finding.spec.id.takeLast(1).toLong() * 60
                assertTrue(finding.elapsedMillis < work + 100, "${finding.spec.id} took $work ms but reports ${finding.elapsedMillis} ms")
            }
        } finally {
            collector.close()
        }
    }

    @Test
    fun `a check that cancels itself becomes UNKNOWN`() = runTest {
        val check = FakeCheck(spec()) { throw kotlinx.coroutines.CancellationException("gave up") }

        val finding = scanner().scanOne(check)

        assertEquals(Status.UNKNOWN, finding.status)
    }

    @Test
    fun `cancelling the scan cancels running checks instead of reporting them`() = runTest {
        val started = CompletableDeferred<Unit>()
        val cancelled = AtomicBoolean(false)
        val check = FakeCheck(spec(timeout = 1.hours)) {
            started.complete(Unit)
            try {
                awaitCancellation()
            } finally {
                cancelled.set(true)
            }
        }
        val emitted = mutableListOf<Finding>()

        val job = launch { scanner().scan(listOf(check), context).toList(emitted) }
        started.await()
        job.cancelAndJoin()
        testScheduler.advanceUntilIdle()

        assertTrue(job.isCancelled)
        assertTrue(cancelled.get())
        assertTrue(emitted.isEmpty())
    }

    @Test
    fun `checks above the device SDK are UNSUPPORTED and never run`() = runTest {
        val check = FakeCheck(spec(minSdk = 36)) { Outcome.pass("fine") }

        val finding = scanner().scanOne(check, context.copy(sdkInt = 30))

        assertEquals(Status.UNSUPPORTED, finding.status)
        assertEquals(0, check.runs.get())
    }

    @Test
    fun `checks needing a missing grant are UNSUPPORTED and never run`() = runTest {
        val check = FakeCheck(spec(requires = setOf(Grant.DUMP))) { Outcome.pass("fine") }

        val finding = scanner().scanOne(check)

        assertEquals(Status.UNSUPPORTED, finding.status)
        assertTrue("DUMP" in finding.summary)
        assertEquals(0, check.runs.get())
    }

    @Test
    fun `checks run when their grant is held`() = runTest {
        val check = FakeCheck(spec(requires = setOf(Grant.DUMP))) { Outcome.pass("fine") }

        val finding = scanner().scanOne(check, context.copy(capabilities = Capabilities(setOf(Grant.DUMP))))

        assertEquals(Status.PASS, finding.status)
        assertEquals(1, check.runs.get())
    }

    @Test
    fun `root checks run before other shell users and waiting does not consume their timeout`() = runTest {
        val root = FakeCheck(spec("TEST-0001", requires = setOf(Grant.ROOT))) {
            delay(2.seconds)
            Outcome.pass("root")
        }
        val adb = FakeCheck(spec("TEST-0002", requires = setOf(Grant.DUMP), timeout = 1.seconds)) {
            assertEquals(1, root.runs.get())
            delay(100.milliseconds)
            Outcome.pass("adb")
        }
        val base = FakeCheck(spec("TEST-0003", timeout = 1.seconds)) { Outcome.pass("base") }
        val scanContext = context.copy(capabilities = Capabilities(setOf(Grant.ROOT)))

        val findings = scanner().scan(listOf(base, adb, root), scanContext).toList()

        assertEquals(listOf("root", "adb", "base"), findings.map { it.summary })
        assertTrue(findings.all { it.status == Status.PASS })
    }

    // Checks and timeouts share the test scheduler, so delays run in virtual time.
    private fun TestScope.scanner() = Scanner(StandardTestDispatcher(testScheduler))

    private suspend fun Scanner.scanOne(check: Check, scanContext: ScanContext = context): Finding =
        scan(listOf(check), scanContext).toList().single()

    private fun spec(
        id: String = "TEST-0001",
        severity: Severity = Severity.WARNING,
        minSdk: Int = CheckSpec.MIN_SDK,
        requires: Set<Grant> = emptySet(),
        timeout: Duration = 5.seconds,
    ) = CheckSpec(
        id = id,
        category = Category.ACCESS_CONTROL,
        title = "Test check",
        severity = severity,
        explanation = "Why it matters.",
        remediation = Remediation("Fix it."),
        minSdk = minSdk,
        requires = requires,
        timeout = timeout,
    )

    private class FakeCheck(
        override val spec: CheckSpec,
        private val body: suspend (ScanContext) -> Outcome,
    ) : Check {
        val runs = AtomicInteger()

        override suspend fun run(context: ScanContext): Outcome {
            runs.incrementAndGet()
            return body(context)
        }
    }
}
