package io.github.capitan0n.droynis.checks.root

import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import java.lang.reflect.Proxy
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class KernelHardeningChecksTest {
    private val source = Source("test root reader", Grant.ROOT)
    private val context = ScanContext(ZonedDateTime.parse("2026-11-29T00:00:00Z"), sdkInt = 36)
    private fun <T> value(v: T): Reading<T> = Reading.Value(v, source)
    private fun missing(): Reading<Nothing> = Reading.Unavailable("access denied", source)

    private fun root(
        aslr: Reading<String> = missing(),
        domains: Reading<String> = missing(),
        manager: Reading<RootManager> = value(RootManager.MAGISK),
    ): RootShellProbe = Proxy.newProxyInstance(
        RootShellProbe::class.java.classLoader, arrayOf(RootShellProbe::class.java),
    ) { _, method, _ ->
        when (method.name) {
            "aslr" -> aslr
            "permissiveDomains" -> domains
            "manager" -> manager
            else -> error("unexpected read: ${method.name}")
        }
    } as RootShellProbe

    private fun inventory(vararg domains: String, mode: String = "Enforcing", rootDomain: String = "magisk") =
        "mode=$mode\nroot_context=u:r:$rootDomain:s0\npolicy=complete\n" +
            domains.joinToString("") { "domain\t$it\n" } + "end"

    @Test
    fun `ASLR distinguishes disabled partial and full settings`() = runTest {
        val disabled = AslrCheck(root(aslr = value("0\n"))).run(context)
        assertEquals(Status.FAIL, disabled.status)
        assertEquals(Severity.WARNING, disabled.escalation)
        val partial = AslrCheck(root(aslr = value(" 1\n"))).run(context)
        assertEquals(Status.FAIL, partial.status)
        assertNull(partial.escalation)
        val check = AslrCheck(root(aslr = value("2\n")))
        assertEquals(Severity.NOTICE, check.spec.severity)
        assertEquals(Status.PASS, check.run(context).status)
    }

    @Test
    fun `ASLR never passes missing or malformed data`() = runTest {
        for (raw in listOf("", "3", "-1", "2\n0", "enabled", "2 error")) {
            assertEquals(Status.UNKNOWN, AslrCheck(root(aslr = value(raw))).run(context).status)
        }
        assertEquals(Status.UNKNOWN, AslrCheck(root()).run(context).status)
    }

    @Test
    fun `an explicitly completed empty domain inventory passes`() = runTest {
        val result = SelinuxDomainsCheck(root(domains = value(inventory()))).run(context)
        assertEquals(Status.PASS, result.status)
        assertTrue(result.summary.contains("No permissive domains"))
        assertEquals("0", result.evidence.single { it.label == "Permissive domains" }.value)
    }

    @Test
    fun `Magisk own observed root domain is information only and remains visible`() = runTest {
        val check = SelinuxDomainsCheck(root(domains = value(inventory("magisk"))))
        val result = check.run(context)
        assertEquals(Severity.INFO, check.spec.severity)
        assertEquals(Status.FAIL, result.status)
        assertNull(result.escalation)
        assertEquals("magisk", result.evidence.last().value)
    }

    @Test
    fun `additional app and system domains produce a warning`() = runTest {
        val result = SelinuxDomainsCheck(root(domains = value(inventory("magisk", "untrusted_app", "system_server")))).run(context)
        assertEquals(Status.FAIL, result.status)
        assertEquals(Severity.WARNING, result.escalation)
        assertTrue(result.summary.contains("system_server"))
        assertTrue(result.summary.contains("untrusted_app"))
        assertEquals(3, result.evidence.count { it.label == "Permissive domain" })
    }

    @Test
    fun `root exceptions require both a recognized manager and matching observed context`() = runTest {
        val unrecognized = SelinuxDomainsCheck(root(domains = value(inventory("magisk")), manager = missing())).run(context)
        assertEquals(Severity.WARNING, unrecognized.escalation)
        val wrongContext = SelinuxDomainsCheck(root(domains = value(inventory("magisk", rootDomain = "shell")))).run(context)
        assertEquals(Severity.WARNING, wrongContext.escalation)
        val ksu = SelinuxDomainsCheck(root(domains = value(inventory("ksu", rootDomain = "ksu")),
            manager = value(RootManager.KERNELSU))).run(context)
        assertEquals(Status.FAIL, ksu.status)
        assertNull(ksu.escalation)
        val legacy = SelinuxDomainsCheck(root(domains = value(inventory("su", rootDomain = "su")),
            manager = value(RootManager.KERNELSU))).run(context)
        assertNull(legacy.escalation)
        val spoofedApp = SelinuxDomainsCheck(root(domains = value(inventory("untrusted_app", rootDomain = "untrusted_app")))).run(context)
        assertEquals(Severity.WARNING, spoofedApp.escalation)
    }

    @Test
    fun `global permissive mode cannot produce a passing domain result`() = runTest {
        val result = SelinuxDomainsCheck(root(domains = value(inventory(mode = "Permissive")))).run(context)
        assertEquals(Status.FAIL, result.status)
        assertEquals(Severity.WARNING, result.escalation)
    }

    @Test
    fun `qualified vendor domain names are accepted and reported`() = runTest {
        val result = SelinuxDomainsCheck(root(domains = value(inventory("vendor.example-service")))).run(context)
        assertEquals(Status.FAIL, result.status)
        assertEquals(Severity.WARNING, result.escalation)
        assertEquals("vendor.example-service", result.evidence.single { it.label == "Permissive domain" }.value)
    }

    @Test
    fun `unavailable incomplete and unrecognized domain inventories stay unknown`() = runTest {
        assertEquals(Status.UNKNOWN, SelinuxDomainsCheck(root()).run(context).status)
        for (raw in listOf("", "end", inventory().removeSuffix("end"), inventory().replace("policy=complete", "policy=unknown"),
                inventory(mode = "Disabled"), inventory("magisk", "magisk"), inventory("bad/name"),
                inventory("magisk").replace("root_context=u:r:magisk:s0", "root_context=unavailable"),
                inventory() + "\nreader error")) {
            assertEquals(Status.UNKNOWN, SelinuxDomainsCheck(root(domains = value(raw))).run(context).status)
        }
        val overLimit = (0..512).map { "domain$it" }.toTypedArray()
        assertNull(PermissiveDomains.parse(inventory(*overLimit)))
    }
}
