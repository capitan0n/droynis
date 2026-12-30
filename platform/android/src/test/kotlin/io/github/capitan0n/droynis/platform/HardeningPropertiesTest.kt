package io.github.capitan0n.droynis.platform

import io.github.capitan0n.droynis.checks.base.HARDENING_KEYS
import io.github.capitan0n.droynis.checks.base.SystemProperties
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HardeningPropertiesTest {
    private val local = object : SystemProperties {
        override fun all() = Reading.Value(mapOf("ro.boot.veritymode" to "eio"), Source("local"))
    }

    private fun shell(read: () -> Reading<String>): ShellAccess {
        val type = ShellAccess::class.java
        return Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { _, method, _ ->
            check(method.name == "hardeningProperties")
            read()
        } as ShellAccess
    }

    @Test
    fun onlyAllowlistedNamesSurviveBothFilters() {
        val filter = Regex(HARDENING_COMMAND.substringAfter("grep -E '").removeSuffix("'"))
        val lines = HARDENING_KEYS.map { "[$it]: [1]" }
        val unrelated = listOf("[ro.serialno]: [private]", "[roXbootXveritymode]: [enforcing]", "[odsign.verification.done.more]: [1]")
        assertTrue(lines.all { filter.containsMatchIn(it) })
        assertTrue(unrelated.none { filter.containsMatchIn(it) })
        val result = parseHardeningProperties((lines + unrelated + "[ro.boot.veritymode]: []").joinToString("\r\n"))
        assertEquals(HARDENING_KEYS.associateWith { "1" }, result)
    }

    @Test
    fun oneReadPerScanAndNoPrivilegedResultsAfterDisconnect() {
        var calls = 0
        fun connected(grant: Grant) = shell {
            calls++
            Reading.Value("[ro.boot.veritymode]: [enforcing]", Source("getprop", grant))
        }
        var active: ShellAccess? = connected(Grant.SHIZUKU)
        val probe = HardeningProperties(local) { active }
        repeat(5) { assertEquals(Grant.SHIZUKU, probe.all().source.grant) }
        assertEquals(1, calls)
        probe.clear()
        active = connected(Grant.ROOT)
        assertEquals(Grant.ROOT, probe.all().source.grant)
        assertEquals(2, calls)
        active = null
        assertEquals(local.all(), probe.all())
    }

    @Test
    fun unavailableOrEmptyShellFallsBackToAppRead() {
        val source = Source("shell", Grant.ROOT)
        for (result in listOf(Reading.Unavailable("denied", source), Reading.Value("no matching properties", source))) {
            val probe = HardeningProperties(local) { shell { result } }
            assertEquals(local.all(), probe.all())
        }
    }
}
