package io.github.capitan0n.droynis.platform

import io.github.capitan0n.droynis.checks.base.HARDENING_KEYS
import io.github.capitan0n.droynis.checks.base.SystemProperties
import io.github.capitan0n.droynis.core.Reading

// Only fixed ASCII property names are interpolated. No settings, property values or IPC arguments.
internal val HARDENING_COMMAND: String = HARDENING_KEYS.joinToString(
    separator = "|",
    prefix = """/system/bin/getprop | /system/bin/grep -E '^\[(""",
    postfix = """)\]: '""",
) { key ->
    require(key.matches(Regex("[a-z0-9_.]+")))
    key.replace(".", "[.]")
}

/** Share one filtered read across all five checks. Never reuse privileged evidence in a base scan. */
internal class HardeningProperties(
    private val local: SystemProperties,
    private val active: () -> ShellAccess?,
) : SystemProperties {
    private val cache = ScanCache<Map<String, String>>()

    override fun all(): Reading<Map<String, String>> {
        val shell = active() ?: return local.all()
        return cache.get {
            val raw = shell.hardeningProperties()
            if (raw !is Reading.Value) return@get local.all()
            val values = parseHardeningProperties(raw.value)
            if (values.isEmpty()) local.all() else Reading.Value(values, raw.source)
        }
    }

    fun clear() = cache.clear()
}

internal fun parseHardeningProperties(output: String): Map<String, String> {
    val line = Regex("""^\[([a-z0-9_.]+)]: \[([^\[\]]+)]$""")
    return output.lineSequence().mapNotNull { line.matchEntire(it.trim()) }
        .filter { it.groupValues[1] in HARDENING_KEYS }
        .associate { it.groupValues[1] to it.groupValues[2] }
}
