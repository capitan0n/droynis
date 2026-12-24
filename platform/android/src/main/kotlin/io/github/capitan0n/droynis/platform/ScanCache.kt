package io.github.capitan0n.droynis.platform

import io.github.capitan0n.droynis.core.Reading

/**
 * One read shared by the checks of a scan: a dozen checks ask for the app list at once,
 * and each read costs a binder call per app. Concurrent callers wait for the first read instead of
 * repeating it. [clear] drops the value when the scan ends, so nothing stays in memory between scans.
 */
internal class ScanCache<T> {
    private class Generation<T> { var cached: Pair<Long, Reading<T>>? = null }
    @Volatile private var generation = Generation<T>()

    fun get(read: () -> Reading<T>): Reading<T> {
        val current = generation
        return synchronized(current) {
            val now = System.nanoTime()
            current.cached?.let { (at, reading) -> if (now - at < MAX_AGE_NANOS) return reading }
            read().also { current.cached = System.nanoTime() to it }
        }
    }

    // Do not wait for a binder call that a timed-out check is still blocked in.
    fun clear() { generation = Generation() }

    private companion object {
        /** Long enough for one scan; a new scan reads again. */
        const val MAX_AGE_NANOS = 30_000_000_000L
    }
}
