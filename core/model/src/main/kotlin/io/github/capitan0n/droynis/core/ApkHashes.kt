package io.github.capitan0n.droynis.core

import java.io.IOException
import java.io.InputStream
import java.security.MessageDigest
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/** One explicit, in-memory comparison. A match establishes only membership in the chosen file. */
sealed interface ApkComparison {
    data object NotRun : ApkComparison
    data class Running(val completed: Int, val total: Int) : ApkComparison
    data object InvalidList : ApkComparison
    data object Unavailable : ApkComparison
    data class Complete(
        val matches: Map<String, ApkMatch>,
        val compared: Int,
        val skipped: Int,
        val indicators: Int,
    ) : ApkComparison
}

data class ApkMatch(val label: String, val sha256: String)

/** A stream supplier keeps the scan sequential and the list of inputs independent of Android. */
class InstalledApk(val pkg: String, val label: () -> String, val open: () -> InputStream)

class ApkHashes private constructor(private val hashes: Set<String>) {
    companion object {
        const val MAX_BYTES = 2 * 1024 * 1024
        private val hex = Regex("[0-9a-fA-F]{64}")

        /** Reject the entire file on any malformed row. Never interpret package names as indicators. */
        suspend fun read(input: InputStream): ApkHashes? {
            val bytes = ByteArray(MAX_BYTES + 1)
            var size = 0
            while (size < bytes.size) {
                currentCoroutineContext().ensureActive()
                val n = input.read(bytes, size, minOf(8192, bytes.size - size))
                if (n == -1) break
                if (n == 0) return null
                size += n
            }
            if (size > MAX_BYTES) return null
            val hashes = mutableSetOf<String>()
            val content = bytes.decodeToString(0, size).removePrefix("\uFEFF")
            for (line in content.lineSequence()) {
                val hash = line.trim()
                if (hash.isEmpty() || hash.startsWith('#')) continue
                if (!hex.matches(hash)) return null
                hashes += hash.lowercase()
            }
            return if (hashes.isEmpty()) null else ApkHashes(hashes)
        }
    }

    /** The caller supplies installed base APKs only. No package code is loaded or executed. */
    suspend fun compare(apps: List<InstalledApk>, progress: suspend (Int, Int) -> Unit): ApkComparison {
        if (apps.isEmpty()) return ApkComparison.Unavailable
        val buffer = ByteArray(128 * 1024)
        val digest = MessageDigest.getInstance("SHA-256")
        val matches = linkedMapOf<String, ApkMatch>()
        var skipped = 0
        progress(0, apps.size)
        for ((index, app) in apps.withIndex()) {
            currentCoroutineContext().ensureActive()
            digest.reset()
            val hash = try {
                app.open().use { input ->
                    var count = 0L
                    while (true) {
                        currentCoroutineContext().ensureActive()
                        val size = input.read(buffer)
                        if (size < 0) break
                        if (size == 0) throw IOException("No data")
                        digest.update(buffer, 0, size)
                        count += size
                    }
                    if (count == 0L) null else digest.digest().toHexString()
                }
            } catch (_: IOException) {
                null
            } catch (_: SecurityException) {
                null
            }
            if (hash == null) skipped++
            else if (hash in hashes) matches[app.pkg] = ApkMatch(app.label().ifBlank { app.pkg }, hash)
            progress(index + 1, apps.size)
        }
        return ApkComparison.Complete(matches, apps.size - skipped, skipped, hashes.size)
    }
}
