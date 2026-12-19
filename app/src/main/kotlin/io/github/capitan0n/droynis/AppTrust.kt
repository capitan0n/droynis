package io.github.capitan0n.droynis

import android.content.Context
import io.github.capitan0n.droynis.platform.PackageSigning
import io.github.capitan0n.droynis.platform.packageSigning

/** Legacy name-only exceptions stay visible but never authorize the currently installed signer. */
internal data class VerifiedTrust(val active: Set<String>, val inactive: Set<String>)

internal object AppTrust {
    private const val KEY = "trusted_apps"
    private val digest = Regex("[0-9a-f]{64}")

    private fun prefs(context: Context) = context.getSharedPreferences(DroynisViewModel.PREFS, Context.MODE_PRIVATE)

    private fun entries(context: Context) = prefs(context).getStringSet(KEY, null).orEmpty().toSet()

    fun verified(context: Context): VerifiedTrust = verify(entries(context)) { context.packageManager.packageSigning(it) }

    fun verify(saved: Set<String>, lookup: (String) -> PackageSigning?): VerifiedTrust {
        val records = saved.groupBy { it.substringBefore('|') }
        val active = records.keys.filterTo(mutableSetOf()) { pkg ->
            val record = records.getValue(pkg).singleOrNull() ?: return@filterTo false
            val pinned = record.substringAfter('|', "").split(',').toSet()
            pinned.all { digest.matches(it) } && lookup(pkg)?.recognizes(pinned) == true
        }
        return VerifiedTrust(active, records.keys - active)
    }

    /** Only an explicit Trust action creates or replaces a pin. Never learn a key during a scan. */
    @Synchronized
    fun set(context: Context, pkg: String, trusted: Boolean): Boolean {
        val next = entries(context).filterTo(mutableSetOf()) { it.substringBefore('|') != pkg }
        if (trusted) {
            val identity = context.packageManager.packageSigning(pkg) ?: return false
            next += pkg + "|" + identity.current.sorted().joinToString(",")
        }
        prefs(context).edit().putStringSet(KEY, next).apply()
        return true
    }

    @Synchronized
    fun clear(context: Context) = prefs(context).edit().remove(KEY).apply()
}
