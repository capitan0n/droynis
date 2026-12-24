package io.github.capitan0n.droynis

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import io.github.capitan0n.droynis.core.Finding
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Trust
import io.github.capitan0n.droynis.core.trustFingerprint
import io.github.capitan0n.droynis.platform.PackageSigning
import io.github.capitan0n.droynis.platform.packageSigning
import java.security.MessageDigest

internal data class VerifiedTrust(
    val active: Set<String>,
    val inactive: Set<String>,
    val approvals: Map<String, Set<String>> = emptyMap(),
)

internal data class TrustIdentity(val signing: PackageSigning, val revision: String)

internal object AppTrust {
    private const val KEY = "trusted_apps"
    private val digest = Regex("[0-9a-f]{64}")
    private val scope = Regex("[A-Z]{4}-[0-9]{4}:[0-9a-f]{64}")

    private fun prefs(context: Context) = context.getSharedPreferences(DroynisViewModel.PREFS, Context.MODE_PRIVATE)

    private fun entries(context: Context) = prefs(context).getStringSet(KEY, null).orEmpty().toSet()

    fun verified(context: Context): VerifiedTrust = verify(entries(context)) { identity(context.packageManager, it) }

    fun verify(saved: Set<String>, lookup: (String) -> TrustIdentity?): VerifiedTrust {
        val records = saved.groupBy { it.substringBefore('|') }
        val approvals = mutableMapOf<String, Set<String>>()
        for ((pkg, values) in records) {
            val parts = values.singleOrNull()?.split('|') ?: continue
            if (parts.size != 4) continue
            val pinned = parts[1].split(',').toSet()
            val scopes = parts[3].split(',').toSet()
            if (!pinned.all { digest.matches(it) } || !digest.matches(parts[2]) || !scopes.all { scope.matches(it) }) continue
            val current = lookup(pkg) ?: continue
            if (current.revision == parts[2] && current.signing.recognizes(pinned)) approvals[pkg] = scopes
        }
        return VerifiedTrust(approvals.keys.toSet(), records.keys - approvals.keys, approvals.toMap())
    }

    /** Package replacement or a changed runtime permission set invalidates the previous review. */
    @Suppress("DEPRECATION")
    private fun identity(pm: PackageManager, pkg: String): TrustIdentity? {
        return try {
            val signing = pm.packageSigning(pkg) ?: return null
            val info = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
            val flags = info.requestedPermissionsFlags
            val permissions = info.requestedPermissions.orEmpty()
            if (permissions.isNotEmpty() && (flags == null || flags.size != permissions.size)) return null
            val granted = permissions.filterIndexed { index, _ ->
                flags!![index] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            }.sorted()
            val revision = listOf(info.firstInstallTime.toString(), info.lastUpdateTime.toString(), info.versionCode.toString()) + granted
            val hash = MessageDigest.getInstance("SHA-256").digest(revision.joinToString("\u0000").encodeToByteArray()).toHexString()
            TrustIdentity(signing, hash)
        } catch (_: PackageManager.NameNotFoundException) {
            null
        } catch (_: RuntimeException) {
            null
        }
    }

    /** Save only evidence from a completed scan and only when the user explicitly trusts it. */
    @Synchronized
    fun set(context: Context, pkg: String, trusted: Boolean, findings: List<Finding>): Boolean {
        val next = entries(context).filterTo(mutableSetOf()) { it.substringBefore('|') != pkg }
        if (trusted) {
            val current = identity(context.packageManager, pkg) ?: return false
            val scopes = findings.filter { it.status == Status.FAIL || it.status == Status.PASS }
                .flatMap { finding ->
                    finding.evidence.filter { it.packageName == pkg && it.value != null &&
                        it.trust in setOf(Trust.COUNTED, Trust.TRUSTED) }.map { trustFingerprint(finding.spec.id, it) }
                }.toSortedSet()
            if (scopes.isEmpty()) return false
            next += pkg + "|" + current.signing.current.sorted().joinToString(",") + "|" +
                current.revision + "|" + scopes.joinToString(",")
        }
        prefs(context).edit().putStringSet(KEY, next).apply()
        return true
    }

    @Synchronized
    fun clear(context: Context) = prefs(context).edit().remove(KEY).apply()
}
