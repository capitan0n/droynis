package io.github.capitan0n.droynis.platform

import android.annotation.SuppressLint
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import java.security.MessageDigest

@Suppress("DEPRECATION")
@SuppressLint("PackageManagerGetSignatures")
internal val SIGNING_FLAGS =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES

/** App identification includes verified rotation history, unlike current-build fingerprints. */
internal fun PackageInfo.signersWithHistory(): List<Signature> {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        val signing = signingInfo ?: return emptyList()
        if (!signing.hasMultipleSigners()) return signing.signingCertificateHistory.orEmpty().toList()
    }
    return currentSigners()
}

/** Only Android's current signers. A retired test key must not implicate the installed build. */
@Suppress("DEPRECATION")
internal fun PackageInfo.currentSigners(): List<Signature> =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        signingInfo?.apkContentsSigners.orEmpty().toList()
    } else {
        signatures.orEmpty().toList()
    }

internal fun Signature.certificateSha256(): String =
    MessageDigest.getInstance("SHA-256").digest(toByteArray()).toHexString()

/** Keep simultaneous signers separate from Android's verified single-signer rotation chain. */
data class PackageSigning(val current: Set<String>, val history: Set<String> = emptySet()) {
    fun recognizes(pinned: Set<String>): Boolean =
        pinned.isNotEmpty() && (current == pinned ||
            (current.size == 1 && pinned.size == 1 && pinned.single() in history && current.single() in history))
}

/** A missing app, empty signer set or failed query never authorizes a trust exception. */
@SuppressLint("PackageManagerGetSignatures")
@Suppress("DEPRECATION")
fun PackageManager.packageSigning(packageName: String): PackageSigning? {
    return try {
        val info = getPackageInfo(packageName, SIGNING_FLAGS)
        val current = info.currentSigners().mapTo(sortedSetOf()) { it.certificateSha256() }
        if (current.isEmpty()) return null
        val history = if (Build.VERSION.SDK_INT >= 28 && current.size == 1) {
            info.signingInfo?.signingCertificateHistory.orEmpty().mapTo(mutableSetOf()) { it.certificateSha256() }
        } else emptySet()
        PackageSigning(current, history)
    } catch (_: PackageManager.NameNotFoundException) {
        null
    } catch (_: RuntimeException) {
        null
    }
}
