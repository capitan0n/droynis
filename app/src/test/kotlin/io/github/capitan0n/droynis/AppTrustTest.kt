package io.github.capitan0n.droynis

import io.github.capitan0n.droynis.platform.PackageSigning
import org.junit.Assert.assertEquals
import org.junit.Test

class AppTrustTest {
    private val a = "a".repeat(64)
    private val b = "b".repeat(64)
    private val c = "c".repeat(64)
    private val pkg = "org.example.app"
    private val revision = "d".repeat(64)
    private val approved = "APPS-4001:" + "e".repeat(64)
    private val trusted = VerifiedTrust(setOf(pkg), emptySet(), mapOf(pkg to setOf(approved)))
    private val inactive = VerifiedTrust(emptySet(), setOf(pkg))

    private fun verify(record: String, current: PackageSigning?, installedRevision: String = revision) =
        AppTrust.verify(setOf(record)) { current?.let { TrustIdentity(it, installedRevision) } }

    private fun record(signers: String) = "$pkg|$signers|$revision|$approved"

    @Test
    fun onlyVerifiedSignersQualify() {
        val installed = PackageSigning(setOf(a))
        assertEquals(trusted, verify(record(a), installed))
        assertEquals(inactive, verify(pkg, installed))
        assertEquals(inactive, verify("$pkg|$a", installed))
        assertEquals(inactive, verify(record(a), installed, b))
        assertEquals(inactive, verify("$pkg|$a|$revision|bad", installed))
        assertEquals(inactive, verify("$pkg|?", installed))
        assertEquals(inactive, verify(record(b), installed))
        assertEquals(inactive, verify(record(a), null))
        assertEquals(inactive, AppTrust.verify(setOf(record(a), record(b))) { TrustIdentity(installed, revision) })
    }

    @Test
    fun rotationIsDirectionalAndMultipleSignersMustMatchExactly() {
        val rotated = PackageSigning(setOf(b), setOf(a, b))
        assertEquals(trusted, verify(record(a), rotated))
        assertEquals(inactive, verify(record(b), PackageSigning(setOf(a))))
        assertEquals(inactive, verify(record("$a,$b"), rotated))
        val multiple = PackageSigning(setOf(b, a))
        assertEquals(trusted, verify(record("$a,$b"), multiple))
        assertEquals(inactive, verify(record(b), multiple))
        assertEquals(inactive, verify(record("$b,$c"), multiple))
    }
}
