package io.github.capitan0n.droynis

import io.github.capitan0n.droynis.platform.PackageSigning
import org.junit.Assert.assertEquals
import org.junit.Test

class AppTrustTest {
    private val a = "a".repeat(64)
    private val b = "b".repeat(64)
    private val c = "c".repeat(64)
    private val pkg = "org.example.app"
    private val trusted = VerifiedTrust(setOf(pkg), emptySet())
    private val inactive = VerifiedTrust(emptySet(), setOf(pkg))

    private fun verify(record: String, current: PackageSigning?) = AppTrust.verify(setOf(record)) { current }

    @Test
    fun onlyVerifiedSignersQualify() {
        val installed = PackageSigning(setOf(a))
        assertEquals(trusted, verify("$pkg|$a", installed))
        assertEquals(inactive, verify(pkg, installed))
        assertEquals(inactive, verify("$pkg|?", installed))
        assertEquals(inactive, verify("$pkg|$b", installed))
        assertEquals(inactive, verify("$pkg|$a", null))
        assertEquals(inactive, AppTrust.verify(setOf("$pkg|$a", "$pkg|$b")) { installed })
    }

    @Test
    fun rotationIsDirectionalAndMultipleSignersMustMatchExactly() {
        val rotated = PackageSigning(setOf(b), setOf(a, b))
        assertEquals(trusted, verify("$pkg|$a", rotated))
        assertEquals(inactive, verify("$pkg|$b", PackageSigning(setOf(a))))
        assertEquals(inactive, verify("$pkg|$a,$b", rotated))
        val multiple = PackageSigning(setOf(b, a))
        assertEquals(trusted, verify("$pkg|$a,$b", multiple))
        assertEquals(inactive, verify("$pkg|$b", multiple))
        assertEquals(inactive, verify("$pkg|$b,$c", multiple))
    }
}
