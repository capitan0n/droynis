package io.github.capitan0n.droynis.platform

import io.github.capitan0n.droynis.checks.adb.OpGrant
import org.junit.Assert.*
import org.junit.Test

class NotificationCodeEvidenceTest {
    @Test fun parsesOnlyRecognizedAssociationListsAndDiscardsAddresses() {
        val header = "Max ID: 4\nAssociation ID | Package Name | Mac Address\n"
        assertEquals(emptySet<String>(), activeCompanionPackages(header))
        assertEquals(setOf("example.watch"), activeCompanionPackages(header + "4 | example.watch | AA:BB:CC:DD:EE:FF"))
        assertNull(activeCompanionPackages("Permission Denial"))
        assertNull(activeCompanionPackages(header + "unexpected row"))
    }

    @Test fun objectAssociationsAreScopedAndExcludeRemovedPendingAndCachedRecords() {
        fun row(id: Int, user: Int = 0, revoked: Boolean = false, pending: Boolean = false) =
            "Association{mId=$id, mUserId=$user, mPackageName='example.app$id', mDisplayName='watch, test', " +
                "mAssociatedDevice=Device { masked }, mRevoked=$revoked, mPending=$pending, mTrusted=false}"
        val rows = listOf(row(1), row(2), row(3, 10), row(4, revoked = true), row(5, pending = true)).joinToString("\n\n")
        val cmd = "Max ID: 8\n$rows"
        val expected = setOf("example.app1", "example.app2")
        assertEquals(expected, activeCompanionPackages(cmd))
        assertEquals(setOf("example.app3"), activeCompanionPackages(cmd, 10))
        val dump = "Companion Device Associations:\n$rows\nLast Removed Association:\n${row(6)}"
        assertEquals(expected, dumpedCompanionPackages(dump, 0))
        assertNull(dumpedCompanionPackages(dump.substringBefore("Last Removed"), 0))
        assertNull(activeCompanionPackages("Max ID: 8"))
        assertNull(activeCompanionPackages(cmd.dropLast(1)))
        assertNull(activeCompanionPackages(cmd.replace("mPending", "unknown")))
    }

    @Test fun anotherProfileOrDifferentPackageCannotSupplyTheException() {
        val op = OpGrant("example.watch", "u10a123", "RECEIVE_SENSITIVE_NOTIFICATIONS", "allow")
        assertFalse(op.allowsSensitiveNotifications(10123, "example.watch"))
        assertFalse(op.allowsSensitiveNotifications(1010123, "example.other"))
        assertTrue(op.allowsSensitiveNotifications(1010123, "example.watch"))
        assertFalse(op.copy(mode = "ignore").allowsSensitiveNotifications(1010123, "example.watch"))
        assertTrue(op.copy(uidWide = true).allowsSensitiveNotifications(1010123, "example.shared"))
    }
}
