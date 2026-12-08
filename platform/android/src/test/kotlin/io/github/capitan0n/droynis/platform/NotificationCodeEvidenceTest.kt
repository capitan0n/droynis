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

    @Test fun anotherProfileOrDifferentPackageCannotSupplyTheException() {
        val op = OpGrant("example.watch", "u10a123", "RECEIVE_SENSITIVE_NOTIFICATIONS", "allow")
        assertFalse(op.allowsSensitiveNotifications(10123, "example.watch"))
        assertFalse(op.allowsSensitiveNotifications(1010123, "example.other"))
        assertTrue(op.allowsSensitiveNotifications(1010123, "example.watch"))
        assertFalse(op.copy(mode = "ignore").allowsSensitiveNotifications(1010123, "example.watch"))
        assertTrue(op.copy(uidWide = true).allowsSensitiveNotifications(1010123, "example.shared"))
    }
}
