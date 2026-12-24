package io.github.capitan0n.droynis.platform

import android.Manifest
import android.content.pm.PackageInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SensitivePermissionTest {

    @Test
    fun grantsFollowManifestOrderAndOnlyUseFlagsThatExist() {
        val info = PackageInfo().apply {
            requestedPermissions = arrayOf("b", "a", "denied", "unreadable")
            requestedPermissionsFlags = intArrayOf(PackageInfo.REQUESTED_PERMISSION_GRANTED, PackageInfo.REQUESTED_PERMISSION_GRANTED, 0)
        }
        assertEquals(listOf("b", "a"), info.grantedPermissions().toList())
        info.requestedPermissionsFlags = null
        assertTrue(info.grantedPermissions().isEmpty())
    }

    @Test
    fun everyPermissionNameExistsInTheSdk() {
        val sdk = Manifest.permission::class.java.fields.mapNotNull { it.get(null) as? String }.toSet()

        for (group in SensitivePermission.entries) {
            for (name in group.qualified) assertTrue("$group: $name", name in sdk)
        }
    }
}
