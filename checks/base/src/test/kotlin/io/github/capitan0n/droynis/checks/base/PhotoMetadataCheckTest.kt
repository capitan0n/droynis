package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.core.Status
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class PhotoMetadataCheckTest {
    @Test fun unavailableGrantsStayUnknown() = runTest {
        val check = PhotoMetadataCheck(FakePermissions(unavailable()), FakePackages())
        assertEquals(Status.UNKNOWN, check.outcome().status)
    }

    @Test fun selectedVideoAndLocationOnlyDoNotEstablishPhotoAccess() = runTest {
        val prefix = "android.permission."
        val image = prefix + "READ_MEDIA_IMAGES"
        val selected = prefix + "READ_MEDIA_VISUAL_USER_SELECTED"
        val location = prefix + "ACCESS_MEDIA_LOCATION"
        val grants = mapOf("photo" to setOf(image, location), "partial" to setOf(selected),
            "video" to setOf(selected), "gps" to setOf(location), "obsolete" to setOf(prefix + "READ_EXTERNAL_STORAGE"))
        val apps = grants.keys.map { InstalledApp(it, false, false, null, 35) }
        val perms = FakePermissions(value(grants), value(mapOf("partial" to setOf(image))))
        val result = PhotoMetadataCheck(perms, FakePackages(value(apps))).outcome()
        assertEquals(listOf("partial", "photo"), result.evidence.mapNotNull { it.packageName })
        assertTrue(result.evidence.last().note.orEmpty().contains("Original-location permission"))
    }

    @Test fun android13ListsImageGrantsAndLegacyGrantsForOlderApps() = runTest {
        val image = "android.permission.READ_MEDIA_IMAGES"
        val legacy = "android.permission.READ_EXTERNAL_STORAGE"
        val grants = mapOf("image" to setOf(image), "old" to setOf(legacy), "new" to setOf(legacy))
        val apps = listOf(
            InstalledApp("image", false, false, null, 33),
            InstalledApp("old", false, false, null, 32),
            InstalledApp("new", false, false, null, 33),
        )
        val check = PhotoMetadataCheck(FakePermissions(value(grants)), FakePackages(value(apps)))
        val result = check.run(scanContext(sdk = 33))
        assertEquals(Status.PASS, result.status)
        assertEquals(listOf("image", "old"), result.evidence.mapNotNull { it.packageName })
        assertTrue(result.summary.startsWith("Inventory only."))
    }
}
