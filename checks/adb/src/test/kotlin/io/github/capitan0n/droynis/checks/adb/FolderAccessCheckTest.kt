package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.adb.FolderAccessCheck.Companion.parseGrants
import io.github.capitan0n.droynis.checks.base.InstalledApp
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.core.Trust
import java.time.ZonedDateTime
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Test

class FolderAccessCheckTest {
    private val header = "ACTIVITY MANAGER URI PERMISSIONS (dumpsys activity permissions)\n"
    private fun row(uid: Int, mode: Int, path: String = "tree/Secret", prefix: String = " [prefix]") = """
        * UID $uid holds:
          UriPermission{ab content://docs/$path [user 0]$prefix}
            targetUserId=${uid / 100000} sourcePkg=source targetPkg=org.example
            mode=0x3 owned=0x0 global=0x0 persistable=0x3 persisted=0x$mode
    """.trimIndent()

    @Test fun countsOnlyTakenTreeGrantsForTheReceivingProfile() {
        val rows = listOf(row(10041, 3), row(10041, 1), row(10041, 0), row(1010041, 3),
            row(10041, 3).replace("sourcePkg=source", "sourcePkg=org.example"),
            row(10041, 3, "tree/Secret/document/file"), row(10041, 3, prefix = ""))
        val result = parseGrants(header + " Granted Uri Permissions:\n" + rows.joinToString("\n"), 0)
        assertEquals(mapOf("org.example" to listOf(3, 1)), result)
    }

    @Test fun missingOrInconsistentEvidenceIsUnknown() {
        val grant = header + " Granted Uri Permissions:\n" + row(10041, 3)
        assertNull(parseGrants(grant.substringBeforeLast("mode="), 0))
        assertNull(parseGrants(grant.replace("targetUserId=0", "targetUserId=10"), 0))
        assertNull(parseGrants(grant + "\n * UID 10042 holds:", 0))
        assertNull(parseGrants("Permission Denial", 0))
        assertEquals(emptyMap(), parseGrants(header + "  (nothing)", 0))
    }

    @Test fun picksOutPersistedModesAlongsideOwnerRecordsAndTemporaryGrants() {
        val output = header + "Granted Uri Permissions:\n" +
            row(10041, 2, "tree/primary%3ADocuments") +
            " persistedCreate=1796688000000\n   readOwners:\n     * ActivityRecord{cd u0 org.example/.MainActivity}\n" +
            row(10042, 0, "tree/primary%3ADownload") + "\n   writeOwners:\n     * transient owner"
        assertEquals(mapOf("org.example" to listOf(2)), parseGrants(output, 0))
    }

    @Test fun reportsWritableGrantsWithoutExposingFolderNames() = runTest {
        val source = Source("dumpsys activity permissions", Grant.DUMP)
        val dumpsys = object : Dumpsys {
            override fun dump(service: String, vararg args: String): Reading<String> {
                assertEquals("activity", service)
                assertEquals(listOf("permissions"), args.toList())
                return Reading.Value(header + "Granted Uri Permissions:\n" + row(10041, 3), source)
            }
        }
        val app = InstalledApp("org.example", false, false, null, 33)
        val packages = object : PackageInventory {
            override fun installedApps() = Reading.Value(listOf(app), source)
            override fun label(packageName: String) = "Example"
        }
        val check = FolderAccessCheck(dumpsys, packages)
        val context = ScanContext(ZonedDateTime.now(), sdkInt = 33, appUid = 10_099)
        val result = check.run(context)
        assertEquals(Status.FAIL, result.status)
        assertEquals("URI permission records parsed across all users: 1", result.evidence.first().note)
        assertEquals(Trust.COUNTED, result.evidence.single { it.packageName == app.packageName }.trust)
        assertFalse(result.evidence.any { "Secret" in it.value.orEmpty() || "Secret" in it.note.orEmpty() })
    }
}
