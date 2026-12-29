package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.core.Category
import io.github.capitan0n.droynis.core.Check
import io.github.capitan0n.droynis.core.CheckSpec
import io.github.capitan0n.droynis.core.Evidence
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Outcome
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Remediation
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Trust
import kotlin.time.Duration.Companion.seconds

class FolderAccessCheck(private val dumpsys: Dumpsys, private val packages: PackageInventory) : Check {
    override val spec = CheckSpec(
        "APPS-4115", Category.PRIVACY, "Apps with persistent folder access", Severity.NOTICE,
        "Android can remember access to a folder selected in the file picker across restarts. " +
            "Write access may allow changes to files inside. The score reflects writable grants to apps you installed and haven't marked trusted.",
        Remediation("Review the folders configured inside each app and remove access you no longer want."),
        requires = setOf(Grant.DUMP, Grant.PACKAGE_USAGE_STATS), timeout = 15.seconds,
        failsWhen = "a user app has a persisted writable directory-tree grant from another provider",
    )

    override suspend fun run(context: ScanContext): Outcome {
        val user = context.appUid?.div(100_000) ?: return Outcome.unknown("Could not identify this profile")
        val read = dumpsys.dump("activity", "permissions")
        if (read !is Reading.Value) return Outcome.unknown("Could not read Android's URI grants")
        val grants = parseGrants(read.value, user) ?: return Outcome.unknown("Unrecognized or incomplete URI grant output")
        val records = read.value.lineSequence().count { it.trimStart().startsWith("UriPermission{") }
        val total = Evidence("Apps with persistent folder grants", grants.size.toString(), read.source,
            note = "URI permission records parsed across all users: $records")
        if (grants.isEmpty()) return Outcome.pass("No persistent folder grants found in this profile", listOf(total))
        val installed = packages.installedApps()
        if (installed !is Reading.Value) return Outcome.unknown("Could not identify apps holding folder grants")
        val inventory = installed.value.associateBy { it.packageName }
        if (grants.keys.any { it != context.appPackage && it !in inventory }) {
            return Outcome.unknown("Could not identify every app holding a folder grant")
        }
        val evidence = listOf(total) + grants.map { (pkg, modes) ->
            val writable = modes.any { it and WRITE != 0 }
            Evidence("Persistent folder access", packages.label(pkg), read.source,
                note = modes.groupingBy { when (it) { 1 -> "read"; 2 -> "write"; else -> "read/write" } }
                    .eachCount().entries.joinToString { "${it.value} ${it.key}" },
                packageName = pkg, trust = when {
                    !writable || pkg == context.appPackage || inventory[pkg]?.isSystem == true -> Trust.NOT_COUNTED
                    context.trusts(pkg) -> Trust.TRUSTED
                    else -> Trust.COUNTED
                })
        }
        val writableApps = evidence.count { it.trust == Trust.COUNTED }
        return if (writableApps > 0) Outcome.fail("Apps retaining writable folder access: $writableApps", evidence)
        else Outcome.pass("Apps with persistent folder grants in this profile: ${grants.size}", evidence)
    }

    internal companion object {
        private const val WRITE = 2
        private val UID_HEADER = Regex("""\* UID ([0-9]+) holds:""")
        private val RECIPIENT = Regex("""targetUserId=([0-9]+) sourcePkg=([\w.]+) targetPkg=([\w.]+)""")
        private val RECORD_HEADER = Regex("""UriPermission\{[a-fA-F0-9]+ (.+) \[user ([0-9]+)\]( \[prefix\])?\}""")
        private val TREE_URI = Regex("""content://[^/?#]+/tree/[^/?#]+(?:[?#].*)?""")
        private val MODES = Regex(
            """mode=0x[0-9a-f]+ owned=0x[0-9a-f]+ global=0x[0-9a-f]+ persistable=0x[0-9a-f]+ persisted=0x([0-3])(?: persistedCreate=-?[0-9]+)?""",
        )

        /** AOSP prints one block per receiving UID. Return only package names and persisted modes. */
        fun parseGrants(text: String, user: Int): Map<String, List<Int>>? {
            val lines = text.lineSequence().map(String::trim).filter(String::isNotEmpty).iterator()
            if (lines.nextOrNull() != "ACTIVITY MANAGER URI PERMISSIONS (dumpsys activity permissions)") return null
            when (lines.nextOrNull()) {
                "(nothing)" -> return if (lines.hasNext()) null else emptyMap()
                "Granted Uri Permissions:" -> Unit
                else -> return null
            }
            val result = sortedMapOf<String, MutableList<Int>>()
            var receivingUser: Int? = null
            var hasRecordForUid = false
            var inOwnerList = false
            while (lines.hasNext()) {
                val line = lines.next()
                val uid = UID_HEADER.matchEntire(line)
                when {
                    uid != null -> {
                        if (receivingUser != null && !hasRecordForUid) return null
                        receivingUser = uid.groupValues[1].toIntOrNull()?.div(100_000) ?: return null
                        hasRecordForUid = false
                        inOwnerList = false
                    }
                    line.startsWith("UriPermission{") -> {
                        if (receivingUser == null) return null
                        val record = RECORD_HEADER.matchEntire(line) ?: return null
                        val target = RECIPIENT.matchEntire(lines.nextOrNull().orEmpty()) ?: return null
                        if (target.groupValues[1].toIntOrNull() != receivingUser) return null
                        val modes = MODES.matchEntire(lines.nextOrNull().orEmpty()) ?: return null
                        val persistedMode = modes.groupValues[1].toInt()
                        val (uri, sourceUserId, prefix) = record.destructured
                        val (_, provider, app) = target.destructured
                        val sourceUser = sourceUserId.toIntOrNull() ?: return null
                        val externalProvider = provider != app || sourceUser != receivingUser
                        if (receivingUser == user && externalProvider && persistedMode != 0 &&
                            prefix.isNotEmpty() && TREE_URI.matches(uri)
                        ) {
                            result.getOrPut(app) { mutableListOf() }.add(persistedMode)
                        }
                        hasRecordForUid = true
                        inOwnerList = false
                    }
                    line == "readOwners:" || line == "writeOwners:" -> {
                        if (!hasRecordForUid) return null
                        inOwnerList = true
                    }
                    inOwnerList && line.startsWith("* ") -> Unit
                    else -> return null
                }
            }
            return result.takeIf { hasRecordForUid }
        }

        private fun Iterator<String>.nextOrNull() = if (hasNext()) next() else null
    }
}
