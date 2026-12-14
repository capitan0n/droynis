package io.github.capitan0n.droynis.core

import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

class ApkHashesTest {
    // SHA-256 of the harmless string "abc".
    private val hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    @Test
    fun rejectsMalformedOrOversizeListsInsteadOfReportingNoMatches() = runTest {
        listOf("", "# Test", "com.example", "z".repeat(64), hash.drop(1), "$hash\nnot-a-hash",
            "#".repeat(ApkHashes.MAX_BYTES) + "\n$hash").forEach { text ->
            assertNull(ApkHashes.read(text.byteInputStream()))
        }
    }

    @Test
    fun comparesBytesAndReportsPartialCoverageAndDuplicateRows() = runTest {
        val list = assertNotNull(ApkHashes.read("\uFEFF# hashes\r\n${hash.uppercase()}\n $hash \n".byteInputStream()))
        val inputs = listOf(
            InstalledApk("org.example.one", { "One" }) { "abc".byteInputStream() },
            InstalledApk("org.example.two", { "Two" }) { "abc!".byteInputStream() },
            InstalledApk("org.example.gone", { "" }) { throw IOException() },
            InstalledApk("org.example.unreadable", { "" }) { throw SecurityException() },
            InstalledApk("org.example.empty", { "" }) { "".byteInputStream() },
        )
        val progress = mutableListOf<Int>()
        val result = assertIs<ApkComparison.Complete>(list.compare(inputs) { done, total ->
            assertEquals(inputs.size, total)
            progress += done
        })
        assertEquals((0..5).toList(), progress)
        assertEquals(1, result.indicators)
        assertEquals(2, result.compared)
        assertEquals(3, result.skipped)
        assertEquals(mapOf("org.example.one" to ApkMatch("One", hash)), result.matches)
        assertEquals(ApkComparison.Unavailable, list.compare(emptyList()) { _, _ -> })
    }
}
