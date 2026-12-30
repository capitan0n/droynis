package io.github.capitan0n.droynis.checks.base

import io.github.capitan0n.droynis.checks.base.StorageLayout.DataConfig
import io.github.capitan0n.droynis.checks.base.StorageLayout.DataMount
import io.github.capitan0n.droynis.core.Capabilities
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Severity
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class StorageFallbackTest {
    private val source = Source("su: storage", Grant.ROOT)
    private val root = scanContext(sdk = 30).copy(capabilities = Capabilities(setOf(Grant.ROOT)))
    private val samsung = StorageLayout(0, false, DataMount.DIRECT, DataConfig.FILE_ONLY)

    @Test
    fun `A20e root scan produces two informational observations with sources`() = runTest {
        val probes = object : BaseProbes by FakeProbes() {
            override fun rootStorageLayout() = Reading.Value(samsung, source)
        }
        val checks = baseChecks(probes).associateBy { it.spec.id }
        for (id in listOf("INTG-1062", "INTG-1063")) {
            val check = checks.getValue(id)
            val result = check.run(root)
            assertTrue(check.spec.informationalOnly)
            assertEquals(Severity.INFO, check.spec.severity)
            assertEquals(Status.PASS, result.status)
            assertTrue(result.summary.contains(if (id == "INTG-1062") "not detected" else "No active dm-verity"))
            assertEquals(null, result.evidence.first().value)
            assertEquals("0", result.evidence[1].value)
            assertTrue(result.evidence.drop(1).all { it.source.grant == Grant.ROOT })
        }
    }

    @Test
    fun `Shizuku and base scans never request the root fallback`() = runTest {
        var calls = 0
        val check = MetadataEncryptionCheck(FakeProperties()) { calls++; Reading.Value(samsung, source) }
        val verity = VerityModeCheck(FakeProperties()) { calls++; Reading.Value(samsung, source) }
        for (context in listOf(scanContext(), scanContext().copy(capabilities = Capabilities(setOf(Grant.SHIZUKU))))) {
            assertEquals(Status.UNKNOWN, check.run(context).status)
            assertEquals(Status.UNKNOWN, verity.run(context).status)
        }
        assertEquals(0, calls)
    }

    @Test
    fun `explicit Pixel values and unfamiliar vendor modes take precedence`() = runTest {
        val pixel = FakeProperties(value(mapOf("ro.crypto.metadata.enabled" to "true", "ro.boot.veritymode" to "enforcing")))
        val vendor = FakeProperties(value(mapOf("ro.crypto.metadata.enabled" to "?", "ro.boot.veritymode" to "G")))
        assertTrue(MetadataEncryptionCheck(pixel) { error("unexpected read") }.run(root).summary.contains("enabled"))
        assertTrue(VerityModeCheck(pixel) { error("unexpected read") }.run(root).summary.contains("enforcing"))
        assertEquals(Status.UNKNOWN, MetadataEncryptionCheck(vendor) { error("unexpected read") }.run(root).status)
        assertEquals(Status.UNKNOWN, VerityModeCheck(vendor) { error("unexpected read") }.run(root).status)
    }

    @Test
    fun `active targets do not imply an enforcement mode`() = runTest {
        val live = Reading.Value(StorageLayout(3, true, DataMount.DEFAULT_KEY, DataConfig.METADATA), source)
        val metadata = MetadataEncryptionCheck(FakeProperties()) { live }.run(root)
        val verity = VerityModeCheck(FakeProperties()) { live }.run(root)
        assertTrue(metadata.summary.contains("dm-default-key"))
        assertTrue(verity.summary.contains("Enforcement mode is unknown"))
        assertEquals(Status.PASS, verity.status)
    }

    @Test
    fun `unreadable incomplete contradictory and unrelated data stay unknown`() = runTest {
        for (layout in listOf(
            samsung.copy(data = DataMount.UNKNOWN), samsung.copy(fstab = DataConfig.UNKNOWN),
            samsung.copy(fstab = DataConfig.METADATA), samsung.copy(mappingCount = 1, data = DataMount.OTHER),
        )) {
            val check = MetadataEncryptionCheck(FakeProperties()) { Reading.Value(layout, source) }
            assertEquals(Status.UNKNOWN, check.run(root).status)
        }
        val denied = Reading.Unavailable("denied", source)
        assertEquals(Status.UNKNOWN, MetadataEncryptionCheck(FakeProperties()) { denied }.run(root).status)
        assertEquals(Status.UNKNOWN, VerityModeCheck(FakeProperties()) { denied }.run(root).status)
    }
}
