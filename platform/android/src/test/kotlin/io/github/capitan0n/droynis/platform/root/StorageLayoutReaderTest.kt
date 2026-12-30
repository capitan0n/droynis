package io.github.capitan0n.droynis.platform.root

import io.github.capitan0n.droynis.checks.base.StorageLayout
import io.github.capitan0n.droynis.checks.base.StorageLayout.DataConfig
import io.github.capitan0n.droynis.checks.base.StorageLayout.DataMount
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StorageLayoutReaderTest {
    private val device = "/dev/block/platform/13500000.dwmmc0/by-name/userdata"
    private val mount = "20 1 179:25 / /data rw,nosuid shared:37 - ext4 $device rw"
    private val config = "$device /data ext4 noatime,nosuid wait,check,fileencryption=ice,quota,reservedsize=128M"
    private fun batch(dm: String, data: String = mount, flags: String = config) =
        "$dm\nmounts\n$data\nfstab\n$flags\nend"

    @Test
    fun samsungEmptyListAndDirectData() {
        val commented = "# /dev/block/by-name/system /system ext4 ro wait,verify\n# $config,metadata_encryption=aes"
        val output = batch("empty", flags = "$commented\n$config # metadata_encryption=ignored")
        assertEquals(StorageLayout(0, false, DataMount.DIRECT, DataConfig.FILE_ONLY), parseStorageLayout(output))
    }

    @Test
    fun matchDataByDeviceNumberAcrossMultipleTargets() {
        val maps = "map 253:0\n0-100: linear\n100-200: verity\nmap 253:1\n0-200: default-key"
        val encrypted = "34 1 253:1 / /data rw - f2fs /dev/block/dm-1 rw"
        val result = parseStorageLayout(batch(maps, encrypted, "$config,keydirectory=/metadata/vold"))
        assertEquals(StorageLayout(2, true, DataMount.DEFAULT_KEY, DataConfig.METADATA), result)
        val other = parseStorageLayout(batch(maps, encrypted.replace("253:1", "253:0").replace("dm-1", "dm-0")))
        assertEquals(DataMount.OTHER, other?.data)
        assertEquals(DataMount.DIRECT, parseStorageLayout(batch(maps))?.data)
    }

    @Test
    fun invalidIncompleteAndMissingDevicesAreNeverEmpty() {
        for (dm in listOf("", "denied", "empty\nmap 1:1", "map 1:1", "map 1:1\n0-0: linear",
            "map 1:1\n0-4: linear\nmap 1:1\n0-4: verity", "map 1:1\n0-4: linear\n6-8: linear")) {
            assertNull(dm, parseStorageLayout(batch(dm)))
        }
        assertNull(parseStorageLayout(batch("empty").removeSuffix("end")))
        assertNull(parseStorageLayout(batch("empty", mount.replace(device, "/dev/block/dm-0"))))
        assertEquals(DataMount.UNKNOWN, parseStorageLayout(batch("empty", "unavailable"))?.data)
        assertEquals(DataMount.UNKNOWN, parseStorageLayout(batch("empty", "$mount\n$mount"))?.data)
    }

    @Test
    fun configurationIsIndependentFromObservedMount() {
        for (flags in listOf("", "# $config", "unavailable", "$config\nunavailable", "/dev/block/foo /data ext4 rw wait")) {
            assertEquals(DataConfig.UNKNOWN, parseStorageLayout(batch("empty", flags = flags))?.fstab)
        }
        val result = parseStorageLayout(batch("empty", flags = "$config,metadata_encryption=aes-256-xts"))
        assertEquals(DataConfig.METADATA, result?.fstab)
    }
}
