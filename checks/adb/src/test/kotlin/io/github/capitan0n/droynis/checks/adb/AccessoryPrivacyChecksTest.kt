package io.github.capitan0n.droynis.checks.adb

import io.github.capitan0n.droynis.checks.base.InstalledApp
import io.github.capitan0n.droynis.checks.base.PackageInventory
import io.github.capitan0n.droynis.core.Grant
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.ScanContext
import io.github.capitan0n.droynis.core.Source
import io.github.capitan0n.droynis.core.Status
import io.github.capitan0n.droynis.report.HardeningIndex
import java.time.ZonedDateTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

class AccessoryPrivacyChecksTest {
    private val source = Source("test dumpsys", Grant.DUMP)
    private val context = ScanContext(ZonedDateTime.now(), sdkInt = 37, appUid = 10150)

    private fun dumpsys(expected: String, text: String) = object : Dumpsys {
        override fun dump(service: String, vararg args: String): Reading<String> {
            assertEquals(expected, service)
            assertEquals(emptyList(), args.toList())
            return Reading.Value(text, source)
        }
    }

    private fun bluetoothCheck(text: String) = BluetoothDevicesCheck(dumpsys("bluetooth_manager", text)) {
        Reading.Unavailable("Nearby devices access was not granted", source)
    }

    private fun app(name: String, uid: Int) = InstalledApp(name, false, false, null, 36, uid = uid)

    private fun packages(vararg apps: InstalledApp) = object : PackageInventory {
        override fun installedApps() = Reading.Value(apps.toList(), source)
        override fun label(packageName: String) = packageName
    }

    @Test
    fun `motion registrations bind to sensor handles and include active direct channels only`() = runTest {
        val check = MotionSensorListenersCheck(
            dumpsys("sensorservice", motion),
            packages(app("org.example.motion", 10110), app("org.example.otherprofile", 1110110)),
        )
        val result = check.run(context)
        assertEquals(0, HardeningIndex.weight(check.spec.severity))
        assertEquals(setOf(Grant.DUMP), check.spec.requires)
        assertEquals(Status.PASS, result.status)
        val row = result.evidence.single { it.packageName != null }
        assertEquals("org.example.motion", row.packageName)
        assertEquals("Accelerometer, Gyroscope", row.note)
        assertFalse(result.toString().contains("1110110"))
        assertFalse(result.toString().contains("sensitive-example"))
    }

    @Test
    fun `truncated registrations and ambiguous shared UIDs produce unknown`() = runTest {
        val truncated = motion.substringBefore("Previous Registrations:")
        assertNull(MotionSensorDump.parse(truncated))
        assertNull(MotionSensorDump.parse(motion.replace("3 open event connections", "4 open event connections")))
        assertNull(MotionSensorDump.parse(motion.replace("0x00000015 | first", "0x000000ff | first")))
        val check = MotionSensorListenersCheck(
            dumpsys("sensorservice", motion),
            packages(app("org.example.shared1", 10110), app("org.example.shared2", 10110)),
        )
        assertEquals(Status.UNKNOWN, check.run(context).status)
        assertEquals(emptyList(), MotionSensorDump.parse("No Sensors on the device\ndevInitCheck : 0"))
    }

    @Test
    fun `wearable classification and live GATT counts expose neither names nor addresses`() = runTest {
        val check = bluetoothCheck(bluetooth)
        val result = check.run(context)
        assertEquals(0, HardeningIndex.weight(check.spec.severity))
        assertEquals(Status.PASS, result.status)
        assertEquals("2", result.evidence.single { it.label == "Paired Bluetooth devices" }.value)
        assertEquals("2", result.evidence.single { it.label == "Paired LE or dual-mode devices" }.value)
        assertEquals("1", result.evidence.single { it.label == "Paired devices reporting Wearable class" }.value)
        assertEquals("1", result.evidence.single { it.label == "Current GATT peers" }.value)
        assertFalse(result.toString().contains("private-watch"))
        assertFalse(result.toString().contains("00:11:22:33:44:55"))
    }

    @Test
    fun `absent GATT lists and saved pairing history never imply zero current peers`() = runTest {
        val current = bluetooth.substringBefore("GATT Client Map") + "GATT Client Map\n  Entries: 0\nGATT Server Map\n"
        val result = bluetoothCheck(current).run(context)
        assertNull(result.evidence.single { it.label == "Current GATT peers" }.value)
        assertEquals(Status.UNKNOWN, bluetoothCheck("Some other section\nBonded devices:\n00:11:22:33:44:55 [ LE ] old-device").run(context).status)
        val off = BluetoothDevicesDump.parse("Bluetooth Status\n  enabled: false\n  state: OFF\n\n")
        assertEquals(0, off?.gattPeers)
        assertNull(off?.paired)
        val timedOut = bluetooth + "*** SERVICE 'bluetooth_manager' DUMP TIMEOUT (2000ms) EXPIRED ***"
        assertNull(BluetoothDevicesDump.parse(timedOut))
    }

    @Test
    fun `Android GATT API supplies live peers when diagnostics hide them`() = runTest {
        val apiSource = Source("BluetoothManager.getConnectedDevices(GATT)")
        val snapshot = bluetooth.substringBefore("GATT Client Map") + "GATT Client Map\n  Entries: 0\nGATT Server Map\n"
        val check = BluetoothDevicesCheck(dumpsys("bluetooth_manager", snapshot)) { Reading.Value(2, apiSource) }
        val outcome = check.run(context)
        val peers = outcome.evidence.single { it.label == "Current GATT peers" }
        assertEquals("2", peers.value)
        assertEquals(apiSource, peers.source)
        assertEquals("2", outcome.evidence.single { it.label == "Paired Bluetooth devices" }.value)
    }

    private val motion = """
        Captured at: 13:15:40.032
        Sensor List:
        0x00000015) Vendor A | OEM | ver: 1 | type: android.sensor.accelerometer(1) | perm: n/a | flags: 0x1
        0x00000016) Vendor G | OEM | ver: 1 | type: android.sensor.gyroscope(4) | perm: n/a | flags: 0x1
        0x00000017) Vendor R | OEM | ver: 1 | type: android.sensor.rotation_vector(11) | perm: n/a | flags: 0x1
        Fusion States:
        Recent Sensor events:
        sensitive-example
        3 open event connections
        Connection Number: 0
          Operating Mode: NORMAL
          org.example.motion | WakeLockRefCount 0 | uid 10110 | cache size 0 | max cache size 0 | has sensor access: true
          Vendor A 0x00000015 | first flush pending: false | pending flush events 0
        Connection Number: 1
          org.example.otherprofile | WakeLockRefCount 0 | uid 1110110 | cache size 0 | max cache size 0 | has sensor access: true
          Vendor R 0x00000017 | first flush pending: false | pending flush events 0
        Connection Number: 2
          org.example.blocked | WakeLockRefCount 0 | uid 10112 | cache size 0 | max cache size 0 | has sensor access: false
          Vendor R 0x00000017 | first flush pending: false | pending flush events 0
        1 open direct connections
        Direct connection 0:
          org.example.motion | HAL channel handle 2 | uid 10110 | pid 402
          Activated sensor count: 1
            Vendor G 0x00000016 | rate 2
          Backup sensor (opened but UID idle) count: 1
            Vendor R 0x00000017 | rate 2
        Previous Registrations:
          org.example.previous
    """.trimIndent()

    private val bluetooth = """
        Bluetooth Status
          enabled: true
          state: ON

        AdapterProperties
          ConnectionState: STATE_CONNECTED
          Bonded devices:
            XX:XX:XX:XX:11:22 [ DUAL ][ 0x000704 ] private-watch
            XX:XX:XX:XX:33:44 [  LE  ][ 0x000000 ] private-tag

        GATT Client Map
          Entries: 2
          Application ID : 1
          UUID : 00001111-0000-0000-0000-000000000001
          Connections: 1
            12-14 08:00:00 - 240ms : 00:11:22:33:44:55 (4)
          Application ID : 2
          UUID : 00002222-0000-0000-0000-000000000002
          Connections: 1
            12-14 08:00:00 - 60ms : 00:11:22:33:44:55 (8)
        GATT Server Map
          Entries: 0
    """.trimIndent() + "\n"
}
