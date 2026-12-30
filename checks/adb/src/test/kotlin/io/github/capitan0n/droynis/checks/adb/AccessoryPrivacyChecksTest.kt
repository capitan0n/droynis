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
import kotlin.test.assertTrue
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
        assertEquals("Accelerometer, Gyroscope; UID 10110", row.note)
        assertFalse(result.toString().contains("1110110"))
        assertFalse(result.toString().contains("sensitive-example"))
    }

    @Test
    fun `ColorOS status rows are supported and inactive rows do not count`() = runTest {
        val colorOs = motion.replace("3 open event connections", "3 active connections")
            .replace("first flush pending: false", "status: active")
        val clients = MotionSensorDump.parse(colorOs)!!
        assertEquals(setOf("Accelerometer"), clients.first { it.owner == "org.example.motion" }.sensors)
        val inactive = colorOs.replace("Vendor A 0x00000015 | status: active", "Vendor A 0x00000015 | status: inactive")
        assertFalse(MotionSensorDump.parse(inactive)!!.any { "Accelerometer" in it.sensors })
        assertNull(MotionSensorDump.parse(colorOs.replace("status: active", "status: unexpected")))
    }

    @Test
    fun `Samsung Android 11 resolves a zero sensor handle and unnamed sensor types by UID`() = runTest {
        val samsung = """
            Sensor List:
            0000000000) LSM6DSL Accelerometer | STM | ver: 1 | type: android.sensor.accelerometer(1) | perm: n/a | flags: 0x00000000
                    continuous | minRate=5.00Hz | maxRate=100.00Hz | no batching | non-wakeUp |
            0x00000001) LSM6DSL Gyroscope | STM | ver: 1 | type: android.sensor.gyroscope(4) | perm: n/a | flags: 0x00000000
            0x5f617273) Screen Orientation Sensor | Samsung Electronics | ver: 3 | type:                    (27) | perm: n/a | flags: 0x00000002
            0x5f6d7273) Motion Sensor | Samsung Electronics | ver: 1 | type:                    (65559) | perm: n/a | flags: 0x00000002
            Fusion States:
            WakeLock Status: not held
            1 active connections
            Connection Number: 0
                android.view.OrientationEventListener | WakeLockRefCount 0 | uid 10278 | cache size 0 | max cache size 984
                LSM6DSL Accelerometer 0x00000000 | status: active | pending flush events 0
            0 direct connections
            Previous Registrations:
        """.trimIndent()
        val check = MotionSensorListenersCheck(dumpsys("sensorservice", samsung),
            packages(app("org.example.orientation", 10278)))
        val result = check.run(context.copy(sdkInt = 30))
        assertEquals(Status.PASS, result.status)
        assertEquals(0, HardeningIndex.weight(check.spec.severity))
        val row = result.evidence.single { it.packageName != null }
        assertEquals("org.example.orientation", row.packageName)
        assertEquals("Accelerometer; UID 10278", row.note)
        assertEquals(setOf("Accelerometer"), MotionSensorDump.parse(samsung)!!.single().sensors)
        // The numeric type, not the vendor's sensor name, decides classification.
        val unnamed = samsung.replace("android.sensor.accelerometer(1)", "        (1)")
        assertEquals(setOf("Accelerometer"), MotionSensorDump.parse(unnamed)!!.single().sensors)
        val vendorOnly = samsung.replace("LSM6DSL Accelerometer 0x00000000", "Motion Sensor 0x5f6d7273")
        assertEquals(emptyList(), MotionSensorDump.parse(vendorOnly))
        // A zero-valued handle is equivalent in inventory and event or direct rows.
        val bareRegistration = samsung.replace("Accelerometer 0x00000000", "Accelerometer 0000000000")
        assertEquals(setOf("Accelerometer"), MotionSensorDump.parse(bareRegistration)!!.single().sensors)
        assertNull(MotionSensorDump.parse(samsung.replace("0000000000)", "0000000001)")))
        assertNull(MotionSensorDump.parse(samsung.replace("0x00000001)", "0x00000000)")))
        assertNull(MotionSensorDump.parse(samsung.replace("type:                    (27)", "type: unknown")))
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
    fun `ColorOS identifies obfuscated linear acceleration by UID and keeps shared and system clients separate`() = runTest {
        val oppo = """
            Sensor List:
            0x0000000b) Vendor A | OEM | ver: 1 | type: android.sensor.accelerometer(1) | perm: n/a | flags: 0x1
            0x00000065) Linear | OEM | ver: 1 | type: android.sensor.linear_acceleration(10) | perm: n/a | flags: 0x1
            0x00000066) Gravity | OEM | ver: 1 | type: android.sensor.gravity(9) | perm: n/a | flags: 0x1
            Fusion States:
            4 active connections
            Connection Number: 0
              X.Obfuscated | WakeLockRefCount 0 | uid 10296 | pid 14798| cache size 0 | max cache size 0
              Linear 0x00000065 | status: active | pending flush events 0
            Connection Number: 1
              org.example.shared1.LibraryListener | WakeLockRefCount 0 | uid 10108 | pid 4177| cache size 0 | max cache size 0
              Vendor A 0x0000000b | status: active | pending flush events 0
            Connection Number: 2
              com.android.server.power.FaceDownDetector | WakeLockRefCount 0 | uid 1000 | pid 2082| cache size 0 | max cache size 0
              Vendor A 0x0000000b | status: active | pending flush events 0
            Connection Number: 3
              org.example.social | WakeLockRefCount 0 | uid 10300 | pid 121| cache size 0 | max cache size 0
              Gravity 0x00000066 | status: active | pending flush events 0
            0 direct connections
            Previous Registrations:
        """.trimIndent()
        val result = MotionSensorListenersCheck(dumpsys("sensorservice", oppo), packages(
            app("org.example.social", 10296), app("org.example.shared1", 10108), app("org.example.shared2", 10108),
            app("org.example.system", 1000), app("org.example.otherprofile", 110108),
        )).run(context)
        assertEquals(Status.UNKNOWN, result.status)
        val confirmed = result.evidence.single { it.packageName != null }
        assertEquals("org.example.social", confirmed.packageName)
        assertEquals("Linear acceleration; UID 10296", confirmed.note)
        val shared = result.evidence.single { it.label == "Shared UID 10108 — possible apps" }
        assertTrue(shared.value!!.contains("org.example.shared1") && shared.value!!.contains("org.example.shared2"))
        assertEquals(null, shared.packageName)
        assertEquals("1", result.evidence.single { it.label == "System motion registrations" }.value)
        assertEquals("Gravity", result.evidence.single { it.label == "Unidentified UID 10300" }.value)
        assertFalse(result.toString().contains("X.Obfuscated"))
        assertFalse(result.toString().contains("org.example.otherprofile"))
    }

    @Test
    fun `shared UID exact owner still identifies an installed app without guessing`() = runTest {
        val result = MotionSensorListenersCheck(dumpsys("sensorservice", motion), packages(
            app("org.example.motion", 10110), app("org.example.other", 10110),
        )).run(context)
        assertEquals(Status.PASS, result.status)
        assertEquals("org.example.motion", result.evidence.single { it.packageName != null }.packageName)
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

    @Test
    fun `Android 17 timing metadata belongs to the preceding registration only`() {
        val timing = "Session Start: 01:02:03 | Active Duration: 00:01:02 | Suspended Duration: 01:00:00"
        val timed = motion.replace("pending flush events 0", "pending flush events 0\n    $timing")
        val clients = requireNotNull(MotionSensorDump.parse(timed))
        assertEquals(MotionSensorDump.parse(motion), clients)
        assertFalse(clients.any { it.uid == 10112 })
        assertNull(MotionSensorDump.parse(timed.replace("Session Start:", "Unknown:")))
        assertNull(MotionSensorDump.parse(timed.replace(timing, "$timing\n$timing")))
        assertNull(MotionSensorDump.parse(timed.replace("Vendor R 0x00000017", "Vendor R 0x00000888")))
    }

    @Test
    fun `Android 17 counts current links separately from GATT and ignores discovery and history`() = runTest {
        val text = """
            Bluetooth Status:
              State:         ON

            BluetoothAdapterProperties
              ConnectionState: STATE_CONNECTED

            BluetoothRemoteDevices
              Bonded devices: 1
                XX:XX:XX:XX:11:22(Public) => XX:XX:XX:XX:11:22(Public) [ DUAL ] [0x000704] [ACL BR/EDR:Y LE:N]
                  [BR/EDR UUIDs]: private-data
                  [Packages    ]: [private-app]

              Other devices: 1
                XX:XX:XX:XX:22:33(Random) [ LE ] [0x000704]

              Connected devices: 1
            XX:XX:XX:XX:11:22 transport: BR/EDR

            Connection Events:
              old transport: LE
            GATT Client Map:
              Entries: 0
            GATT Server Map:
        """.trimIndent()
        val result = bluetoothCheck(text).run(context)
        assertEquals(Status.PASS, result.status)
        fun value(label: String) = result.evidence.single { it.label == label }.value
        assertEquals("1", value("Paired Bluetooth devices"))
        assertEquals("1", value("Paired devices reporting Wearable class"))
        assertEquals("1", value("Current BR/EDR links"))
        assertEquals("0", value("Current LE links"))
        assertNull(value("Current GATT peers"))
        assertFalse(result.toString().contains("private-"))
        assertFalse(result.toString().contains("11:22"))
        assertNull(BluetoothDevicesDump.parse(text.replace("Bonded devices: 1", "Bonded devices: 2"))?.paired)
        assertNull(BluetoothDevicesDump.parse(text.replace("Connected devices: 1", "Connected devices: 2"))?.links)
        assertTrue(bluetoothCheck("malformed").run(context).evidence.isNotEmpty())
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
