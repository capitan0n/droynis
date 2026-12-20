package io.github.capitan0n.droynis.platform

import android.telephony.TelephonyManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CellularSlotInventoryTest {
    @Test fun loadedSimOnOppoIsNotAnAbsentModem() {
        assertEquals(listOf(0), readySimSlots(mapOf(0 to 10, 1 to TelephonyManager.SIM_STATE_ABSENT)))
        assertEquals(listOf(0), readySimSlots(mapOf(0 to TelephonyManager.SIM_STATE_READY, 1 to TelephonyManager.SIM_STATE_ABSENT)))
    }

    @Test fun onlyExplicitlyAbsentSlotsEstablishNoSim() {
        assertEquals(emptyList<Int>(), readySimSlots(mapOf(0 to TelephonyManager.SIM_STATE_ABSENT)))
        assertNull(readySimSlots(emptyMap()))
        assertNull(readySimSlots(mapOf(0 to TelephonyManager.SIM_STATE_UNKNOWN)))
        assertNull(readySimSlots(mapOf(0 to TelephonyManager.SIM_STATE_PIN_REQUIRED)))
        assertNull(readySimSlots(mapOf(0 to TelephonyManager.SIM_STATE_READY, 1 to TelephonyManager.SIM_STATE_NOT_READY)))
    }
}
