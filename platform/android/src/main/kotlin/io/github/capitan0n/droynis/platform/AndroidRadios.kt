package io.github.capitan0n.droynis.platform

import android.Manifest
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.nfc.NfcAdapter
import android.os.Build
import android.provider.Settings
import io.github.capitan0n.droynis.checks.base.RadioProbe
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source

/** NfcAdapter.isEnabled(), isSecureNfcEnabled() and LocationManager.isLocationEnabled() need no permission. */
internal class AndroidRadios(private val context: Context) : RadioProbe {

    /** Only enabled through App info. A scan never requests Nearby devices. */
    fun connectedGattPeers(): Reading<Int> {
        val source = Source("BluetoothManager.getConnectedDevices(GATT)")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return Reading.Unsupported("optional Nearby devices access starts on Android 12", source)
        }
        if (context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
            return Reading.Unavailable("Nearby devices access was not granted", source)
        }
        return probe(source) {
            val manager = context.getSystemService(BluetoothManager::class.java)
                ?: return@probe Reading.Unsupported("no Bluetooth manager", source)
            if (manager.adapter?.isEnabled != true) {
                return@probe Reading.Unavailable("Bluetooth was not fully on", source)
            }
            Reading.Value(manager.getConnectedDevices(BluetoothProfile.GATT).toSet().size, source)
        }
    }

    override fun nfcEnabled(): Reading<Boolean> {
        val source = Source("NfcAdapter.isEnabled()")
        return probe(source) {
            val adapter = NfcAdapter.getDefaultAdapter(context)
                ?: return@probe Reading.Unsupported("this device has no NFC hardware", source)
            Reading.Value(adapter.isEnabled, source)
        }
    }

    override fun secureNfcEnabled(): Reading<Boolean> {
        val source = Source("NfcAdapter.isSecureNfcEnabled()")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return Reading.Unsupported("needs Android 10", source)
        return probe(source) {
            val adapter = NfcAdapter.getDefaultAdapter(context)
                ?: return@probe Reading.Unsupported("this device has no NFC hardware", source)
            if (!adapter.isSecureNfcSupported) {
                return@probe Reading.Unsupported("this phone has no option to require an unlock for NFC", source)
            }
            Reading.Value(adapter.isSecureNfcEnabled, source)
        }
    }

    override fun locationEnabled(): Reading<Boolean> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return legacyLocationMode()
        val source = Source("LocationManager.isLocationEnabled()")
        val manager = context.getSystemService(LocationManager::class.java)
            ?: return Reading.Unsupported("no LocationManager service", source)
        return probe(source) { Reading.Value(manager.isLocationEnabled, source) }
    }

    /** Android 8: the switch is the LOCATION_MODE setting, deprecated (but still kept) since Android 9. */
    @Suppress("DEPRECATION")
    private fun legacyLocationMode(): Reading<Boolean> {
        val source = Source("Settings.Secure \"${Settings.Secure.LOCATION_MODE}\"")
        return probe(source) {
            val mode = Settings.Secure.getInt(context.contentResolver, Settings.Secure.LOCATION_MODE)
            Reading.Value(mode != Settings.Secure.LOCATION_MODE_OFF, source)
        }
    }
}
