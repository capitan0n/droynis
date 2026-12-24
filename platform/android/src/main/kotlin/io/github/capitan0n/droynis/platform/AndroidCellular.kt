package io.github.capitan0n.droynis.platform

import android.annotation.TargetApi
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.UserManager
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import io.github.capitan0n.droynis.checks.base.CellularProbe
import io.github.capitan0n.droynis.checks.base.CellularSecurity
import io.github.capitan0n.droynis.checks.base.SimCard
import io.github.capitan0n.droynis.checks.base.SimTelephony
import io.github.capitan0n.droynis.checks.base.TelephonyDump
import io.github.capitan0n.droynis.core.Reading
import io.github.capitan0n.droynis.core.Source

/**
 * SIMs through public APIs that need no permission, plus [TelephonyReader]'s privileged read through
 * Shizuku or root. Droynis never asks for the phone permission: it reads no number, IMSI or ICCID.
 */
internal class AndroidCellular(context: Context, private val shells: ShellRouter) : CellularProbe {

    private val app = context.applicationContext
    private val lock = Any()

    // The 2G, SIM PIN and network security checks share one successful privileged read per scan; as
    // root it starts a process.
    private var cached: Pair<Long, Reading<TelephonyDump.Result.Parsed>>? = null

    override fun sims(): Reading<List<SimCard>> {
        val source = Source("TelephonyManager.getSimState and SubscriptionManager (no permission)")
        val features = app.packageManager
        if (!features.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)) {
            return Reading.Unsupported("no mobile network hardware", source)
        }
        // Some upgraded OEM phones omit FEATURE_TELEPHONY_SUBSCRIPTION despite having working SIMs.
        // Probe modem/SIM state instead; the feature flag describes an API, not hardware absence.
        val telephony = app.getSystemService(TelephonyManager::class.java)
            ?: return Reading.Unavailable("no TelephonyManager service", source)
        val publicRead = probe<List<SimCard>>(source) {
            val slots = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                telephony.activeModemCount
            } else {
                @Suppress("DEPRECATION")
                telephony.phoneCount
            }
            val states = (0 until slots).associateWith { telephony.getSimState(it) }
            val ready = readySimSlots(states)
                ?: return@probe Reading.Unavailable("SIM slot state is incomplete or not ready", source)
            val sims = if (ready.isEmpty()) {
                emptyList()
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ready.map { slot -> SimCard(slot, try { subscriptionOf(slot) } catch (_: RuntimeException) { null }) }
            } else {
                // Android 8 and 9 don't map slots to subscriptions for apps; the default SIMs are the ones in use.
                defaultSubscriptions().map { SimCard(null, it) }.ifEmpty { listOf(SimCard(null, null)) }
            }
            Reading.Value(sims, source)
        }
        if (publicRead is Reading.Value) return publicRead
        // When an OEM denies a public getter, use the existing read-only privileged SIM inventory.
        // No additional phone permission or identifiers are collected.
        val privileged = privileged()
        return if (privileged is Reading.Value && privileged.value.isNotEmpty()) {
            Reading.Value(privileged.value.map { SimCard(it.slot, it.subId) }, privileged.source)
        } else Reading.Unavailable("SIM inventory could not be determined", publicRead.source)
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private fun subscriptionOf(slot: Int): Int? {
        val id = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            SubscriptionManager.getSubscriptionId(slot)
        } else {
            @Suppress("DEPRECATION")
            app.getSystemService(SubscriptionManager::class.java)?.getSubscriptionIds(slot)?.firstOrNull()
        }
        return id?.takeIf { SubscriptionManager.isValidSubscriptionId(it) }
    }

    private fun defaultSubscriptions(): List<Int> = listOf(
        SubscriptionManager.getDefaultDataSubscriptionId(),
        SubscriptionManager.getDefaultVoiceSubscriptionId(),
        SubscriptionManager.getDefaultSmsSubscriptionId(),
        SubscriptionManager.getDefaultSubscriptionId(),
    ).filter { it >= 0 && it != Int.MAX_VALUE }.distinct()

    override fun twoGDisallowed(): Reading<Boolean> {
        val source = Source("UserManager.hasUserRestriction(DISALLOW_CELLULAR_2G)")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return Reading.Unsupported("needs Android 14", source)
        val users = app.getSystemService(UserManager::class.java) ?: return Reading.Unsupported("no UserManager service", source)
        return probe(source) { Reading.Value(users.hasUserRestriction(UserManager.DISALLOW_CELLULAR_2G), source) }
    }

    override fun privileged(): Reading<List<SimTelephony>> = when (val read = dump()) {
        is Reading.Value -> Reading.Value(read.value.sims, read.source)
        is Reading.Unsupported -> read
        is Reading.Unavailable -> read
    }

    override fun security(): Reading<CellularSecurity> = when (val read = dump()) {
        is Reading.Value -> read.value.security?.let { Reading.Value(it, read.source) }
            ?: Reading.Unavailable("the privileged read printed no network security line", read.source)
        is Reading.Unsupported -> read
        is Reading.Unavailable -> read
    }

    private fun dump(): Reading<TelephonyDump.Result.Parsed> = synchronized(lock) {
        val now = System.nanoTime()
        cached?.let { (at, reading) -> if (now - at < CACHE_NANOS) return reading }
        read().also { if (it is Reading.Value) cached = now to it }
    }

    private fun read(): Reading<TelephonyDump.Result.Parsed> = when (val raw = shells.telephony()) {
        is Reading.Unsupported -> raw
        is Reading.Unavailable -> raw
        is Reading.Value -> when (val parsed = TelephonyDump.parse(raw.value)) {
            is TelephonyDump.Result.Parsed -> Reading.Value(parsed, raw.source)
            is TelephonyDump.Result.Failed -> Reading.Unavailable(parsed.reason, raw.source)
        }
    }

    private companion object {
        const val CACHE_NANOS = 10_000_000_000L
    }
}


/** Classify a complete slot snapshot without requiring the subscription feature flag.
 * A missing, locked or transitional slot is not evidence that the hardware/SIM is absent.
 */
internal fun readySimSlots(states: Map<Int, Int>): List<Int>? {
    // Internal SIM_STATE_LOADED (10) can be returned by OEMs; the public API normally maps it to READY.
    val readyStates = setOf(TelephonyManager.SIM_STATE_READY, 10)
    if (states.isEmpty() || states.values.any { it != TelephonyManager.SIM_STATE_ABSENT && it !in readyStates }) return null
    return states.filterValues { it in readyStates }.keys.sorted()
}
