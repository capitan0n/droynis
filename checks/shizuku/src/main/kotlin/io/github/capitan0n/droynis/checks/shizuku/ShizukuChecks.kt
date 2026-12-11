package io.github.capitan0n.droynis.checks.shizuku

import io.github.capitan0n.droynis.core.Check

/**
 * Registry of Shizuku-tier checks, in display order. They run only while Droynis' Shizuku shell is
 * connected; until then they show as N/A.
 */
fun shizukuChecks(probes: ShizukuProbes): List<Check> = listOf(
    // Device integrity
    SelinuxCheck(probes.shell),
    BootPropertiesCheck(probes.shell, probes.properties, probes.attestation),
    // Access control
    SimPinCheck(probes.cellular),
    LockScreenControlsCheck(probes.settings),
    // App security
    CredentialProvidersCheck(probes.settings, probes.packages),
    CompanionAssociationsCheck(probes::companionPackages, probes.packages),
    // Privacy
    ClipboardAlertsCheck(probes.settings),
    // Network
    AlwaysOnVpnCheck(probes.settings, probes.packages),
    CellularEncryptionCheck(probes.cellular),
    CellularAlertsCheck(probes.cellular),
)
