package io.github.capitan0n.droynis.platform.shizuku;

import android.os.ParcelFileDescriptor;

/**
 * Droynis' read-only shell, which Shizuku runs as the shell user (or root). Each method runs one
 * fixed command with checked arguments; there is deliberately no way to run anything else.
 */
interface IShellService {
    /** Reserved by Shizuku, which calls it to stop the service: transaction 16777115. */
    void destroy() = 16777114;

    /** `settings --user <userId> get <table> <key>`; null when the key is unset. */
    String readSetting(String table, String key, int userId) = 1;

    /** `getenforce`: Enforcing, Permissive or Disabled. */
    String selinuxMode() = 2;

    /**
     * `dumpsys <service>` as a stream: its output can be larger than one binder call carries.
     * [service] names one of a fixed list of commands, such as "appops" or "activity services".
     */
    ParcelFileDescriptor dumpsys(String service) = 3;

    /** The SIM lock and allowed network types of each active SIM, in TelephonyDump's format. */
    String telephony() = 4;

    /** The kernel command line (`/proc/cmdline`): the boot parameters the bootloader passed. */
    String kernelCmdline() = 5;

    /**
     * How often each app brought a screen to the front since [sinceMillis] (epoch milliseconds), in
     * UsageDump's format: one line per app, never the events themselves.
     */
    String usage(long sinceMillis) = 6;

    /** USB functions saved for screen unlock, independent of the current connection. */
    String usbDefault() = 7;

    /** Companion associations for the requested Android user. */
    String companionList(int userId) = 8;

    /** Reads sys.oem_unlock_allowed or the user switch through the OEM lock service. */
    String oemUnlockSwitch() = 9;

    /** Read-only saved Wi-Fi network table; no arguments or configuration changes. */
    String wifiList() = 10;

    /** Selected system hardening properties. No caller-supplied arguments. */
    String hardeningProperties() = 11;
}
