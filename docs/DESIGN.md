# How Droynis works

Droynis reads Android settings and shows the evidence behind each finding. When a fix is
available, it opens the relevant Settings screen so you can make the change yourself.

## What access allows

| Access | What Droynis can read |
| --- | --- |
| Base | Public Android APIs in the profile where Droynis runs. It requests `QUERY_ALL_PACKAGES` because Android’s default package filtering would hide apps from checks that list them. |
| ADB | Two permissions granted through ADB let Droynis read diagnostic output from services such as Wi-Fi and app-ops. If a parser can’t interpret the relevant output, the result is Unknown. |
| Shizuku | Shizuku starts a service from the Droynis APK as Android’s shell user. The service exposes specific reads, such as a settings lookup, and has no general command interface. |
| Root | Root is off by default. When enabled, Droynis opens one root session per scan and runs predefined commands. It closes the session when the scan ends or a command times out. Where both Shizuku and root can supply a reading, Droynis prefers Shizuku. |

## What a result means

A check can pass only when Droynis reads evidence for it. **Unknown** means the check could
apply, but the available evidence can’t settle it. For example, on Android 17 a normal app can
read the USB debugging setting as off even when it is on. That reading alone can’t earn a pass.

**N/A** means the check didn’t apply or couldn’t run at the available access level. Unknown
and N/A both stay out of the score. Muting a check also excludes it from the score, while
keeping its result visible in reports. See the [check catalog](CHECKS.md) for individual
checks and their failure conditions.

## Apps to review

Each app appears once. Risky configuration groups combinations of permissions and settings.
Suspicious behavior highlights combinations involving concealment, installation, impersonation
or recorded activity. Both groups are review prompts. Neither diagnoses an infection.

Known malware matches is a separate, optional check against a file you select. Use a trusted
local UTF-8 text file up to 2 MiB with one 64-digit hexadecimal SHA-256 per line. Blank lines
and lines starting with `#` are ignored. Invalid entries reject the whole list. Droynis cannot
authenticate the file. A match means the bytes of a base APK match an entry in that file.

The comparison covers readable user-installed base APKs in the current profile, including
trusted apps, excluding Droynis and system apps. It skips split APKs and private app data.
An update or a different build can change a hash. Unreadable APKs are counted separately.
Droynis keeps no file permission or copy of the list. Results remain in memory until cleared,
the next full foreground scan or the end of the session. They never affect the score, automatic
scans or exports. SUSP-5007 remains inactive.

Tap **Trust app** in Apps to review, or expand **Manage app trust** under Checks → Suspicious apps.
The category lists each eligible package once alongside its visible check IDs, even when only
one check flags it. App labels can be identical, so verify the package name. Trust applies
across checks that support it. You can reverse it in **Trusted apps** or from the category.
SUSP-5004 also honors trust in the installer of a package. A manual hash comparison still includes trusted apps.

Trust exceptions store the package name and the current set of signing certificate SHA-256
fingerprints. Android-verified signing history supports rotation for a single signer. Multiple
signers require an exact set match. A legacy name-only exception, unavailable signer or mismatch
leaves the app counted. Review the app before renewing trust from a check.

## Privacy and reports

The APK has no `INTERNET` permission. Scans run on the phone. When you share a report,
**Hide personal details** is on by default and hides values such as IP addresses, Wi-Fi
names and trusted computers. App names, the phone model and the Android version remain
visible so the recipient can interpret the findings.

Local comparison snapshots store the status, severity and keyed hashes of counted package names
for each failed check. The HMAC key is random per installation. Neither keys nor tokens appear in
exports. A new package in a check that already fails counts as a regression even at the same
severity. Older snapshots still compare status and severity. Package comparison starts when both
scans have the new data. Detailed notifications show counts and check titles without app names.

New JSON reports use schema `droynis-report` version 2. Fix instructions previously stored
as `remediation` and `remediationCommand` are available in the app and Markdown report.

| Omitted field | Meaning in version 2 |
| --- | --- |
| Finding `muted` | `false` |
| Finding `declaredSeverity` | Same as `severity` |
| Finding `evidence` | Empty list |
| Evidence `grant`, `note`, `trust` | `null` |
| Evidence `personal` | `false` |

An unreadable evidence value is written as `"value": null`. Manual reviews use `UNKNOWN`
for status and verdict and set `manualReview` to `true`. Saved reports export in their
original format.

## Code layout

- [platform/android](../platform/android) reads Android APIs and implements the Shizuku and root services.
- [checks](../checks) contains the check logic for each tier. Separating that logic from Android
  lets JVM tests supply readings from different devices, including missing or unreadable values.
- [core/model](../core/model) runs the checks and records results and evidence.
  [core/report](../core/report) calculates the score and exports Markdown and JSON.
- [app](../app) contains the UI, Settings links and scheduled scans.

See [CONTRIBUTING.md](../CONTRIBUTING.md) to add a check or report a wrong result.
