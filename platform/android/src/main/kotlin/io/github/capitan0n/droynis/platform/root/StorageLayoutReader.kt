package io.github.capitan0n.droynis.platform.root

import io.github.capitan0n.droynis.checks.base.StorageLayout
import io.github.capitan0n.droynis.checks.base.StorageLayout.DataConfig
import io.github.capitan0n.droynis.checks.base.StorageLayout.DataMount

/**
 * No table dumps. Query live status only, stripping the target parameters inside the root shell.
 * A subshell isolates failures from the long-lived su session. An empty inventory must be explicit.
 */
internal val STORAGE_LAYOUT_COMMAND = """
    (
      dm=/system/bin/dmctl
      devices=${'$'}("${'$'}dm" list devices 2>/dev/null) || exit 1
      printf '%s\n' "${'$'}devices" | (
        IFS= read -r header && [ "${'$'}header" = "Available Device Mapper Devices:" ] || exit 1
        count=0
        while read -r name sep id rest; do
          count=${'$'}((count+1))
          [ "${'$'}count" -le 64 ] || exit 1
          if [ "${'$'}name" = "<empty>" ] && [ -z "${'$'}sep" ]; then
            echo empty
            continue
          fi
          case "${'$'}name" in ''|-*|*[!A-Za-z0-9._+-]*) exit 1 ;; esac
          [ "${'$'}sep" = : ] && [ -z "${'$'}rest" ] || exit 1
          printf 'map %s\n' "${'$'}id"
          status=${'$'}("${'$'}dm" status "${'$'}name" 2>/dev/null) || exit 1
          [ "${'$'}(printf '%s\n' "${'$'}status" | /system/bin/head -n 1)" = "Targets in the device-mapper table for ${'$'}name:" ] || exit 1
          printf '%s\n' "${'$'}status" | /system/bin/sed '1d;s/,.*//' || exit 1
        done
        [ "${'$'}count" -gt 0 ] || exit 1
      ) || exit 1
      echo mounts
      /system/bin/grep -E '^[0-9]+ [0-9]+ [0-9]+:[0-9]+ [^ ]+ /data ' /proc/self/mountinfo || echo unavailable
      echo fstab
      for f in /vendor/etc/fstab* /odm/etc/fstab* /system/etc/fstab*; do
        [ -f "${'$'}f" ] || continue
        /system/bin/grep -E '^[[:space:]]*[^#[:space:]]+[[:space:]]+/data[[:space:]]' "${'$'}f" 2>/dev/null
        [ "${'$'}?" -le 1 ] || echo unavailable
      done
      echo end
    )
""".trimIndent()

private val mapping = Regex("""map ([0-9]+:[0-9]+)""")
private val target = Regex("""([0-9]+)-([0-9]+): ([a-z0-9_-]+)""")
private val fields = Regex("""\s+""")

/** Join the actual /data mount to a mapper by major:minor. A mapping name alone proves nothing. */
internal fun parseStorageLayout(output: String): StorageLayout? {
    val lines = output.trim().lines().map(String::trim)
    val mounts = lines.indexOf("mounts")
    val fstab = lines.indexOf("fstab")
    if (mounts < 1 || fstab <= mounts || lines.last() != "end") return null
    val devices = mutableMapOf<String, MutableList<String>>()
    if (lines.take(mounts) != listOf("empty")) {
        var current: MutableList<String>? = null
        var next = 0L
        for (line in lines.take(mounts)) {
            val id = mapping.matchEntire(line)?.groupValues?.get(1)
            if (id != null) {
                if (id in devices) return null
                current = mutableListOf()
                devices[id] = current
                next = 0L
            } else {
                val parts = target.matchEntire(line)?.groupValues ?: return null
                val end = parts[2].toLongOrNull() ?: return null
                if (parts[1].toLongOrNull() != next || end <= next) return null
                next = end
                current?.add(parts[3]) ?: return null
            }
        }
        if (devices.isEmpty() || devices.values.any { it.isEmpty() }) return null
    }
    val rows = lines.subList(mounts + 1, fstab)
    val mount = rows.singleOrNull()?.split(fields).orEmpty()
    val separator = mount.indexOf("-")
    val source = if (separator >= 6 && mount.getOrNull(4) == "/data") mount.getOrNull(separator + 2) else null
    val mapped = devices[mount.getOrNull(2)]
    val direct = source?.startsWith("/dev/block/") == true && source.endsWith("/by-name/userdata")
    val data = when {
        source == null || mount[3] != "/" -> DataMount.UNKNOWN
        mapped != null && mapped.all { it == "default-key" } -> DataMount.DEFAULT_KEY
        mapped != null -> DataMount.OTHER
        source.startsWith("/dev/block/dm-") || source.startsWith("/dev/block/mapper/") -> return null
        direct -> DataMount.DIRECT
        else -> DataMount.UNKNOWN
    }
    val config = dataConfig(lines.subList(fstab + 1, lines.lastIndex))
    return StorageLayout(devices.size, devices.values.any { "verity" in it }, data, config)
}

private fun dataConfig(lines: List<String>): DataConfig {
    val entries = lines.map { it.substringBefore('#').trim() }.filter { it.isNotBlank() }.map { it.split(fields) }
    if (entries.isEmpty() || entries.any { it.size < 5 || it[1] != "/data" }) return DataConfig.UNKNOWN
    val flags = entries.map { it[4].split(',') }
    if (flags.any { row -> row.any { it.substringBefore('=') in setOf("metadata_encryption", "keydirectory") } }) {
        return DataConfig.METADATA
    }
    if (entries.any { !it[0].endsWith("/by-name/userdata") }) return DataConfig.UNKNOWN
    return if (flags.all { row -> row.any { it.startsWith("fileencryption=") && it.substringAfter('=').isNotBlank() } }) {
        DataConfig.FILE_ONLY
    } else {
        DataConfig.UNKNOWN
    }
}
