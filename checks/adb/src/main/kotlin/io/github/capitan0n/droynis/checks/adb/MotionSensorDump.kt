package io.github.capitan0n.droynis.checks.adb

/** The AOSP sensorservice text dump reports handles in its inventory and per-client registrations. */
internal object MotionSensorDump {
    data class Client(val uid: Int, val owner: String, val sensors: Set<String>)

    // Older vendor dumps use printf's zero-padded alternate hex form without the
    // 0x prefix for handle zero. Some Samsung sensor types have no textual name.
    private const val HANDLE = """(?:0[xX][0-9a-fA-F]+|0+)"""
    private val numericInventoryRow = Regex("""^[0-9]+\)""")
    private val sensor = Regex("""($HANDLE)\).*\|\s*type:\s*(?:[\w.]+\s*)?\((\d+)\).*""")
    private val eventHeader = Regex("""(\d+) (?:open event|active) connections""")
    private val directHeader = Regex("""(\d+) (?:open )?direct connections""")
    private val eventConnection = Regex("""Connection Number: (\d+)""")
    private val directConnection = Regex("""Direct connection (\d+):""")
    private val eventOwner = Regex("""(.+) \| WakeLockRefCount \d+ \| uid (\d+) \| .+""")
    private val directOwner = Regex("""(.+) \| HAL channel handle -?\d+ \| uid (\d+) \| pid \d+""")
    private val eventSensor = Regex(""".+ ($HANDLE) \| (?:first flush pending: (?:true|false)|status: (active|inactive|disabled)) \| pending flush events \d+""")
    // Android 17 adds one timing line immediately after a sensor registration.
    private const val CLOCK = """[0-9]+:[0-9]{2}:[0-9]{2}"""
    private val timing = Regex("""Session Start: $CLOCK \| Active Duration: $CLOCK \| Suspended Duration: $CLOCK""")
    private val directSensor = Regex(""".+ ($HANDLE) \| rate \d+""")
    private val activated = Regex("""Activated sensor count: (\d+)""")
    private val types = mapOf(
        1 to "Accelerometer",
        4 to "Gyroscope",
        9 to "Gravity",
        10 to "Linear acceleration",
        11 to "Rotation vector",
        15 to "Game rotation vector",
        16 to "Uncalibrated gyroscope",
        20 to "Geomagnetic rotation vector",
        35 to "Uncalibrated accelerometer",
    )

    sealed interface Result {
        data class Parsed(val clients: List<Client>) : Result
        data class Failed(val reason: String) : Result
    }

    fun parse(text: String): List<Client>? = (parseDetailed(text) as? Result.Parsed)?.clients

    fun parseDetailed(text: String): Result {
        val lines = text.lineSequence().map(String::trim).toList()
        if (lines.any { "DUMP TIMEOUT" in it }) return Result.Failed("sensor service dump timed out")
        if (lines.firstOrNull { it.isNotEmpty() } == "No Sensors on the device") return Result.Parsed(emptyList())
        val listStart = lines.indexOf("Sensor List:")
        val listEnd = lines.indexOf("Fusion States:")
        val history = lines.indexOf("Previous Registrations:")
        if (listStart < 0 || listEnd <= listStart || history <= listEnd) return Result.Failed("missing inventory or registration section boundaries")
        val inventory = mutableMapOf<UInt, Int>()
        for (line in lines.subList(listStart + 1, listEnd)) {
            if (!line.startsWith("0x", ignoreCase = true) && !numericInventoryRow.containsMatchIn(line)) continue
            val row = sensor.matchEntire(line) ?: return Result.Failed("unrecognized sensor inventory row")
            val handle = row.groupValues[1].handle() ?: return Result.Failed("invalid sensor inventory handle")
            val type = row.groupValues[2].toIntOrNull() ?: return Result.Failed("invalid sensor inventory type")
            if (inventory.put(handle, type) != null) return Result.Failed("duplicate sensor inventory handle")
        }
        if (inventory.isEmpty()) return Result.Failed("sensor inventory is empty")
        val snapshot = lines.subList(listEnd + 1, history)
        val event = snapshot.indexOfFirst(eventHeader::matches)
        val direct = snapshot.indexOfFirst(directHeader::matches)
        if (event < 0 || direct <= event) return Result.Failed("missing event or direct connection section")
        val eventBlocks = blocks(snapshot.subList(event, direct), eventHeader, eventConnection) ?: return Result.Failed("event connection count or numbering mismatch")
        val directBlocks = blocks(snapshot.subList(direct, snapshot.size), directHeader, directConnection) ?: return Result.Failed("direct connection count or numbering mismatch")

        return Result.Parsed(buildList {
            for (block in eventBlocks) {
                val ownerIndex = block.indexOfFirst(eventOwner::matches)
                if (ownerIndex == -1) return Result.Failed("unrecognized event connection owner")
                val owner = eventOwner.matchEntire(block[ownerIndex]) ?: return Result.Failed("unrecognized event connection owner")
                val uid = owner.groupValues[2].toIntOrNull() ?: return Result.Failed("invalid connection UID")
                val rows = block.drop(ownerIndex + 1).filter { it.isNotEmpty() && !it.startsWith("events recvd:") }
                val sensors = names(rows, eventSensor, inventory, activeOnly = true) ?: return Result.Failed("unrecognized event registration row or sensor handle")
                if (sensors.isNotEmpty() && !owner.value.endsWith("has sensor access: false")) {
                    add(Client(uid, owner.groupValues[1], sensors))
                }
            }
            for (block in directBlocks) {
                val owner = block.firstNotNullOfOrNull(directOwner::matchEntire) ?: return Result.Failed("unrecognized direct connection owner")
                val uid = owner.groupValues[2].toIntOrNull() ?: return Result.Failed("invalid connection UID")
                val active = block.indexOfFirst(activated::matches)
                if (active == -1) return Result.Failed("missing active direct sensor count")
                val count = activated.matchEntire(block[active])?.groupValues?.get(1)?.toIntOrNull() ?: return Result.Failed("invalid active direct sensor count")
                val rows = block.drop(active + 1).takeWhile { !it.startsWith("Backup sensor") && it.isNotEmpty() }
                if (rows.size != count) return Result.Failed("direct sensor count mismatch")
                val sensors = names(rows, directSensor, inventory) ?: return Result.Failed("unrecognized direct registration row or sensor handle")
                if (sensors.isNotEmpty()) add(Client(uid, owner.groupValues[1], sensors))
            }
        })
    }

    private fun blocks(lines: List<String>, header: Regex, connection: Regex): List<List<String>>? {
        val count = header.matchEntire(lines.first())?.groupValues?.get(1)?.toIntOrNull() ?: return null
        val starts = lines.indices.filter { connection.matches(lines[it]) }
        if (starts.size != count) return null
        return starts.mapIndexed { index, start ->
            if (connection.matchEntire(lines[start])?.groupValues?.get(1)?.toIntOrNull() != index) return null
            lines.subList(start + 1, starts.getOrElse(index + 1) { lines.size })
        }
    }

    private fun names(rows: List<String>, sensorLine: Regex, inventory: Map<UInt, Int>, activeOnly: Boolean = false): Set<String>? = buildSet {
        var afterEvent = false
        for (line in rows) {
            if (afterEvent && timing.matches(line)) {
                afterEvent = false
                continue
            }
            afterEvent = activeOnly
            val match = sensorLine.matchEntire(line) ?: return null
            val handle = match.groupValues[1].handle() ?: return null
            val type = inventory[handle] ?: return null
            if (activeOnly && match.groupValues[2] in setOf("inactive", "disabled")) continue
            types[type]?.let(::add)
        }
    }

    private fun String.handle(): UInt? = when {
        startsWith("0x", ignoreCase = true) -> substring(2).toUIntOrNull(16)
        isNotEmpty() && all { it == '0' } -> 0u
        else -> null
    }
}
