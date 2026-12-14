package io.github.capitan0n.droynis.checks.adb

/** The AOSP sensorservice text dump reports handles in its inventory and per-client registrations. */
internal object MotionSensorDump {
    data class Client(val uid: Int, val owner: String, val sensors: Set<String>)

    private val sensor = Regex("""(0x[0-9a-fA-F]+)\).*\|\s*type:\s*[\w.]+\((\d+)\).*""")
    private val eventHeader = Regex("""(\d+) (?:open event|active) connections""")
    private val directHeader = Regex("""(\d+) (?:open )?direct connections""")
    private val eventConnection = Regex("""Connection Number: (\d+)""")
    private val directConnection = Regex("""Direct connection (\d+):""")
    private val eventOwner = Regex("""(.+) \| WakeLockRefCount \d+ \| uid (\d+) \| .+""")
    private val directOwner = Regex("""(.+) \| HAL channel handle -?\d+ \| uid (\d+) \| pid \d+""")
    private val eventSensor = Regex(""".+ (0x[0-9a-fA-F]+) \| first flush pending: (?:true|false) \| pending flush events \d+""")
    private val directSensor = Regex(""".+ (0x[0-9a-fA-F]+) \| rate \d+""")
    private val activated = Regex("""Activated sensor count: (\d+)""")
    private val types = mapOf(
        1 to "Accelerometer",
        4 to "Gyroscope",
        11 to "Rotation vector",
        15 to "Game rotation vector",
        16 to "Uncalibrated gyroscope",
        20 to "Geomagnetic rotation vector",
        35 to "Uncalibrated accelerometer",
    )

    fun parse(text: String): List<Client>? {
        val lines = text.lineSequence().map(String::trim).toList()
        if (lines.any { "DUMP TIMEOUT" in it }) return null
        if (lines.firstOrNull { it.isNotEmpty() } == "No Sensors on the device") return emptyList()
        val listStart = lines.indexOf("Sensor List:")
        val listEnd = lines.indexOf("Fusion States:")
        val history = lines.indexOf("Previous Registrations:")
        if (listStart < 0 || listEnd <= listStart || history <= listEnd) return null
        val inventory = mutableMapOf<UInt, Int>()
        for (line in lines.subList(listStart + 1, listEnd)) {
            if (!line.startsWith("0x")) continue
            val row = sensor.matchEntire(line) ?: return null
            val handle = row.groupValues[1].handle() ?: return null
            val type = row.groupValues[2].toIntOrNull() ?: return null
            if (inventory.put(handle, type) != null) return null
        }
        if (inventory.isEmpty()) return null
        val snapshot = lines.subList(listEnd + 1, history)
        val event = snapshot.indexOfFirst(eventHeader::matches)
        val direct = snapshot.indexOfFirst(directHeader::matches)
        if (event < 0 || direct <= event) return null
        val eventBlocks = blocks(snapshot.subList(event, direct), eventHeader, eventConnection) ?: return null
        val directBlocks = blocks(snapshot.subList(direct, snapshot.size), directHeader, directConnection) ?: return null

        return buildList {
            for (block in eventBlocks) {
                val ownerIndex = block.indexOfFirst(eventOwner::matches)
                if (ownerIndex == -1) return null
                val owner = eventOwner.matchEntire(block[ownerIndex]) ?: return null
                val uid = owner.groupValues[2].toIntOrNull() ?: return null
                val rows = block.drop(ownerIndex + 1).filter { it.isNotEmpty() && !it.startsWith("events recvd:") }
                val sensors = names(rows, eventSensor, inventory) ?: return null
                if (sensors.isNotEmpty() && !owner.value.endsWith("has sensor access: false")) {
                    add(Client(uid, owner.groupValues[1], sensors))
                }
            }
            for (block in directBlocks) {
                val owner = block.firstNotNullOfOrNull(directOwner::matchEntire) ?: return null
                val uid = owner.groupValues[2].toIntOrNull() ?: return null
                val active = block.indexOfFirst(activated::matches)
                if (active == -1) return null
                val count = activated.matchEntire(block[active])?.groupValues?.get(1)?.toIntOrNull() ?: return null
                val rows = block.drop(active + 1).takeWhile { !it.startsWith("Backup sensor") && it.isNotEmpty() }
                if (rows.size != count) return null
                val sensors = names(rows, directSensor, inventory) ?: return null
                if (sensors.isNotEmpty()) add(Client(uid, owner.groupValues[1], sensors))
            }
        }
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

    private fun names(rows: List<String>, sensorLine: Regex, inventory: Map<UInt, Int>): Set<String>? = buildSet {
        for (line in rows) {
            val handle = sensorLine.matchEntire(line)?.groupValues?.get(1)?.handle() ?: return null
            val type = inventory[handle] ?: return null
            types[type]?.let(::add)
        }
    }

    private fun String.handle(): UInt? = removePrefix("0x").toUIntOrNull(16)
}
