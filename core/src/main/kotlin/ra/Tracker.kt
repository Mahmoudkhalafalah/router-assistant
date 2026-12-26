package ra

import ra.router.Device
import ra.router.mac
import ra.router.privateMac
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId

/**
 * Turns the router's answers into history: who was online and when, and how much each device used.
 * Routers give running totals that start again after a restart, so only the differences are kept.
 */
class Tracker(private val p: Platform, private val zone: () -> ZoneId = { ZoneId.systemDefault() }) {
    private val vendors: Map<String, String> by lazy {
        val m = HashMap<String, String>(80000)
        p.vendors()?.lineSequence()?.forEach { l -> val i = l.lastIndexOf('|'); if (i > 0) { val n = l.substring(0, i); var k = i + 1; while (k + 6 <= l.length) { m[l.substring(k, k + 6)] = n; k += 6 } } }
        m
    }
    fun vendor(mac: String): String? = if (privateMac(mac)) null else vendors[mac.replace(":", "").take(6)]

    private fun load(k: String): MutableMap<String, Any?> = p.read(k)?.let { try { LinkedHashMap(Json.obj(it)) } catch (e: JsonException) { null } } ?: LinkedHashMap()
    private fun save(k: String, v: Any?) = p.write(k, Json.str(v))

    fun day(t: Long): LocalDate = Instant.ofEpochMilli(t).atZone(zone()).toLocalDate()
    fun hour(t: Long): Int = Instant.ofEpochMilli(t).atZone(zone()).hour
    private fun start(d: LocalDate): Long = d.atStartOfDay(zone()).toInstant().toEpochMilli()

    fun known(): Map<String, Obj> = load("devices").mapValues { @Suppress("UNCHECKED_CAST") (it.value as Obj) }
    fun edit(mac: String, change: Map<String, Any?>) { val all = load("devices"); @Suppress("UNCHECKED_CAST") val d = LinkedHashMap(all[mac] as? Obj ?: emptyMap()); d.putAll(change); all[mac] = d; save("devices", all) }
    fun forget(mac: String) { val all = load("devices"); all.remove(mac); save("devices", all); val h = load("presence"); h.remove(mac); save("presence", h) }

    /** Returns the devices never seen before. The first list ever only fills the memory, or everything would be new. */
    @Synchronized fun devices(list: List<Device>, now: Long, gapMs: Long): List<Device> {
        val all = load("devices"); val first = all.isEmpty(); val presence = load("presence"); val fresh = ArrayList<Device>()
        for (d in list) {
            @Suppress("UNCHECKED_CAST") val old = all[d.mac] as? Obj
            if (old == null && !d.online && !first) continue // an old entry in the router's memory is not a new visitor
            val m = LinkedHashMap(old ?: mapOf("first" to now, "new" to !first))
            if (old == null && !first) fresh += d
            d.name?.let { m["host"] = it }; d.ip?.let { m["ip"] = it }; d.wired?.let { m["wired"] = it }; d.band?.let { m["band"] = it }
            if (d.online) {
                m["last"] = now
                @Suppress("UNCHECKED_CAST") val s = ArrayList((presence[d.mac] as? List<List<Number>>) ?: emptyList())
                val open = s.lastOrNull()
                // The router may know that the device has been here longer than the app has been looking.
                val since = d.connectedSec?.let { now - it * 1000 }
                if (open != null && (now - open[1].toLong() <= gapMs || since != null && since <= open[1].toLong() + 60_000)) s[s.size - 1] = listOf(open[0], now)
                else s += listOf(maxOf(since ?: now, open?.get(1)?.toLong() ?: 0L), now)
                while (s.size > 400 || s.isNotEmpty() && s[0][1].toLong() < now - 60L * 86400_000) s.removeAt(0)
                presence[d.mac] = s
            }
            all[d.mac] = m
        }
        save("devices", all); save("presence", presence)
        return fresh
    }

    fun sessions(mac: String, from: Long): List<Pair<Long, Long>> = load("presence").let { @Suppress("UNCHECKED_CAST") (it[mac] as? List<List<Number>>) ?: emptyList() }.map { it[0].toLong() to it[1].toLong() }.filter { it.second >= from }
    fun minutes(mac: String, d: LocalDate, now: Long): Int { val a = start(d); val b = minOf(start(d.plusDays(1)), now); return (sessions(mac, a).sumOf { maxOf(0L, minOf(it.second, b) - maxOf(it.first, a)) } / 60000).toInt() }

    /**
     * How much was added since the last look. A counter that went down has started again, unless it
     * was near 4.3 GB, where 32-bit counters begin again from zero, and the connection never dropped.
     */
    fun delta(last: Long, lastSec: Long?, now: Long, nowSec: Long?, elapsedMs: Long): Long {
        val d = when {
            now >= last -> now - last
            last in 3_000_000_000L..WRAP && nowSec != null && lastSec != null && nowSec >= lastSec + elapsedMs / 2000 -> now + WRAP - last
            else -> now
        }
        return if (d > elapsedMs / 1000.0 * 312_500_000 + 1_000_000_000) 0 else d // more than 2.5 Gbit/s can't be real
    }

    /** [rows] are name to down, up, total and connected seconds. "wan" is the whole line. */
    @Synchronized fun usage(rows: List<Triple<String, List<Long?>, Long?>>, now: Long) {
        if (rows.isEmpty()) return
        val counters = load("counters"); val days = load("usage")
        for ((key, v, sec) in rows) {
            if (v.all { it == null }) continue
            @Suppress("UNCHECKED_CAST") val old = counters[key] as? Obj
            counters[key] = mapOf("v" to v, "sec" to sec, "at" to now)
            if (old == null) continue // counting starts at the first look
            val at = old.l("at") ?: continue; val ms = now - at; if (ms <= 0) continue
            val was = old.a("v") ?: continue
            fun diff(i: Int): Long? { val a = (was.getOrNull(i) as? Number)?.toLong(); val b = v.getOrNull(i); return if (a == null || b == null) null else delta(a, old.l("sec"), b, sec, ms) }
            val down = diff(0); val up = diff(1); val total = if (down != null || up != null) (down ?: 0) + (up ?: 0) else diff(2) ?: continue
            if (total <= 0) continue
            // Over a longer pause the amount is spread evenly, because nothing says when it was used.
            var t = at
            while (t < now) {
                val next = minOf(now, Instant.ofEpochMilli(t).atZone(zone()).withMinute(0).withSecond(0).withNano(0).plusHours(1).toInstant().toEpochMilli())
                val part = (next - t).toDouble() / ms
                add(days, day(t).toString(), key, hour(t), (down ?: 0) * part, (up ?: 0) * part, total * part)
                t = next
            }
        }
        val oldest = day(now).minusDays(120).toString(); days.keys.filter { it < oldest }.forEach { days.remove(it) }
        save("counters", counters); save("usage", days)
    }

    @Suppress("UNCHECKED_CAST")
    private fun add(days: MutableMap<String, Any?>, day: String, key: String, hour: Int, down: Double, up: Double, total: Double) {
        val d = LinkedHashMap(days[day] as? Obj ?: emptyMap()); val r = (d[key] as? List<Number>)?.map { it.toDouble() } ?: listOf(0.0, 0.0, 0.0)
        d[key] = listOf(Math.round(r[0] + down), Math.round(r[1] + up), Math.round(r[2] + total))
        val hk = if (key == "wan") "hoursWan" else "hours"
        val h = ((d[hk] as? List<Number>)?.map { it.toLong() } ?: List(24) { 0L }).toMutableList(); h[hour] = h[hour] + Math.round(total); d[hk] = h
        days[day] = d
    }

    @Suppress("UNCHECKED_CAST")
    fun used(key: String, d: LocalDate): LongArray = ((load("usage")[d.toString()] as? Obj)?.get(key) as? List<Number>)?.map { it.toLong() }?.toLongArray() ?: longArrayOf(0, 0, 0)

    @Suppress("UNCHECKED_CAST")
    fun summary(from: LocalDate, to: LocalDate): Obj {
        val all = load("usage"); val per = HashMap<String, LongArray>(); val days = ArrayList<Obj>()
        var d = from
        while (!d.isAfter(to)) {
            val x = all[d.toString()] as? Obj; var sum = 0L; var wan: Long? = null
            x?.forEach { (k, v) -> if (!k.startsWith("hours")) { val n = (v as List<Number>).map { it.toLong() }; if (k == "wan") wan = n[2] else { sum += n[2]; val t = per.getOrPut(k) { LongArray(3) }; for (i in 0..2) t[i] += n[i] } } }
            days += mapOf("day" to d.toString(), "devices" to sum, "wan" to wan, "seen" to (x != null))
            d = d.plusDays(1)
        }
        val today = all[to.toString()] as? Obj
        return mapOf("days" to days, "devices" to per.entries.sortedByDescending { it.value[2] }.map { mapOf("mac" to it.key, "down" to it.value[0], "up" to it.value[1], "total" to it.value[2]) },
            "hours" to (today?.get("hoursWan") ?: today?.get("hours")), "since" to all.keys.minOrNull())
    }

    fun list(key: String): List<Obj> = (p.read(key)?.let { try { Json.arr(it) } catch (e: JsonException) { null } } ?: emptyList()).mapNotNull { @Suppress("UNCHECKED_CAST") (it as? Obj) }
    fun append(key: String, row: Obj, keep: Int) = save(key, (list(key) + row).takeLast(keep))
    fun replace(key: String, rows: List<Obj>) = save(key, rows)

    /** Keeps the time without internet as one entry that grows until it is back. Returns an entry that just closed or opened. */
    fun internet(ok: Boolean, now: Long, gapMs: Long): Pair<String, Obj>? {
        val l = list("outages").toMutableList(); val last = l.lastOrNull(); val open = last != null && last["end"] == null
        if (!ok && !open) { val o = mapOf("start" to now, "end" to null, "seen" to now); l += o; replace("outages", l.takeLast(300)); return "down" to o }
        if (!ok) { l[l.size - 1] = last!! + ("seen" to now); replace("outages", l); return null }
        if (open) {
            // After a long gap nobody knows when it came back, so the entry ends when it was last seen down.
            val seen = last!!.l("seen") ?: now; val o = last + mapOf("end" to if (now - seen > gapMs) seen else now, "about" to (now - seen > gapMs))
            l[l.size - 1] = o; replace("outages", l); return "up" to o
        }
        return null
    }

    companion object {
        const val WRAP = 4_294_967_296L
        fun kind(name: String?, vendor: String?): String {
            val s = ((name ?: "") + " " + (vendor ?: "")).lowercase()
            fun has(vararg w: String) = w.any { it in s }
            return when {
                has("tv", "bravia", "roku", "chromecast", "shield", "webos", "tizen", "firestick", "receiver") -> "tv"
                has("print", "epson", "canon", "brother", "laserjet", "deskjet") -> "printer"
                has("camera", "cam-", "ipcam", "hikvision", "dahua", "ezviz", "reolink", "imou", "nvr", "dvr") -> "camera"
                has("playstation", "ps4", "ps5", "xbox", "nintendo") -> "game"
                has("iphone", "galaxy", "android", "redmi", "poco", "oppo", "vivo", "realme", "infinix", "tecno", "honor", "pixel", "phone", "huawei p", "nova") -> "phone"
                has("ipad", "tablet", "-tab", " tab ") -> "tablet"
                has("macbook", "laptop", "desktop", "-pc", "pc-", "windows", "imac", "thinkpad", "latitude", "intel", "dell", "lenovo", "hewlett", "asus", "msi", "acer") -> "computer"
                has("watch", "band") -> "watch"
                has("echo", "alexa", "homepod", "google home", "nest", "sonos", "speaker") -> "speaker"
                has("esp", "tuya", "sonoff", "shelly", "smart", "plug", "bulb", "espressif", "xiaomi communications") -> "smart"
                has("router", "extender", "repeater", "tp-link", "mikrotik", "ubiquiti", "tenda") -> "network"
                has("samsung", "apple", "xiaomi", "huawei device") -> "phone"
                else -> "other"
            }
        }
    }
}
