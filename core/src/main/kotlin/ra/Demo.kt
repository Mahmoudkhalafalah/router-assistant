package ra

import ra.net.Http
import ra.router.*
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.roundToInt
import kotlin.math.sin

/** An invented home for trying the screens. The app marks it as a demo on every screen, and it never touches the network. */
object DemoFamily : Family {
    override val id = "demo"; override val label = "Demo router"; override val defaultUser = "admin"; override val reported = emptyList<String>(); override val source = "Invented data"
    override val possible = Cap.values().toSet()
    override fun detect(http: Http): Match? = null
    override fun create(http: Http): RouterAdapter = DemoRouter
}

object DemoRouter : RouterAdapter {
    private class Dev(val mac: String, val name: String?, val ip: String, val wired: Boolean, val band: String?, val signal: Int?, val down: Long, val online: Boolean = true) { var rx = 4_000_000_000L / 7 * (down % 7 + 1); var tx = rx / 9 }
    private val devs = listOf(
        Dev("3C:5A:B4:10:22:31", "Living-room-TV", "192.168.1.12", true, null, null, 14200), Dev("F0:18:98:4A:6B:C2", "MacBook", "192.168.1.15", false, "5", -52, 2600), Dev("A4:77:33:91:0E:5D", "Galaxy-A54", "192.168.1.20", false, "5", -61, 900),
        Dev("DA:3F:11:7C:20:9B", "Pixel-8", "192.168.1.23", false, "2.4", -70, 350), Dev("00:D9:D1:33:8E:44", "PS5", "192.168.1.31", true, null, null, 0, false), Dev("24:0A:C4:5B:1E:07", "ESP_5B1E07", "192.168.1.40", false, "2.4", -74, 3), Dev("9C:8E:CD:27:44:18", null, "192.168.1.52", false, "2.4", -79, 640))
    private val blockedList = LinkedHashMap<String, String?>().apply { put("5E:12:77:AB:09:F3", "Unknown phone") }
    private var nets = listOf(WifiNet("1", "Demo Home", "2.4", true, false, false, "wpa+wpa2", "2.4", 3, true, "demo1234"), WifiNet("2", "Demo Home", "5", true, false, false, "wpa2", "5", 2, false, "demo1234"), WifiNet("3", "Demo Guests", "2.4", false, true, false, "wpa2", "2.4", 0, false, "welcome-guests"))
    private var radios = listOf(Radio("2.4", "2.4", true, 9, false, 40, false, (1..13).toList(), listOf(20, 40)), Radio("5", "5", true, 44, true, 80, true, listOf(36, 40, 44, 48, 149, 153, 157, 161), listOf(20, 40, 80)))
    private var t = System.currentTimeMillis(); private var boot = t - 6 * 86400_000L
    private var wanRx = 61_000_000_000L; private var wanTx = 7_000_000_000L

    fun reset() { }
    private fun tick() { val n = System.currentTimeMillis(); val s = (n - t) / 1000.0; t = n; for (d in devs) if (d.online && d.mac !in blockedList) { d.rx += (d.down * 125 * s).toLong(); d.tx += (d.down * 14 * s).toLong(); wanRx += (d.down * 125 * s).toLong(); wanTx += (d.down * 14 * s).toLong() } }
    override val family: Family get() = DemoFamily
    override val caps: Set<Cap> = Cap.values().toSet()
    override fun login(user: String, password: String) {}
    override fun logout() {}
    override fun info() = RouterInfo("Demo", "Home Router AX", "1.4.2", "v1", (System.currentTimeMillis() - boot) / 1000, 18, 46)
    override fun wan(): WanInfo { tick(); return WanInfo(true, "PPPoE", "100.64.8.20", 402_000, listOf("8.8.8.8", "1.1.1.1"), wanRx, wanTx, 18_600, 1_900, 45_000, 9_000) }
    override fun devices(): List<Device> { tick(); return devs.map { d -> val b = d.mac in blockedList; val on = d.online && !b; val w = 0.7 + 0.3 * sin(t / 4000.0 + d.down); Device(d.mac, d.name, d.ip, on, d.wired, d.band, d.band?.let { "Demo Home" }, if (on) d.signal else null, d.band?.let { if (it == "5") 866 else 144 }, if (on) 9000 else null, d.rx, d.tx, if (on) (d.down * w).toLong() else 0, if (on) (d.down * w / 9).toLong() else 0, b, null) } }
    override fun blocked() = blockedList.map { Blocked(it.key, it.value) }
    override fun block(mac: String, name: String?) { tick(); blockedList[mac] = name }
    override fun unblock(mac: String) { tick(); blockedList.remove(mac) }
    override fun networks() = nets
    override fun updateNetwork(id: String, change: WifiChange) { nets = nets.map { if (it.id != id) it else it.copy(enabled = change.enabled ?: it.enabled, ssid = change.ssid ?: it.ssid, password = change.password ?: it.password, hidden = change.hidden ?: it.hidden, security = change.security ?: it.security) } }
    override fun radios() = radios
    override fun updateRadio(id: String, change: RadioChange) { radios = radios.map { r -> if (r.id != id) r else r.copy(channel = change.channel?.let { if (it == 0) r.channel else it } ?: r.channel, autoChannel = change.channel?.let { it == 0 } ?: r.autoChannel, widthMhz = change.widthMhz?.takeIf { it != 0 } ?: r.widthMhz, autoWidth = change.widthMhz?.let { it == 0 } ?: r.autoWidth) } }
    override fun reboot() { boot = System.currentTimeMillis() }
}

class DemoPlatform(private val names: () -> String?) : Platform {
    private val store = ConcurrentHashMap<String, String>(); private val secrets = ConcurrentHashMap<String, String>()
    private val rnd = java.util.Random(7)
    /** Where the person "stands": the heat map screen moves it, so that measuring gives sensible values. */
    @Volatile var spot: Double = 3.0

    init {
        val now = System.currentTimeMillis(); val day = 86400_000L; val zone = java.time.ZoneId.systemDefault()
        store["settings"] = Json.str(mapOf("family" to "demo", "base" to "http://192.168.1.1", "user" to "admin", "model" to "Demo Home Router AX", "homeSsid" to "Demo Home", "homeGateway" to "192.168.1.1", "monitor" to true, "minutes" to 5, "lastWatch" to now - 120_000, "watchNote" to "ok", "quotaGb" to 140, "quotaDay" to 8, "netNames" to listOf("Demo Home", "Demo Guests")))
        secrets["router"] = "demo"
        val known = DemoRouter.devices().associate { d -> d.mac to mapOf("first" to now - 20 * day, "last" to now - (if (d.online) 0 else 9 * 3600_000L), "host" to d.name, "ip" to d.ip, "wired" to d.wired, "band" to d.band, "new" to (d.name == null), "trusted" to (d.name != null), "name" to when (d.name) { "Galaxy-A54" -> "Mum's phone"; "ESP_5B1E07" -> "Kitchen plug"; else -> null }) }
        store["devices"] = Json.str(known)
        val today = java.time.LocalDate.now(zone); val days = LinkedHashMap<String, Any?>()
        val share = mapOf("3C:5A:B4:10:22:31" to 2.1, "F0:18:98:4A:6B:C2" to 1.1, "A4:77:33:91:0E:5D" to 0.7, "DA:3F:11:7C:20:9B" to 0.5, "00:D9:D1:33:8E:44" to 0.9, "24:0A:C4:5B:1E:07" to 0.002, "9C:8E:CD:27:44:18" to 0.15)
        for (i in 20 downTo 0) {
            val d = today.minusDays(i.toLong()); val m = LinkedHashMap<String, Any?>(); var sum = 0L
            val part = if (i == 0) java.time.LocalTime.now(zone).toSecondOfDay() / 86400.0 else 1.0
            for ((k, g) in share) { val v = (g * 1e9 * (0.5 + rnd.nextDouble()) * part * if (d.dayOfWeek.value in 5..6) 1.5 else 1.0).toLong(); m[k] = listOf(v * 9 / 10, v / 10, v); sum += v }
            m["wan"] = listOf(sum * 9 / 10, sum / 10, sum)
            m["hoursWan"] = List(24) { h -> if (i == 0 && h > part * 24) 0L else (sum / 24.0 / part * (if (h < 7) 0.15 else if (h > 18) 2.2 else 0.9)).toLong() }
            days[d.toString()] = m
        }
        store["usage"] = Json.str(days)
        store["presence"] = Json.str(share.keys.associateWith { k -> (13 downTo 0).flatMap { i -> val s = today.minusDays(i.toLong()).atStartOfDay(zone).toInstant().toEpochMilli(); val a = 7 + rnd.nextInt(3); listOf(listOf(s + a * 3600_000L, s + (a + 2 + rnd.nextInt(4)) * 3600_000L), listOf(s + 17 * 3600_000L, s + (20 + rnd.nextInt(4)) * 3600_000L)).map { (x, y) -> listOf(x, minOf(y, now)) }.filter { it[0] < it[1] } } })
        store["outages"] = Json.str(listOf(5 to 14, 3 to 6, 1 to 41).map { (d, m) -> mapOf("start" to now - d * day - 7200_000, "end" to now - d * day - 7200_000 + m * 60_000L) })
        store["speed"] = Json.str((6 downTo 0).map { i -> mapOf("at" to now - i * day - 3600_000, "down" to 36.0 + rnd.nextInt(8), "up" to 6.5 + rnd.nextInt(3), "ping" to 24.0 + rnd.nextInt(9), "loaded" to 80.0 + rnd.nextInt(60), "bytes" to 24_000_000, "band" to "5", "rssi" to -55, "ssid" to "Demo Home") })
        store["rules"] = Json.str(listOf(mapOf("id" to "r1", "mac" to "00:D9:D1:33:8E:44", "kind" to "bedtime", "from" to "23:00", "to" to "07:00", "days" to listOf(7, 1, 2, 3, 4), "on" to true, "action" to "block")))
        store["changes"] = Json.str(listOf(mapOf("id" to "c1", "at" to now - 2 * day, "title" to "5 GHz: channel 157 to automatic", "state" to "done", "undo" to null)))
    }

    override fun wifi(): WifiNow { val r = (-38 - 4.3 * spot + rnd.nextGaussian() * 1.6).roundToInt().coerceIn(-90, -30); return WifiNow(true, "Demo Home", "02:11:32:44:55:61", r, 2452, if (r > -60) 144 else if (r > -72) 72 else 26, null, "Wi-Fi 4", "wpa+wpa2", "192.168.1.23", "192.168.1.1", listOf("192.168.1.1"), 24) }
    override fun scan() = Scan(now(), listOf(Seen("Demo Home", "02:11:32:44:55:61", -48, 2452, 40, 2442, "wpa+wpa2", true), Seen("Demo Home", "02:11:32:44:55:62", -55, 5220, 80, 5210, "wpa2"), Seen("Neighbour 12", "10:22:33:44:55:01", -62, 2437, 20, 2437, "wpa2"), Seen("Flat 7", "10:22:33:44:56:01", -66, 2462, 20, 2462, "wpa2"), Seen("Cafe Upstairs", "10:22:33:44:57:01", -71, 2462, 40, 2452, "wpa2"), Seen("Family_2G", "10:22:33:44:58:01", -74, 2437, 20, 2437, "wpa+wpa2"), Seen("Office", "10:22:33:44:59:01", -83, 2412, 20, 2412, "wpa2"), Seen("Family_5G", "10:22:33:44:58:02", -77, 5180, 80, 5210, "wpa2"), Seen("", "10:22:33:44:60:02", -84, 5745, 80, 5775, "wpa2")), true)
    override fun open(url: java.net.URL): java.net.HttpURLConnection = throw java.io.IOException("The demo has no internet")
    override fun ping(host: String, count: Int): List<Double?> { Thread.sleep(minOf(1200L, count * 60L)); return List(count) { if (host.startsWith("192.")) 3.0 + rnd.nextDouble() * 6 else 26 + rnd.nextDouble() * 14 } }
    override fun resolve(name: String): Double? = 31.0
    override fun read(key: String): String? = store[key]
    override fun write(key: String, text: String?) { if (text == null) store.remove(key) else store[key] = text }
    override fun keys(prefix: String) = store.keys().toList().filter { it.startsWith(prefix) }
    override fun secret(key: String): String? = secrets[key]
    override fun setSecret(key: String, value: String?) { if (value == null) secrets.remove(key) else secrets[key] = value }
    override fun notify(id: String, title: String, text: String) {}
    override fun vendors(): String? = names()
}
