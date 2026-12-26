package ra

import java.util.concurrent.ConcurrentHashMap

open class FakePhone(var gateway: String = "127.0.0.1", var ip: String = "192.168.1.77") : Platform {
    var time = 1_790_000_000_000L; val store = ConcurrentHashMap<String, String>(); val secrets = ConcurrentHashMap<String, String>(); val told = ArrayList<String>()
    var seen = listOf(Seen("Home", "AA:BB:CC:00:11:22", -50, 2437, 20, 2437, "wpa2")); var online = true; var now = WifiNow(true, "Home", "AA:BB:CC:00:11:22", -50, 2437, 72, null, null, "wpa2", ip, gateway, listOf(gateway), 24)
    var onPing: (String) -> List<Double?> = { if (online || it == gateway) listOf(4.0, 5.0, 6.0) else listOf(null, null) }
    override fun now() = time
    override fun wifi() = now
    override fun scan() = Scan(time, seen, true)
    override fun ping(host: String, count: Int) = onPing(host)
    override fun resolve(name: String): Double? = if (online) 20.0 else null
    override fun read(key: String): String? = store[key]
    override fun write(key: String, text: String?) { if (text == null) store.remove(key) else store[key] = text }
    override fun keys(prefix: String) = store.keys.filter { it.startsWith(prefix) }
    override fun secret(key: String): String? = secrets[key]
    override fun setSecret(key: String, value: String?) { if (value == null) secrets.remove(key) else secrets[key] = value }
    override fun notify(id: String, title: String, text: String) { told += "$id|$title|$text" }
    override fun vendors(): String? = "Acme|AABBCC\nApple|F01898"
}
