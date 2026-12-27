package ra

import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Socket
import java.net.URL

/** What the phone sees of its current Wi-Fi. Null means the phone doesn't say. */
data class WifiNow(
    val connected: Boolean, val ssid: String? = null, val bssid: String? = null, val rssi: Int? = null, val freq: Int? = null,
    val linkMbps: Int? = null, val rxMbps: Int? = null, val standard: String? = null, val security: String? = null,
    val ip: String? = null, val gateway: String? = null, val dns: List<String> = emptyList(), val prefix: Int? = null,
    /** False when Android hides the network name because location is off or not allowed. */
    val allowed: Boolean = true
)

data class Seen(val ssid: String, val bssid: String, val rssi: Int, val freq: Int, val width: Int = 20, val center: Int = 0, val security: String? = null, val wps: Boolean = false, val standard: String? = null)
data class Scan(val at: Long, val list: List<Seen>, val fresh: Boolean, val problem: String? = null)

/** Everything the core needs from the phone. Tests and the demo have their own. */
interface Platform {
    fun now(): Long = System.currentTimeMillis()
    fun wifi(): WifiNow
    fun scan(): Scan
    /** Opened over the Wi-Fi, even while mobile data is on. */
    fun open(url: URL): HttpURLConnection = url.openConnection() as HttpURLConnection
    fun bind(s: Socket) {}
    fun bind(s: DatagramSocket) {}
    /** Round trip times in milliseconds; null for each reply that never came. */
    fun ping(host: String, count: Int): List<Double?>
    fun resolve(name: String): Double?
    fun read(key: String): String?
    fun write(key: String, text: String?)
    fun keys(prefix: String): List<String>
    fun secret(key: String): String?
    fun setSecret(key: String, value: String?)
    fun notify(id: String, title: String, text: String)
    fun vendors(): String?
    fun multicastLock(on: Boolean) {}
    /** What this access point says of itself in its Wi-Fi signal, from the last scan: maker, model and number. Never a serial number. */
    fun says(bssid: String): Map<String, String> = emptyMap()
    // For updates of the app itself
    val android: Int get() = 26
    fun installed(): AppFile? = null
    /** Null when Android can't read the file as an app. */
    fun inspect(f: java.io.File): AppFile? = null
    /** The one place where a downloaded version waits. */
    fun updateFile(): java.io.File? = null
}
