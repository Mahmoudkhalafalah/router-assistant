package ra.router

import ra.net.Http

/** What a router can do through this app. A screen shows a control only when its ability is listed. */
enum class Cap {
    INFO, WAN, WAN_TRAFFIC, DEVICES, OFFLINE_DEVICES, DEVICE_USAGE, DEVICE_RATE, DEVICE_SIGNAL,
    BLOCKED_LIST, BLOCK, WIFI, WIFI_SWITCH, WIFI_NAME, WIFI_PASSWORD, WIFI_SECURITY, WIFI_HIDE,
    CHANNEL, WIDTH, GUEST, WPS_READ, REBOOT
}

/** [message] is shown to the person as it is, so it must be plain and must never hold a password. */
open class RouterException(message: String, val code: Code = Code.OTHER, cause: Throwable? = null) : Exception(message, cause) {
    enum class Code { WRONG_PASSWORD, LOCKED, BUSY, SESSION, UNSUPPORTED, NOT_APPLIED, NETWORK, OTHER }
}

data class RouterInfo(val brand: String?, val model: String?, val firmware: String?, val hardware: String? = null, val uptimeSec: Long? = null, val cpuPct: Int? = null, val memPct: Int? = null)

/** Counters are totals since the router or the connection started. Null means the router doesn't say. */
data class WanInfo(
    val connected: Boolean?, val type: String? = null, val ip: String? = null, val uptimeSec: Long? = null, val dns: List<String> = emptyList(),
    val rxBytes: Long? = null, val txBytes: Long? = null, val downKbps: Long? = null, val upKbps: Long? = null,
    val lineDownKbps: Long? = null, val lineUpKbps: Long? = null, val lastError: String? = null
)

/**
 * [rxBytes] is what the device downloaded and [txBytes] what it uploaded, as counted by the router.
 * Adapters must swap the router's own names when those are from the router's point of view.
 * [mac] is upper case with colons.
 */
data class Device(
    val mac: String, val name: String? = null, val ip: String? = null, val online: Boolean = true, val wired: Boolean? = null,
    val band: String? = null, val ssid: String? = null, val signalDbm: Int? = null, val linkMbps: Int? = null, val connectedSec: Long? = null,
    val rxBytes: Long? = null, val txBytes: Long? = null, val downKbps: Long? = null, val upKbps: Long? = null, val blocked: Boolean? = null,
    /** For routers that count download and upload together. */
    val totalBytes: Long? = null
)

data class Blocked(val mac: String, val name: String? = null)

/** [band] is "2.4", "5" or "6". [security] is one of open, wep, wpa, wpa+wpa2, wpa2, wpa2+wpa3, wpa3, or null if unknown. */
data class WifiNet(
    val id: String, val ssid: String, val band: String?, val enabled: Boolean, val guest: Boolean = false, val hidden: Boolean? = null,
    val security: String? = null, val radioId: String? = null, val clients: Int? = null, val wps: Boolean? = null,
    /** Null when the router does not return it. It is needed to undo a change. */
    val password: String? = null
)

data class Radio(
    val id: String, val band: String, val enabled: Boolean, val channel: Int?, val autoChannel: Boolean?, val widthMhz: Int?, val autoWidth: Boolean? = null,
    /** What the router itself offers. Empty when it doesn't say. */
    val channels: List<Int> = emptyList(), val widths: List<Int> = emptyList()
)

/** Only non-null fields change. */
data class WifiChange(val enabled: Boolean? = null, val ssid: String? = null, val password: String? = null, val hidden: Boolean? = null, val security: String? = null)

/** 0 means automatic. */
data class RadioChange(val channel: Int? = null, val widthMhz: Int? = null)

/**
 * One router family. Rules for every adapter:
 * - never try a second password, user name or sign-in by itself: routers lock after a few failures;
 * - read back every change, and throw NOT_APPLIED when the router accepted it without applying it;
 * - return null for what the router doesn't say, never a guess;
 * - list in [caps] only what this router showed that it has, once signed in.
 */
interface RouterAdapter {
    val family: Family
    val caps: Set<Cap>
    fun login(user: String, password: String)
    fun logout()
    fun info(): RouterInfo
    fun wan(): WanInfo = no()
    fun devices(): List<Device>
    fun blocked(): List<Blocked> = no()
    fun block(mac: String, name: String?): Unit = no()
    fun unblock(mac: String): Unit = no()
    fun networks(): List<WifiNet> = no()
    fun updateNetwork(id: String, change: WifiChange): Unit = no()
    fun radios(): List<Radio> = no()
    fun updateRadio(id: String, change: RadioChange): Unit = no()
    fun reboot(): Unit = no()
    /** In plain words, why an ability is missing, when the adapter knows it. */
    fun why(cap: Cap): String? = null
    /** For the router check: how this router answered. Never a name, address, password or serial number. */
    fun facts(): List<String> = emptyList()
}

fun no(): Nothing = throw RouterException("This router doesn't offer that to the app", RouterException.Code.UNSUPPORTED)

/** [confidence] 0 to 100. [model] only if the router says it before sign-in. */
data class Match(val confidence: Int, val evidence: String, val model: String? = null)

/**
 * [testedOn] is empty until someone ran the adapter on that real router.
 * [reported] are the models that the public source says its code works on.
 */
interface Family {
    val id: String
    val label: String
    val defaultUser: String
    /** False when the router asks only for a password. */
    val asksUser: Boolean get() = true
    val reported: List<String>
    val source: String
    val testedOn: List<String> get() = emptyList()
    /** The most this family can offer, before sign-in. */
    val possible: Set<Cap>
    /** Looks only at pages that anyone on the Wi-Fi can open. It never signs in and never changes anything. */
    fun detect(http: Http): Match?
    fun create(http: Http): RouterAdapter
}

fun mac(s: String?): String? {
    val h = s?.filter { it.isDigit() || it.lowercaseChar() in 'a'..'f' }?.uppercase() ?: return null
    return if (h.length == 12) h.chunked(2).joinToString(":") else null
}
/** A MAC that the phone made up for privacy. Such a device can come back later with another one. */
fun privateMac(mac: String): Boolean = mac.length > 1 && mac[1].uppercaseChar() in "26AE"
fun bandOf(s: String?): String? = when { s == null -> null; Regex("^\\s*6|6\\s*g|6e", RegexOption.IGNORE_CASE).containsMatchIn(s) -> "6"; Regex("2\\.?4", RegexOption.IGNORE_CASE).containsMatchIn(s) -> "2.4"; Regex("5", RegexOption.IGNORE_CASE).containsMatchIn(s) -> "5"; else -> null }
fun String?.orNull(): String? = this?.trim()?.takeIf { it.isNotEmpty() && it != "--" && it != "0.0.0.0" && !it.equals("unknown", true) && it != "*" }
