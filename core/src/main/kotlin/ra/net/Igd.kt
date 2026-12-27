package ra.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.URL

/** The open UPnP service that many routers have on: internet state, address and data counters, without a sign-in. */
class Igd(private val http: Http, private val services: List<Pair<String, String>>, val name: String?, val maker: String?, val model: String?, val number: String? = null, val about: String? = null) {
    data class Status(val connected: Boolean?, val uptimeSec: Long?, val ip: String?, val rx: Long?, val tx: Long?, val lineDownKbps: Long?, val lineUpKbps: Long?, val lastError: String?)

    private fun call(kind: String, action: String): Map<String, String>? {
        val (type, path) = services.firstOrNull { kind in it.first } ?: return null
        val body = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:$action xmlns:u=\"$type\"/></s:Body></s:Envelope>"
        val r = try { http.post(path, body, "text/xml; charset=\"utf-8\"", mapOf("SOAPAction" to "\"$type#$action\"")) } catch (e: Exception) { return null }
        if (r.code != 200) return null
        return Regex("<(New\\w+)[^>]*>([^<]*)</").findAll(r.text).associate { it.groupValues[1] to it.groupValues[2] }
    }

    fun status(): Status {
        val conn = if (services.any { "WANPPPConnection" in it.first }) "WANPPPConnection" else "WANIPConnection"
        var s = call(conn, "GetStatusInfo")
        val c = if (s?.get("NewConnectionStatus") != "Connected" && conn == "WANPPPConnection" && services.any { "WANIPConnection" in it.first }) call("WANIPConnection", "GetStatusInfo")?.also { if (it["NewConnectionStatus"] == "Connected") s = it } else null
        val ip = call(if (c != null && s === c) "WANIPConnection" else conn, "GetExternalIPAddress")?.get("NewExternalIPAddress")
        val link = call("WANCommonInterfaceConfig", "GetCommonLinkProperties")
        fun n(a: String, k: String) = call("WANCommonInterfaceConfig", a)?.get(k)?.trim()?.toLongOrNull()
        return Status(s?.get("NewConnectionStatus")?.let { it == "Connected" }, s?.get("NewUptime")?.toLongOrNull(), ip?.takeIf { it.isNotBlank() && it != "0.0.0.0" },
            n("GetTotalBytesReceived", "NewTotalBytesReceived"), n("GetTotalBytesSent", "NewTotalBytesSent"),
            link?.get("NewLayer1DownstreamMaxBitRate")?.toLongOrNull()?.div(1000)?.takeIf { it > 0 }, link?.get("NewLayer1UpstreamMaxBitRate")?.toLongOrNull()?.div(1000)?.takeIf { it > 0 },
            s?.get("NewLastConnectionError")?.takeIf { it.isNotBlank() && it != "ERROR_NONE" })
    }

    companion object {
        /** [location] must be on the router itself: another device on the Wi-Fi could answer in its place. */
        fun open(location: String, host: String, open: (URL) -> java.net.HttpURLConnection): Igd? {
            val url = try { URL(location) } catch (e: Exception) { return null }
            if (url.host != host) return null
            val http = Http("${url.protocol}://${url.host}:${if (url.port > 0) url.port else url.defaultPort}", open, 3000)
            val x = try { http.get(url.file).text } catch (e: Exception) { return null }
            fun tag(t: String, s: String) = Regex("<$t>\\s*([^<]*?)\\s*</$t>").find(s)?.groupValues?.get(1)?.takeIf { it.isNotEmpty() }
            val services = Regex("<service>([\\s\\S]*?)</service>").findAll(x).mapNotNull { m -> val t = tag("serviceType", m.groupValues[1]); val p = tag("controlURL", m.groupValues[1]); if (t != null && p != null && "WAN" in t) t to p else null }.toList()
            return if (services.isEmpty()) null else Igd(http, services, tag("friendlyName", x), tag("manufacturer", x), tag("modelName", x), tag("modelNumber", x), tag("modelDescription", x)?.take(60))
        }

        /** Asks the Wi-Fi which devices offer something. Returns address to description link. */
        fun search(target: String, waitMs: Int, bind: (DatagramSocket) -> Unit, to: String = "239.255.255.250", port: Int = 1900): List<Pair<String, String>> {
            val out = LinkedHashSet<Pair<String, String>>()
            try {
                DatagramSocket().use { s ->
                    bind(s); s.soTimeout = 300
                    val q = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: $target\r\n\r\n".toByteArray()
                    repeat(2) { s.send(DatagramPacket(q, q.size, InetAddress.getByName(to), port)) }
                    val end = System.currentTimeMillis() + waitMs; val b = ByteArray(2048)
                    while (System.currentTimeMillis() < end && out.size < 200) try {
                        val p = DatagramPacket(b, b.size); s.receive(p)
                        Regex("(?im)^location:\\s*(\\S+)").find(String(p.data, 0, p.length))?.let { out += p.address.hostAddress!! to it.groupValues[1] }
                    } catch (e: SocketTimeoutException) { }
                }
            } catch (e: java.io.IOException) { }
            return out.toList()
        }
    }
}
