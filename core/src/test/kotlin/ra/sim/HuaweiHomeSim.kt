package ra.sim

import ra.*
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** The router side of the newer Huawei sign-in, written apart from the adapter so that both can't share a mistake. */
object ScramServer {
    fun hmac(key: ByteArray, m: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(m) }
    fun sha(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)
    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    fun unhex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    fun salted(password: String, salt: String, n: Int): ByteArray = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(password.toCharArray(), unhex(salt), n, 256)).encoded
    /** The signature that the router sends back, or null when the proof is wrong. */
    fun check(password: String, salt: String, n: Int, first: String, server: String, proof: String): String? {
        val auth = "$first,$server,$server".toByteArray(); val s = salted(password, salt, n)
        val stored = sha(hmac("Client Key".toByteArray(), s)); val sig = hmac(auth, stored)
        if (proof.length != 64 || !proof.all { it in "0123456789abcdef" }) return null
        val key = unhex(proof).mapIndexed { i, b -> (b.toInt() xor sig[i].toInt()).toByte() }.toByteArray()
        return if (sha(key).contentEquals(stored)) hex(hmac(auth, hmac("Server Key".toByteArray(), s))) else null
    }
}

class HuaweiHomeSim(var password: String = "test-pass-1", val user: String = "admin", val model: String = "HG630 V2", val newer: Boolean = false, val dsl: Boolean = true) : Sim() {
    class Host(val mac: String, var name: String, var ip: String, var active: Boolean, var port: String, val rssi: Int = 0, val router: Boolean = false)
    val hosts = mutableListOf(
        Host("AA:BB:CC:00:00:01", "هاتف أحمد_Wireless", "192.168.1.10", true, "SSID1", -55),
        Host("AA:BB:CC:00:00:02", "", "192.168.1.11", true, "LAN2"),
        Host("AA:BB:CC:00:00:03", "Old-Laptop_Wireless", "", false, "SSID1"),
        Host("DA:A1:19:00:00:04", "iPhone_Wireless", "192.168.1.13", true, "SSID1", -71))
    var uptime = 3600L; var signIns = 0; var wrong = 0; var restarts = 0; var refuseRestart = false; var staleOnce = false; var hiddenPages = setOf<String>()
    private var n = 0; private var session: String? = null
    private val tokens = HashMap<String, Pair<String, String>>() // cookie -> the page token that is valid now
    private var challenge: Triple<String, String, String>? = null
    private val salt = "6b1e6a6c3b0f4a2e9d8c7b6a5f4e3d2c1b0a99887766554433221100ffeeddcc"

    fun advance(s: Long) { uptime += s }
    fun takeOver() { session = null }
    private fun rnd(p: String) = p + (++n).toString().padStart(8, '0') + "abcdefgh"
    private fun fresh(sid: String) = (rnd("P") to rnd("T")).also { tokens[sid] = it }
    private fun wrap(v: Any?) = SimReply((if (n % 2 == 0) "while(1); /*" else "while (1)\n    ;\n/*") + Json.str(v) + "*/", type = "application/javascript")
    private fun withPair(sid: String, vararg f: Pair<String, Any?>): SimReply { val t = fresh(sid); return wrap(linkedMapOf<String, Any?>("csrf_param" to t.first, "csrf_token" to t.second) + f) }

    override fun handle(r: SimRequest): SimReply {
        val sid = r.cookies["SessionID_R3"]
        if (r.method == "GET" && (r.path == "/" || r.path.startsWith("/html/"))) {
            val s = sid?.takeIf { it in tokens } ?: rnd("S")
            val t = fresh(s)
            return SimReply("<html><head><title>Home Gateway</title>\n<meta name=\"csrf_param\" content=\"${t.first}\"/>\n<meta name=\"csrf_token\" content=\"${t.second}\"/></head></html>", headers = if (s == sid) emptyList() else listOf("Set-Cookie" to "SessionID_R3=$s; path=/; HttpOnly"))
        }
        val live = session != null && sid == session
        if (r.path in hiddenPages) return SimReply("not found", 404)
        if (r.method == "GET") return when (r.path) {
            "/api/system/deviceinfo" -> wrap(if (newer) mapOf("EmuiVersion" to if (live) "12.0" else "-", "FriendlyName" to "HUAWEI-X", "custinfo" to mapOf("CustDeviceName" to if (live) "WS7200" else "-"), "SoftwareVersion" to "3.0", "HardwareVersion" to "VER.A", "UpTime" to uptime)
                else mapOf("DeviceName" to model, "SerialNumber" to "J3N8W10123456789", "ManufacturerOUI" to "00E0FC", "UpTime" to uptime, "SoftwareVersion" to "V100R001C55", "HardwareVersion" to "VER.B"))
            "/api/system/HostInfo" -> if (!live) SimReply("", 404) else wrap(hosts.map { h -> linkedMapOf<String, Any?>("Active" to h.active, "HostName" to h.name, "ActualName" to "", "ID" to "InternetGatewayDevice.LANDevice.1.Hosts.Host.${hosts.indexOf(h) + 1}.",
                "IPAddress" to h.ip, "MACAddress" to h.mac, "LeaseTime" to 14867, "MacFilterID" to "", "ParentControlEnable" to false) +
                (if (newer) mapOf("InterfaceType" to if (h.port.startsWith("LAN")) "LAN" else "5GHz", "rssi" to h.rssi, "HiLinkDevice" to h.router, "VendorClassID" to if (h.router) "router" else "") else mapOf("Layer2Interface" to h.port, "domain" to if (h.port.startsWith("SSID")) "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1" else "InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig.2")) } + listOf(mapOf("MACAddress" to "broken")))
            "/api/system/diagnose_internet" -> if (newer) SimReply("", 404) else wrap(mapOf("ConnectionStatus" to "Connected", "Status" to "Connected", "DNSServers" to "163.121.128.134,163.121.128.135", "ExternalIPAddress" to "41.33.10.20", "ErrReason" to "Success", "Uptime" to uptime - 60, "WANAccessType" to if (dsl) "DSL" else "Ethernet", "DownMaxBitRate" to "1000", "UpMaxBitRate" to "1000"))
            "/api/ntwk/dslinfo" -> if (!dsl || newer || !live) SimReply("", 404) else wrap(mapOf("Status" to "Up", "DownCurrRate" to 31200, "UpCurrRate" to 5110, "DownstreamMaxBitRate" to 48000, "UpstreamMaxBitRate" to 9000))
            "/api/ntwk/wandetect" -> if (!newer) SimReply("", 404) else wrap(mapOf("Status" to "Connected", "ExternalIPAddress" to if (live) "41.33.10.21" else "-", "Uptime" to uptime))
            "/api/system/wizard_wifi" -> if (newer) SimReply("", 404) else wrap(listOf(mapOf("Numbers" to "3", "WifiEnable" to true, "WifiFrequency" to 2, "WifiSsid" to "بيت أحمد"), mapOf("Numbers" to "0", "WifiEnable" to false, "WifiFrequency" to 5, "WifiSsid" to "Home-5G")))
            else -> SimReply("", 404)
        }
        val b = Json.obj(r.body); val csrf = b.o("csrf")
        val want = tokens[sid] ?: return SimReply("", 404)
        var good = csrf != null && csrf.s("csrf_param") == want.first && csrf.s("csrf_token") == want.second
        if (staleOnce && r.path.endsWith("_nonce")) { staleOnce = false; good = false }
        if (!good) return withPair(sid!!, "errorCategory" to "Menu.csrf_err", "err" to 1)
        val d = b.o("data")
        return when (r.path) {
            "/api/system/user_login" -> {
                if (newer) return SimReply("", 404)
                signIns++
                fun sha(s: String) = ScramServer.hex(ScramServer.sha(s.toByteArray()))
                val expect = sha(user + Base64.getEncoder().encodeToString(sha(password).toByteArray()) + want.first + want.second)
                if (wrong >= 3) withPair(sid!!, "errorCategory" to "Three_time_err")
                else if (d?.s("UserName") == user && d.s("Password") == expect) signedIn(sid!!, "errorCategory" to "ok", "level" to 2, "IsFirst" to false)
                else { wrong++; withPair(sid!!, "errorCategory" to "user_pass_err") }
            }
            "/api/system/user_login_nonce" -> {
                if (!newer) return SimReply("", 404)
                val first = d?.s("firstnonce") ?: ""
                if (d?.s("username") != user || first.length != 64) return withPair(sid!!, "err" to 4784229, "errorCategory" to "user_pass_err", "count" to 4)
                val server = first + rnd("srv"); challenge = Triple(sid!!, first, server)
                withPair(sid, "err" to 0, "servernonce" to server, "salt" to salt, "iterations" to 1000)
            }
            "/api/system/user_login_proof" -> {
                signIns++
                val c = challenge; challenge = null
                if (c == null || c.first != sid || d?.s("finalnonce") != c.third || ScramServer.check(password, salt, 1000, c.second, c.third, d.s("clientproof") ?: "") == null) { wrong++; withPair(sid!!, "err" to 4784229, "errorCategory" to "user_pass_err", "count" to 3 - wrong) }
                else signedIn(sid!!, "err" to 0)
            }
            "/api/system/user_logout" -> { if (live) session = null; wrap(emptyMap<String, Any>()) }
            "/api/service/reboot.cgi" -> if (!live || newer) SimReply("", 404) else if (refuseRestart) withPair(sid!!, "errcode" to 9003) else { restarts++; uptime = 0; val p = withPair(sid!!, "errcode" to 0); session = null; p }
            else -> SimReply("", 404)
        }
    }

    /** The session number changes at sign-in, as on the real router. */
    private fun signedIn(old: String, vararg f: Pair<String, Any?>): SimReply {
        wrong = 0; tokens.remove(old); val s = rnd("L"); session = s
        val r = withPair(s, *f)
        return SimReply(r.body, 200, r.type, listOf("Set-Cookie" to "SessionID_R3=$s; path=/; HttpOnly"))
    }
}
