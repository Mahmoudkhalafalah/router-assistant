package ra.sim

import ra.*
import ra.net.Crypto
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class GdprSimKind(val json: Boolean = false, val gcm: Boolean = false, val oaep: Boolean = false) { MR, VR, EX(true), EX_GCM(true, true), EX_OAEP(true, true, true), VR1200(true), C50, ECC }

/** A TP-Link with the /cgi_gdpr interface. It checks key, signature, seal, token, cookie and Referer itself. */
class TpLinkGdprSim(val kind: GdprSimKind, val password: String = "test-pass-1") : Sim() {
    val user = if (kind.json) "user" else "admin"
    private val rsa = SimRsa(512)
    private val seq = 266656725L
    private class S(val key: String, val iv: String, var hash: String, val cookie: String, val token: String)
    private var s: S? = null

    val devices = tpHouse().toMutableList()
    /** enable flags: 2.4 GHz, 5 GHz, then their guest networks. */
    val wifi = mutableListOf(true, true, false, false)
    var ignoreWrites = false; var logins = 0; var reboots = 0; var forbidTime = 0; private var wrong = 0
    val writes = ArrayList<String>(); val asked = ArrayList<String>()
    /** These tables stay empty until their page was opened. */
    var needsPages = false; private var openPage = ""
    /** The home table is missing; devices stand only in the mesh tables. */
    var meshOnly = false
    /** The first requests of each kind fail with 500 once. */
    var hiccup = false; private val hiccups = HashSet<String>()

    fun advance(sec: Long) { for (d in devices) if (d.online) { d.time += sec; d.rx += d.down * sec; d.tx += d.up * sec } }
    init { advance(100) }
    fun takeover() { s = S("0".repeat(16), "0".repeat(16), "", "other", "other") }

    private fun aes(enc: Boolean, k: String, i: String, b: ByteArray): ByteArray =
        if (!kind.gcm) Crypto.aesCbc(enc, k.toByteArray(), i.toByteArray(), b)
        else Cipher.getInstance("AES/GCM/NoPadding").run { init(if (enc) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE, SecretKeySpec(k.toByteArray(), "AES"), GCMParameterSpec(128, i.toByteArray())); doFinal(b) }
    private fun seal(k: String, i: String, t: String) = aes(true, k, i, t.toByteArray()).let { if (kind.gcm) Crypto.b64(it.copyOf(it.size - 16)) + Crypto.b64(it.copyOfRange(it.size - 16, it.size)) else Crypto.b64(it) }
    private fun page(code: Int, t: String = "<html>$code</html>") = SimReply(t, code)

    override fun handle(r: SimRequest): SimReply {
        if (r.header("Referer") != "$base/") return page(403)
        val gdpr = kind == GdprSimKind.VR || kind.json
        return when (r.path) {
            "/" -> SimReply("<html><title>${when (kind) { GdprSimKind.VR -> "Archer VR600"; GdprSimKind.C50 -> "Archer C50"; GdprSimKind.MR -> "Archer MR200"; else -> "Router" }}</title><script>var token=\"${s?.takeIf { it.cookie == r.cookies["JSESSIONID"] }?.token ?: ""}\";</script></html>")
            "/js/lib.js" -> SimReply(if (kind == GdprSimKind.VR) "url:'/cgi/getGDPRParm'" else "", if (gdpr) 200 else 404)
            "/js/tpEncrypt.js" -> SimReply(when { kind.oaep -> "rsaEncrypt=$.rsa.encryptOAEP;aes.gcm()"; kind.gcm -> "sjcl.mode.gcm.encrypt"; else -> "$.rsa.encrypt(a,b,c,512,0)" })
            "/cgi/getGDPRParm" -> if (gdpr && r.method == "POST") parm() else page(404)
            "/cgi/getParm" -> if (gdpr || r.method != "POST") page(404) else if (kind == GdprSimKind.ECC) SimReply("{\"eccPubKey_X_HEX\":\"${"ab".repeat(28)}\",\"eccPubKey_Y_HEX\":\"${"cd".repeat(28)}\",\"seq\":\"$seq\",\"ret\":0}") else parm()
            "/cgi/login" -> if (kind == GdprSimKind.MR) mrLogin(r) else page(404)
            "/cgi_gdpr" -> sealed(r)
            "/main/networkMap.htm", "/main/status.htm" -> { if (r.header("TokenID") != s?.token) return page(403); openPage = r.path; SimReply("<html></html>") }
            else -> page(404)
        }
    }

    private fun parm() = SimReply("var ee=\"${rsa.e}\";\nvar nn=\"${rsa.n}\";\nvar seq=\"$seq\";\n$.ret=0;\n")
    private fun signed(hex: String) = SimRequest.decode((if (kind.oaep) rsa.oaep(hex) else rsa.raw(hex)).replace("+", "%2B"))

    /** Returns the key pair of a sign-in signature after checking its length field. */
    private fun first(sign: Map<String, String>, len: Int): Pair<String, String> {
        check(sign.keys.toList() == listOf("key", "iv", "h", "s") && sign["s"] == (seq + len).toString()) { "bad sign-in signature" }
        fun k(n: String) = sign.getValue(n).let { if (kind.gcm) String(Crypto.unb64(it)) else it }
        return k("key") to k("iv")
    }
    private fun enter(u: String, p: String, key: String, iv: String, hash: String): Pair<String, List<Pair<String, String>>> {
        logins++
        if (u != user || p != password || hash != Crypto.md5Hex(user + password) || forbidTime > 0) { wrong++; return "$.ret=71233;\nvar currAuthTimes=$wrong;\nvar currForbidTime=$forbidTime;" to emptyList() }
        val n = S(key, iv, hash, Crypto.digits(30), Crypto.digits(30)); s = n
        if (kind == GdprSimKind.VR1200) n.hash = Crypto.md5Hex(user + n.token)
        return "$.ret=0;" to listOf("Set-Cookie" to "JSESSIONID=${n.cookie}; Path=/; HttpOnly")
    }

    private fun mrLogin(r: SimRequest): SimReply {
        val data = r.query.getValue("data"); val sign = signed(r.query.getValue("sign"))
        check(r.query["Action"] == "1" && r.query["LoginStatus"] == "0" && r.body.isEmpty())
        val (k, i) = first(sign, data.length); val (u, p) = String(aes(false, k, i, Crypto.unb64(data))).split("\n")
        return enter(u, p, k, i, sign["h"]!!).let { SimReply(it.first, headers = it.second) }
    }

    private fun sealed(r: SimRequest): SimReply {
        if (r.method != "POST" || kind.json != (r.x.requestURI.rawQuery == "9")) return page(404)
        val f = r.body.split("\r\n").filter { it.isNotEmpty() }.associate { it.substringBefore('=') to it.substringAfter('=') }
        check(f.keys.toList() == if (kind.gcm) listOf("sign", "data", "tag") else listOf("sign", "data")) { "bad body" }
        val data = f.getValue("data"); val sign = signed(f.getValue("sign")); val raw = Crypto.unb64(data) + (f["tag"]?.let { Crypto.unb64(it) } ?: ByteArray(0))
        if ("key" in sign) {
            if (r.cookies.isNotEmpty()) return page(403)
            val (k, i) = first(sign, data.length); val t = String(aes(false, k, i, raw))
            val (u, p) = if (kind.json) Json.obj(t).let { o -> check(o.s("oid") == "/cgi/login" && o.s("operation") == "cgi"); o.o("data")!!.let { check(it.s("Action") == "1"); String(Crypto.unb64(it.s("UserName")!!)) to String(Crypto.unb64(it.s("Passwd")!!)) } }
            else Regex("8\r\n\\[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nUserName=(.*)\r\nPasswd=(.*)\r\n").matchEntire(t)!!.destructured.let { (a, b) -> a to String(Crypto.unb64(b)) }
            val (answer, h) = enter(u, p, k, i, sign["h"]!!)
            return SimReply(if (kind == GdprSimKind.VR1200) answer else seal(k, i, answer), headers = h)
        }
        val s = s
        if (s == null || r.header("TokenID") != s.token || r.cookies["JSESSIONID"] != s.cookie) return page(403)
        check(sign == mapOf("h" to s.hash, "s" to (seq + data.length).toString())) { "bad signature" }
        val t = String(aes(false, s.key, s.iv, raw))
        if (hiccup && hiccups.add(t)) return page(500)
        val answer = if (kind.json) json(Json.obj(t)) else text(t)
        return SimReply(if (answer.isEmpty()) "" else seal(s.key, s.iv, answer))
    }

    // ---- Text requests (MR and VR)

    private fun text(t: String): String {
        val m = Regex("(\\d)\r\n\\[([^#]+)#([\\d,]+)#0,0,0,0,0,0]0,(\\d+)\r\n(.*)\r\n", RegexOption.DOT_MATCHES_ALL).matchEntire(t) ?: error("bad request: $t")
        val (op, oid, stack, count, rest) = m.destructured; val a = rest.split("\r\n").filter { it.isNotEmpty() }; check(a.size == count.toInt())
        asked += oid
        if (op == "7" && oid == "ACT_REBOOT") { reboots++; val old = s; writes += oid; s = null; return "[error]0\n".also { s = old?.let { S(it.key, it.iv, it.hash, "down", "down") } } }
        if (op == "8" && oid == "/cgi/logout") return "[cgi]0\n$.ret=0;\n[error]0\n"
        if (op == "2") {
            writes += "$oid $stack"; val on = a.single().let { check(it.startsWith("enable=")); it == "enable=1" }
            val at = mapOf("LAN_WLAN 1,1,0,0,0,0" to 0, "LAN_WLAN 1,2,0,0,0,0" to 1, "LAN_WLAN_MSSIDENTRY 1,1,1,0,0,0" to 2, "LAN_WLAN_MSSIDENTRY 1,2,1,0,0,0" to 3)["$oid $stack"] ?: return "[error]9003\n"
            if (!ignoreWrites) wifi[at] = on
            return "[error]0\n"
        }
        val rows: List<Pair<String, Map<String, Any?>>> = when ("$op $oid") {
            "1 IGD_DEV_INFO" -> listOf("0,0,0,0,0,0" to mapOf("hardwareVersion" to "Archer VR600 v3", "modelName" to "Archer VR600", "softwareVersion" to "1.1"))
            "1 DAILY_PROC_STAT" -> listOf("0,0,0,0,0,0" to mapOf("CPUUsage" to "12,9,"))
            "1 DAILY_MEM_STAT" -> listOf("0,0,0,0,0,0" to mapOf("total" to 1000, "free" to 250))
            "6 WAN_IP_CONN" -> listOf(
                "1,1,1,0,0,0" to mapOf("enable" to 1, "externalIPAddress" to "0.0.0.0", "name" to "ipoe_1_d", "connectionStatus" to "Connecting", "DNSServers" to "0.0.0.0,0.0.0.0"),
                "2,1,1,0,0,0" to mapOf("enable" to 1, "externalIPAddress" to "41.33.1.2", "name" to "pppoe_0_35", "connectionStatus" to "Connected", "DNSServers" to "8.8.8.8,0.0.0.0"))
            "5 WAN_DSL_INTF_CFG" -> if (kind == GdprSimKind.VR) listOf("1,0,0,0,0,0" to mapOf("status" to "Disabled"), "2,0,0,0,0,0" to mapOf("status" to "Up", "upstreamCurrRate" to 8000, "downstreamCurrRate" to 40000)) else return "[error]9804\n"
            "5 LAN_WLAN" -> listOf("1,1,0,0,0,0" to mapOf("enable" to wifi[0].n, "SSID" to "Home=1", "X_TP_Band" to "2.4GHz"), "1,2,0,0,0,0" to mapOf("enable" to wifi[1].n, "SSID" to "بيت", "X_TP_Band" to "5GHz"))
            "5 LAN_WLAN_GUESTNET" -> listOf("1,1,0,0,0,0" to mapOf("enable" to wifi[2].n, "name" to "wlan1"), "1,2,0,0,0,0" to mapOf("enable" to wifi[3].n, "name" to "wlan6"))
            "5 LAN_HOST_ENTRY" -> devices.mapIndexed { i, d -> "${i + 1},0,0,0,0,0" to mapOf("IPAddress" to d.ip, "MACAddress" to d.mac, "hostName" to d.name.takeIf { it != "UNKNOWN" }.orEmpty(), "X_TP_ConnType" to type(d), "active" to d.online.n) }
            "6 LAN_WLAN_ASSOC_DEV" -> listOf("1,1,1,0,0,0" to mapOf("associatedDeviceMACAddress" to "f4:aa:bb:cc:dd:ee"), "1,1,2,0,0,0" to mapOf("associatedDeviceMACAddress" to "1c:7a:bd:f7:20:0d"))
            "5 STAT_ENTRY" -> devices.filter { it.online }.mapIndexed { i, d -> "${i + 1},0,0,0,0,0" to mapOf("macAddress" to d.mac.uppercase(), "currBytesRx" to d.down, "currBytesTx" to d.up, "totalBytesRx" to d.rx, "totalBytesTx" to d.tx) }
            else -> return "[error]9804\n"
        }
        return rows.joinToString("") { (st, v) -> "[$st]0\n" + v.filter { a.isEmpty() || it.key in a }.map { "${it.key}=${it.value}\n" }.joinToString("") } + "[error]0\n"
    }
    private val Boolean.n get() = if (this) 1 else 0
    private fun type(d: TpDev) = when { d.type == "wired" -> 0; d.type == "2.4G" -> if (d.guest) 2 else 1; else -> if (d.guest) 4 else 3 }

    // ---- JSON requests (EX)

    private fun json(o: Obj): String {
        val op = o.s("operation"); val oid = o.s("oid")!!; val d = o.o("data")!!; val a = d - "stack" - "pstack"
        check(d.s("pstack") == "0,0,0,0,0,0"); asked += oid
        fun ok(v: Any?) = Json.str(linkedMapOf("data" to v, "operation" to op, "oid" to oid, "success" to true))
        val nothing = "{\"success\":true, \"errorcode\":0}"
        if (op == "op" && oid == "ACT_REBOOT") { reboots++; writes += oid; s = s?.let { S(it.key, it.iv, it.hash, "down", "down") }; return nothing }
        if (op == "cgi" && oid == "/cgi/logout") return ""
        if (op == "so") {
            writes += "$oid ${d.s("stack")}"; val (k, v) = a.entries.single(); check(v == "1" || v == "0")
            val at = (d.s("stack")!!.substringBefore(',').toInt() - 1) + mapOf("primaryEnable" to 0, "guestEnable" to 2).getValue(k)
            if (!ignoreWrites) wifi[at] = v == "1"
            return nothing
        }
        if (needsPages && oid in setOf("DEV2_HOST_ENTRY", "DEV2_ADT_WIFI_COMMON", "DEV2_ADT_WAN") && openPage != "/main/networkMap.htm") return nothing
        if (needsPages && oid in setOf("DEV2_PROC_STATUS", "DEV2_MEM_STATUS") && openPage != "/main/status.htm") return nothing
        fun row(stack: String, vararg f: Pair<String, Any?>) = f.filter { a.isEmpty() || it.first in a }.associate { it.first to it.second.toString() } + ("stack" to stack)
        fun hex(m: String) = m.uppercase().replace(':', '-')
        return when ("$op $oid") {
            "go DEV2_DEV_INFO" -> ok(row("0,0,0,0,0,0", "hardwareVersion" to "EX511 v2.0 00000000", "modelName" to "EX511", "softwareVersion" to "0.7.0"))
            "go DEV2_PROC_STATUS" -> ok(row("0,0,0,0,0,0", "CPUUsage" to 47))
            "go DEV2_MEM_STATUS" -> ok(row("0,0,0,0,0,0", "total" to 192780, "free" to 78400))
            "gl DEV2_ADT_WAN" -> ok(listOf(
                row("5,0,0,0,0,0", "enable" to 1, "connIPv4Address" to "41.33.1.2", "name" to "pppoe_gpon_835_2", "connIPv4DnsServer" to "8.8.8.8,1.1.1.1", "serviceType" to "Internet,TR069", "connStatusV4" to "Connected", "X_TP_Uptime" to 2228311),
                row("6,0,0,0,0,0", "enable" to 1, "connIPv4Address" to "10.10.10.2", "name" to "ipoe_gpon_836_3_s", "connIPv4DnsServer" to "", "serviceType" to "IPTV", "connStatusV4" to "Connected", "X_TP_Uptime" to 2228315)))
            "gl DEV2_ADT_WIFI_COMMON" -> ok(listOf(
                row("1,0,0,0,0,0", "band" to "2.4GHz", "bandwidth" to "Auto", "currentBandwidth" to "20MHz", "autoChannel" to 1, "channel" to 1, "primaryEnable" to wifi[0].n, "primarySSID" to "بيت", "primarySSIDAdvertise" to 1, "primaryModeEnabled" to "WPA2-Personal", "primaryPSK" to "", "guestEnable" to wifi[2].n),
                row("2,0,0,0,0,0", "band" to "5GHz", "bandwidth" to "80MHz", "currentBandwidth" to "80MHz", "autoChannel" to 0, "channel" to 44, "primaryEnable" to wifi[1].n, "primarySSID" to "Home_5G", "primarySSIDAdvertise" to 0, "primaryModeEnabled" to "WPA3-Personal", "primaryPSK" to "", "guestEnable" to wifi[3].n)))
            "gl DEV2_HOST_ENTRY" -> if (meshOnly) nothing else ok(devices.mapIndexed { i, x -> row("${i + 1},0,0,0,0,0", "active" to x.online.n, "X_TP_LanConnType" to type(x), "physAddress" to hex(x.mac), "IPAddress" to x.ip, "hostName" to x.name) })
            "gl DEV2_ADT_WIFI_CLIENT" -> ok(listOf(row("1,0,0,0,0,0", "MACAddress" to "F4:AA:BB:CC:DD:EE", "signalStrength" to -53)))
            "gl DEV2_WIFI_APDEV_ASSOCDEV" -> ok(devices.filter { it.type != "wired" }.mapIndexed { i, x -> row("1,${if (x.type == "5G") 2 else 1},${if (x.guest) 2 else 1},$i,0,0", "X_TP_HostName" to x.name, "X_TP_IPAddress" to x.ip, "MACAddress" to x.mac.uppercase(), "active" to x.online.n, "lastDataDownlinkRate" to 866000, "lastDataUplinkRate" to 433000) })
            "gl DEV2_WIFI_APDEV_ETHASSOCDEV" -> ok(devices.filter { it.type == "wired" }.map { x -> row("1,1,0,0,0,0", "X_TP_HostName" to x.name, "IPAddress" to x.ip, "MACAddress" to x.mac.uppercase(), "active" to 1, "associationTime" to "2020-01-01T00:00:00Z", "downSpeed" to 10) })
            else -> nothing
        }
    }
}
