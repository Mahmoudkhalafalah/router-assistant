package ra.sim

import ra.*
import ra.net.Crypto

/** MiWiFi. [modern]: SHA-256 sign-in, a device type table on the home page and one request for all bands. */
class XiaomiSim(val password: String = "test-pass-1", val modern: Boolean = true) : Sim() {
    class Client(val mac: String, var name: String?, val ip: String, val type: Int, var online: Boolean = true, var wan: Int = 1, var up: Long = 0, var down: Long = 0, val isap: Int = 0)
    class Band(val ifname: String, var ssid: String, var pwd: String, var on: Int = 1, var enc: String = "psk2", var channel: Int = 0, var bw: Int = 0, var hidden: Int = 0, var txpwr: String = "max", val channels: List<Int>, val widths: List<String>, val live: Int)

    private val w = if (modern) listOf(1, 2, 3) else listOf(0, 1, 2)
    val clients = mutableListOf(
        Client("A4:5E:60:11:22:33", "هاتف سارة", "192.168.31.20", w[2]), Client("DA:A1:19:00:00:01", null, "192.168.31.21", w[1]),
        Client("00:11:32:AA:BB:CC", "nas", "192.168.31.10", w[0]), Client("3C:52:82:01:02:03", "old-laptop", "192.168.31.30", w[1], online = false),
        Client("50:D2:F5:00:00:09", "Living room node", "192.168.31.2", w[0], isap = 8)
    )
    val bands = linkedMapOf(
        "wl1" to Band("wl1", "بيت أحمد", "old-wifi-pass", channels = (1..13).toList(), widths = listOf("20", "40"), live = 6),
        "wl0" to Band("wl0", "Home_5G", "old-wifi-pass", channel = 44, bw = 80, channels = listOf(36, 40, 44, 48, 52, 149), widths = listOf("20", "40", "80", "160"), live = 44)
    )
    val guest = Band("wl14", "Visitors", "guest-pass", on = 0, channels = emptyList(), widths = emptyList(), live = 0)
    var bsd = 0; var token: String? = null; var logins = 0; var failures = 0; var ignoreChanges = false; var reboots = 0; var uptime = 5573.27; var lastNonce = 0L; var confirms = 0
    private val key = "a2ffa5c9be07488bbb04a3a47d3c5f6a"; private val dev = "11:22:33:44:55:66"

    fun advance(seconds: Int) { uptime += seconds; for (c in clients) if (c.online) { c.down += 1000L * seconds; c.up += 100L * seconds } }
    private fun json(v: Any?) = SimReply(Json.str(v), type = "application/json")
    private fun page(s: String) = SimReply("<!DOCTYPE html><html><script>$s</script></html>")

    override fun handle(r: SimRequest): SimReply {
        when (r.path) {
            "/cgi-bin/luci/api/xqsystem/init_info" -> return json(mapOf("code" to 0, "inited" to 1, "hardware" to if (modern) "RD08" else "R3L", "romversion" to "1.1.26", "newEncryptMode" to if (modern) 1 else null, "isRedmi" to 0) + if (modern) mapOf("displayName" to "Xiaomi路由器BE6500 Pro") else emptyMap())
            "/cgi-bin/luci/web" -> return page("var Encrypt = { key: '$key', iv: '64312937936713' }; var deviceId = '$dev';")
            "/cgi-bin/luci/api/xqsystem/login" -> return login(r)
        }
        val m = Regex("^/cgi-bin/luci/;stok=(\\w+)/(api|web)/(.+)$").find(r.path) ?: return SimReply("Not found", 404)
        val (stok, kind, what) = m.destructured
        if (token == null || stok != token) return if (kind == "api") json(mapOf("code" to 401, "msg" to "Invalid token")) else page("location='/cgi-bin/luci/web'")
        if (kind == "web") return when (what) {
            "home" -> page(if (modern) "var typeDict = {\n[\"mesh\"] : 0,\n[\"wired\"] : 1,\n[\"2g\"] : 2,\n[\"5g\"] : 3,\n[\"5gGame\"] : 4,\n[\"guest\"] : 7\n};" else "var x = 1;")
            "setting/wifi" -> page(if (modern) "var requestData = {}; requestData['user_confirm'] = 0; $.ajax({url: '/cgi-bin/luci/;stok=$stok/api/xqnetwork/set_all_wifi', type: 'POST'})" else "$.getJSON('/cgi-bin/luci/;stok=$stok/api/xqnetwork/set_wifi', d)")
            "logout" -> { token = null; page("") }
            else -> SimReply("Not found", 404)
        }
        val ok = mapOf("code" to 0)
        return when (what) {
            "misystem/status" -> json(ok + mapOf(
                "dev" to clients.filter { it.online }.map { mapOf("mac" to it.mac, "download" to "${it.down}", "upload" to "${it.up}", "downspeed" to "1000", "upspeed" to "100", "online" to "60", "devname" to it.name) },
                "mem" to mapOf("usage" to 0.38, "total" to "64 M"), "cpu" to mapOf("core" to 1, "load" to 0.3267), "upTime" to "$uptime", "count" to mapOf("all" to clients.size, "online" to clients.count { it.online }),
                "hardware" to mapOf("platform" to "R3L", "version" to "2.8.50"),
                "wan" to mapOf("downspeed" to "9000", "upspeed" to "436000", "download" to "${8_000_000_000L + clients.sumOf { it.down }}", "upload" to "${1_000_000_000L + clients.sumOf { it.up }}")))
            "misystem/devicelist" -> json(ok + mapOf("mac" to "00:00:00:00:00:01", "list" to clients.map { c -> mapOf("mac" to c.mac, "oname" to (c.name ?: ""), "name" to (c.name ?: ""), "isap" to c.isap, "online" to if (c.online) 1 else 0, "type" to c.type,
                "authority" to mapOf("wan" to c.wan), "ip" to if (c.online) listOf(mapOf("ip" to c.ip, "active" to 1, "online" to "661", "downspeed" to "67000", "upspeed" to "94000")) else emptyList(), "statistics" to mapOf("downspeed" to "67000", "upspeed" to "94000", "online" to "661")) }))
            "xqnetwork/pppoe_status" -> json(ok + mapOf("proto" to "pppoe", "dns" to listOf("8.8.8.8", "1.1.1.1"), "status" to 2, "gw" to "10.0.0.1", "ip" to mapOf("address" to "100.64.1.9", "mask" to "255.255.255.255")))
            "xqnetwork/wan_info" -> json(ok + mapOf("info" to mapOf("uptime" to 5000, "details" to mapOf("wanType" to "pppoe"), "ipv4" to listOf(mapOf("ip" to "100.64.1.9")))))
            "xqnetwork/wifi_detail_all" -> json(ok + mapOf("bsd" to bsd, "info" to bands.values.map(::row)))
            "xqnetwork/wifi_diag_detail_all" -> json(ok + mapOf("info" to (bands.values + guest).map(::row)))
            "xqsystem/set_mac_filter" -> {
                val c = clients.firstOrNull { it.mac == r.query["mac"] }; val v = r.query["wan"]?.toIntOrNull()
                if (r.method != "GET" || c == null || v !in 0..1) return json(mapOf("code" to 1523, "msg" to "bad"))
                if (!ignoreChanges) c.wan = v!!; json(ok)
            }
            "xqnetwork/set_all_wifi" -> if (r.method == "POST" && modern) setAll(r.form) else json(mapOf("code" to 1523))
            "xqnetwork/set_wifi" -> if (r.method == "GET" && !modern) setOne(r.query) else json(mapOf("code" to 1523))
            "xqsystem/reboot" -> { if (r.query["client"] != "web") return json(mapOf("code" to 1523)); reboots++; token = null; json(ok + mapOf("lanIp" to listOf(mapOf("ip" to "192.168.31.1")))) }
            else -> SimReply("Not found", 404)
        }
    }

    private fun login(r: SimRequest): SimReply {
        logins++
        val f = r.form; val h: (String) -> String = if (modern) Crypto::sha256Hex else Crypto::sha1Hex
        val n = f["nonce"] ?: ""; val p = n.split("_")
        if (r.method != "POST" || f["username"] != "admin" || f["logtype"] != "2" || p.size != 4 || p[0] != "0" || p[1] != dev || p[2].toLong() <= lastNonce) return json(mapOf("code" to 1582, "msg" to "nonce"))
        lastNonce = p[2].toLong()
        if (failures >= 4) return json(mapOf("code" to 403, "msg" to "locked"))
        if (f["password"] != h(n + h(password + key))) { failures++; return json(mapOf("code" to 401, "msg" to "not auth")) }
        failures = 0; token = Crypto.md5Hex("t$logins"); return json(mapOf("code" to 0, "token" to token, "url" to "/cgi-bin/luci/;stok=$token/web/home"))
    }

    private fun row(b: Band) = mapOf(
        "ifname" to b.ifname, "ssid" to b.ssid, "password" to b.pwd, "encryption" to b.enc, "status" to "${b.on}", "hidden" to "${b.hidden}", "txpwr" to b.txpwr, "channel" to "${b.channel}", "bandwidth" to "${b.bw}", "txbf" to "3", "weakenable" to "0",
        "channelInfo" to mapOf("channel" to if (b.channel == 0) b.live else b.channel, "bandwidth" to "${b.bw}", "bandList" to b.widths), "available_channels" to (listOf(0) + b.channels).map { mapOf("c" to it, "b" to b.widths) })

    private val names = listOf("on", "ssid", "encryption", "channel", "bandwidth", "hidden", "txpwr", "pwd")
    private fun put(b: Band, f: (String) -> String) {
        if (ignoreChanges) return
        b.on = f("on").toInt(); b.ssid = f("ssid"); b.enc = f("encryption"); b.channel = f("channel").toInt(); b.bw = f("bandwidth").toInt(); b.hidden = f("hidden").toInt(); b.txpwr = f("txpwr"); b.pwd = f("pwd")
    }
    private fun setAll(f: Map<String, String>): SimReply {
        val both = f["bsd"] == "0"
        val want = names.map { it + "1" } + (if (both) names.map { it + "2" } + "user_confirm" else emptyList()) + "bsd"
        if (f.keys != want.toSet()) return json(mapOf("code" to 1523, "msg" to "fields"))
        if (both && f["channel2"] == "52" && f["user_confirm"] != "1") { confirms++; return json(mapOf("code" to 0, "need_confirm" to 1)) }
        put(bands["wl1"]!!) { f[it + "1"]!! }
        if (both) put(bands["wl0"]!!) { f[it + "2"]!! } else if (!ignoreChanges) bands["wl0"]!!.let { it.ssid = f["ssid1"]!!; it.pwd = f["pwd1"]!!; it.on = f["on1"]!!.toInt() }
        return json(mapOf("code" to 0, "cac_time" to 0))
    }
    private fun setOne(f: Map<String, String>): SimReply {
        val b = when (f["wifiIndex"]) { "1" -> bands["wl1"]!!; "2" -> bands["wl0"]!!; else -> return json(mapOf("code" to 1523)) }
        if (!f.keys.containsAll(names + listOf("txbf", "weakenable"))) return json(mapOf("code" to 1523))
        put(b) { f[it]!! }; return json(mapOf("code" to 0))
    }
}
