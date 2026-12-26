package ra.sim

import ra.*

/** OpenWrt with LuCI: ubus over HTTP, per-session staging of settings, and apply with take-back unless confirmed. */
class OpenWrtSim(val password: String = "test-pass-1", val usageTool: Boolean = false, val readOnly: Boolean = false) : Sim() {
    class Client(val mac: String, var name: String?, val ip: String, var on: String?, var up: Long = 0, var down: Long = 0)
    class Session(val staged: LinkedHashMap<String, MutableList<List<Any?>>> = LinkedHashMap())

    val clients = mutableListOf(
        Client("A4:5E:60:11:22:33", "هاتف سارة", "192.168.1.20", "phy1-ap0"), Client("DA:A1:19:00:00:01", null, "192.168.1.21", "phy0-ap0"),
        Client("00:11:32:AA:BB:CC", "nas", "192.168.1.10", null), Client("3C:52:82:01:02:03", "old-laptop", "192.168.1.30", null)
    )
    val sessions = LinkedHashMap<String, Session>()
    var logins = 0; var ignoreChanges = false; var refuseConfirm = false; var reboots = 0; var clock = 1000L
    private var pending: Triple<String, Map<String, LinkedHashMap<String, LinkedHashMap<String, Any?>>>, Long>? = null
    private var ids = 0
    val config: LinkedHashMap<String, LinkedHashMap<String, LinkedHashMap<String, Any?>>> = linkedMapOf(
        "wireless" to linkedMapOf(
            "radio0" to sec("wifi-device", "band" to "2g", "channel" to "auto", "htmode" to "HT20"), "radio1" to sec("wifi-device", "band" to "5g", "channel" to "36", "htmode" to "HE80"),
            "default_radio0" to sec("wifi-iface", "device" to "radio0", "network" to "lan", "mode" to "ap", "ssid" to "بيت أحمد", "encryption" to "psk2", "key" to "old-wifi-pass"),
            "default_radio1" to sec("wifi-iface", "device" to "radio1", "network" to "lan", "mode" to "ap", "ssid" to "Home-5G", "encryption" to "sae-mixed+ccmp", "key" to "old-wifi-pass"),
            "wifinet2" to sec("wifi-iface", "device" to "radio0", "network" to "guest", "mode" to "ap", "ssid" to "Visitors", "encryption" to "none", "disabled" to "1"),
            "uplink" to sec("wifi-iface", "device" to "radio1", "network" to "wwan", "mode" to "sta", "ssid" to "Neighbour", "encryption" to "psk2", "key" to "not-ours")
        ),
        "firewall" to linkedMapOf(
            "cfg02dc81" to sec("zone", "name" to "lan", "network" to listOf("lan")), "cfg03dc81" to sec("zone", "name" to "wan", "network" to listOf("wan", "wan6")),
            "cfg0692bd" to sec("rule", "name" to "Kids tablet", "src" to "lan", "dest" to "wan", "src_mac" to listOf("00:11:32:AA:BB:CC"), "target" to "REJECT", "enabled" to "0")
        )
    )
    private fun sec(type: String, vararg o: Pair<String, Any?>) = linkedMapOf<String, Any?>(".type" to type, ".anonymous" to false, *o)

    fun advance(seconds: Int) { clock += seconds; for (c in clients) if (c.on != null) { c.down += 1000L * seconds; c.up += 100L * seconds }; expire() }
    private fun expire() { pending?.let { if (System.currentTimeMillis() > it.third) { it.second.forEach { (k, v) -> config[k] = v }; pending = null } } }

    private val acls: Map<String, Any?> get() = mapOf(
        "access-group" to mapOf("luci-base" to listOf("read")),
        "ubus" to mapOf(
            "system" to if (readOnly) listOf("board", "info") else listOf("board", "info", "reboot"), "luci-rpc" to listOf("get*"), "luci" to listOf("getFeatures"), "network.interface" to listOf("dump"),
            "iwinfo" to listOf("assoclist", "freqlist"), "uci" to if (readOnly) listOf("changes", "get") else listOf("changes", "get", "add", "apply", "confirm", "delete", "order", "rename", "set"), "session" to listOf("access", "login")
        ),
        "uci" to mapOf("wireless" to if (readOnly) listOf("read") else listOf("read", "write"), "firewall" to if (readOnly) listOf("read") else listOf("read", "write")),
        "file" to if (usageTool) mapOf("/usr/libexec/nlbwmon-action download *" to listOf("exec")) else emptyMap<String, Any?>()
    )
    @Suppress("UNCHECKED_CAST")
    private fun allowed(scope: String, o: String, f: String) = (acls[scope] as Map<String, List<String>>)[o]?.any { it == f || it.endsWith("*") && f.startsWith(it.dropLast(1)) } == true

    override fun handle(r: SimRequest): SimReply {
        expire()
        if (r.method == "GET" && r.path == "/cgi-bin/luci/") return SimReply("""<html><title>OpenWrt - LuCI</title><form method="post"><input name="luci_username"><input type="password" name="luci_password"></form></html>""", 403)
        if (r.method == "GET" && r.path == "/cgi-bin/luci/admin/logout") { sessions.remove(r.cookies["sysauth_http"]); return SimReply("", 302, headers = listOf("Location" to "/cgi-bin/luci/")) }
        if (r.method == "POST" && r.path == "/cgi-bin/cgi-exec") {
            if (r.form["sessionid"] !in sessions || !usageTool) return SimReply("Command permission denied", 403)
            if (r.form["command"] != "/usr/libexec/nlbwmon-action download -g mac") return SimReply("bad command", 500)
            return SimReply(Json.str(mapOf("columns" to listOf("mac", "conns", "rx_bytes", "rx_pkts", "tx_bytes", "tx_pkts"), "data" to clients.map { listOf(it.mac.lowercase(), 3, 5_000_000 + it.down, 9, 700_000 + it.up, 9) })), type = "application/json")
        }
        if (r.path != "/ubus") return SimReply("Not found", 404)
        if (r.method != "POST" || r.header("Content-Type") != "application/json") return SimReply("", 405)
        val q = Json.obj(r.body)
        fun err(code: Int, m: String) = SimReply(Json.str(mapOf("jsonrpc" to "2.0", "id" to q["id"], "error" to mapOf("code" to code, "message" to m))), type = "application/json")
        fun ok(code: Int, v: Any?) = SimReply(Json.str(mapOf("jsonrpc" to "2.0", "id" to q["id"], "result" to if (v == null) listOf(code) else listOf(code, v))), type = "application/json")
        if (q.s("jsonrpc") != "2.0" || q.s("method") != "call") return err(-32600, "Invalid request")
        val p = q.a("params"); if (p?.size != 4) return err(-32602, "Invalid parameters")
        val sid = p[0] as String; val o = p[1] as String; val f = p[2] as String
        @Suppress("UNCHECKED_CAST") val a = p[3] as Obj
        if (o == "session" && f == "login") {
            logins++
            if (a.s("username") != "root" || a.s("password") != password) return ok(6, null)
            val id = "%032x".format(0xabc0 + logins); sessions[id] = Session()
            return ok(0, mapOf("ubus_rpc_session" to id, "timeout" to 300, "expires" to 299, "acls" to acls, "data" to mapOf("username" to "root")))
        }
        val ses = sessions[sid]
        if (ses == null || !allowed("ubus", o, f)) return err(-32002, "Access denied")
        val (code, v) = when ("$o.$f") {
            "system.board" -> 0 to mapOf("hostname" to "OpenWrt", "model" to "GL.iNet GL-MT3000", "board_name" to "glinet,gl-mt3000", "release" to mapOf("distribution" to "OpenWrt", "version" to "23.05.5", "revision" to "r24106"))
            "system.info" -> 0 to mapOf("uptime" to clock, "load" to listOf(1000, 2000, 3000), "memory" to mapOf("total" to 500_000_000, "free" to 100_000_000, "available" to 200_000_000))
            "system.reboot" -> { reboots++; sessions.clear(); 0 to null }
            "luci.getFeatures" -> 0 to mapOf("firewall4" to true, "hostapd" to mapOf("sae" to true))
            "network.interface.dump" -> 0 to mapOf("interface" to listOf(
                mapOf("interface" to "loopback", "up" to true, "proto" to "static", "l3_device" to "lo", "ipv4-address" to listOf(mapOf("address" to "127.0.0.1", "mask" to 8)), "route" to emptyList<Any>()),
                mapOf("interface" to "lan", "up" to true, "proto" to "static", "l3_device" to "br-lan", "ipv4-address" to listOf(mapOf("address" to "192.168.1.1", "mask" to 24)), "route" to emptyList<Any>()),
                mapOf("interface" to "wan", "up" to true, "uptime" to clock - 60, "proto" to "pppoe", "l3_device" to "pppoe-wan", "ipv4-address" to listOf(mapOf("address" to "100.64.1.9", "mask" to 32)), "route" to listOf(mapOf("target" to "0.0.0.0", "mask" to 0, "nexthop" to "100.64.0.1")), "dns-server" to listOf("8.8.8.8", "1.1.1.1"))))
            "luci-rpc.getNetworkDevices" -> 0 to mapOf(
                "br-lan" to mapOf("name" to "br-lan", "mac" to "94:83:C4:00:00:01", "stats" to mapOf("rx_bytes" to 5, "tx_bytes" to 6)),
                "pppoe-wan" to mapOf("name" to "pppoe-wan", "stats" to mapOf("rx_bytes" to 9_000_000_000L + clients.sumOf { it.down }, "tx_bytes" to 800_000_000L + clients.sumOf { it.up })))
            "luci-rpc.getHostHints" -> 0 to (clients.associate { it.mac to mapOf("ipaddrs" to listOf(it.ip), "ip6addrs" to emptyList<String>()) + (it.name?.let { n -> mapOf("name" to n) } ?: emptyMap()) } +
                mapOf("94:83:C4:00:00:01" to mapOf("ipaddrs" to listOf("192.168.1.1"), "name" to "OpenWrt"), "00:00:5E:00:01:01" to mapOf("ipaddrs" to listOf("100.64.0.1"), "ip6addrs" to emptyList<String>())))
            "luci-rpc.getDHCPLeases" -> 0 to mapOf("dhcp_leases" to clients.filter { it.name != "nas" }.map { mapOf("expires" to 40000, "macaddr" to it.mac, "ipaddr" to it.ip) + (it.name?.let { n -> mapOf("hostname" to n) } ?: emptyMap()) }, "dhcp6_leases" to emptyList<Any>())
            "luci-rpc.getWirelessDevices" -> 0 to mapOf("radio0" to radio("radio0", 2437, 6, listOf("HT20", "HT40", "HE20", "HE40"), "phy0"), "radio1" to radio("radio1", 5180, 36, listOf("HT20", "HE20", "HE40", "HE80", "HE160"), "phy1"))
            "iwinfo.assoclist" -> 0 to mapOf("results" to clients.filter { it.on == a.s("device") }.map { mapOf("mac" to it.mac, "signal" to -58, "noise" to 4294967201L, "connected_time" to clock, "inactive" to 10,
                "rx" to mapOf("bytes" to it.up, "rate" to 6000), "tx" to mapOf("bytes" to it.down, "rate" to 866700)) })
            "iwinfo.freqlist" -> 0 to mapOf("results" to if (a.s("device")!!.startsWith("phy0")) (1..13).map { mapOf("band" to 2, "channel" to it, "mhz" to 2407 + 5 * it, "restricted" to (it > 11)) } else listOf(36, 40, 44, 48, 149).map { mapOf("band" to 5, "channel" to it, "mhz" to 5000 + 5 * it, "restricted" to false) })
            else -> if (o == "uci") uci(f, a, sid, ses) else return err(-32000, "Object not found")
        }
        return ok(code, v)
    }

    private fun radio(name: String, mhz: Int, ch: Int, modes: List<String>, phy: String): Map<String, Any?> {
        val w = config["wireless"]!!
        return mapOf("up" to true, "config" to mapOf("band" to w[name]!!["band"]), "iwinfo" to mapOf("channel" to ch, "frequency" to mhz, "htmodes" to modes),
            "interfaces" to w.filterValues { it["device"] == name && it["disabled"] != "1" }.entries.mapIndexed { i, (k, s) -> mapOf("section" to k, "ifname" to if (s["mode"] == "sta") "$phy-sta0" else "$phy-ap$i", "config" to mapOf("mode" to s["mode"], "ssid" to s["ssid"]), "iwinfo" to mapOf("frequency" to mhz)) })
    }

    private fun copy(c: String) = LinkedHashMap(config[c]!!.mapValues { LinkedHashMap(it.value) })
    private fun view(c: String, s: Session): LinkedHashMap<String, LinkedHashMap<String, Any?>> {
        val v = copy(c)
        for (d in s.staged[c] ?: emptyList<List<Any?>>()) {
            val sec = d[1] as String
            when (d[0]) { "add" -> v[sec] = linkedMapOf(".type" to d[2], ".anonymous" to false); "set" -> v[sec]!![d[2] as String] = d[3]; "remove" -> if (d.size == 2) v.remove(sec) else v[sec]!!.remove(d[2]) }
        }
        return v
    }

    @Suppress("UNCHECKED_CAST")
    private fun uci(f: String, a: Obj, sid: String, s: Session): Pair<Int, Any?> {
        if (f == "apply") {
            if (a["rollback"] == true && pending != null) return 6 to null
            if (a["rollback"] != true || a["timeout"] !is Long) return 2 to null
            val before = s.staged.keys.associateWith { copy(it) }
            if (!ignoreChanges) { for (c in s.staged.keys.toList()) config[c] = view(c, s); s.staged.clear() } else s.staged.clear()
            pending = Triple(sid, before, System.currentTimeMillis() + (a["timeout"] as Long) * 1000)
            return 0 to null
        }
        if (f == "confirm") { val p = pending ?: return 5 to null; if (refuseConfirm) return 1 to null; if (p.first != sid) return 6 to null; pending = null; return 0 to null }
        val c = a.s("config") ?: return 2 to null
        val write = f in setOf("set", "add", "delete")
        if (!allowed("uci", c, if (write) "write" else "read")) return 6 to null
        if (c !in config) return 4 to null
        val log = s.staged.getOrPut(c) { ArrayList() }; val now = view(c, s); val sec = a.s("section")
        return when (f) {
            "get" -> 0 to mapOf("values" to now)
            "changes" -> 0 to mapOf("changes" to log)
            "set" -> { if (sec !in now) return 4 to null; (a["values"] as Obj).forEach { (k, v) -> if (v !is String && v !is List<*>) return 2 to null; log += listOf("set", sec, k, v) }; 0 to null }
            "add" -> { val n = a.s("name") ?: "new${++ids}"; if (!n.matches(Regex("\\w+")) || a.s("type") == null) return 2 to null; log += listOf("add", n, a.s("type")); (a["values"] as? Obj)?.forEach { (k, v) -> log += listOf("set", n, k, v) }; 0 to mapOf("section" to n) }
            "delete" -> {
                if (sec !in now) return 4 to null
                val opts = a.a("options"); if (opts == null) log += listOf("remove", sec) else for (x in opts) { if (x !in now[sec]!!) return 4 to null; log += listOf("remove", sec, x) }
                0 to null
            }
            else -> 3 to null
        }
    }
}
