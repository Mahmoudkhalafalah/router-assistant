package ra.sim

import ra.*
import ra.net.Crypto

/** RouterOS 7 REST. [classic] has the older "wireless" package instead of the newer "wifi" one. All values are strings, as on the router. */
class MikroTikSim(var password: String = "test-pass-1", val classic: Boolean = false, val readOnly: Boolean = false) : Sim() {
    private var ids = 0x20
    private fun rec(vararg p: Pair<String, String>) = linkedMapOf(*p)
    val menus: LinkedHashMap<String, MutableList<LinkedHashMap<String, String>>> = linkedMapOf(
        "ip/dhcp-server/lease" to mutableListOf(
            rec(".id" to "*1", "address" to "192.168.88.20", "mac-address" to "A4:5E:60:11:22:33", "host-name" to "Galaxy", "comment" to "هاتف سارة", "status" to "bound", "active-address" to "192.168.88.20", "active-mac-address" to "A4:5E:60:11:22:33", "dynamic" to "false", "disabled" to "false"),
            rec(".id" to "*2", "address" to "192.168.88.21", "mac-address" to "DA:A1:19:00:00:01", "status" to "bound", "active-address" to "192.168.88.21", "active-mac-address" to "DA:A1:19:00:00:01", "dynamic" to "true", "disabled" to "false"),
            rec(".id" to "*3", "address" to "192.168.88.10", "mac-address" to "00:11:32:AA:BB:CC", "host-name" to "nas", "status" to "bound", "active-address" to "192.168.88.10", "active-mac-address" to "00:11:32:AA:BB:CC", "dynamic" to "true", "disabled" to "false"),
            rec(".id" to "*4", "address" to "192.168.88.30", "mac-address" to "3C:52:82:01:02:03", "host-name" to "old-laptop", "status" to "waiting", "dynamic" to "false", "disabled" to "false")),
        "interface/bridge/host" to mutableListOf(rec(".id" to "*1", "mac-address" to "48:8F:5A:00:00:01", "on-interface" to "bridge", "local" to "true"), rec(".id" to "*2", "mac-address" to "00:11:32:AA:BB:CC", "on-interface" to "ether3", "local" to "false"), rec(".id" to "*3", "mac-address" to "A4:5E:60:11:22:33", "on-interface" to "w5", "local" to "false")),
        "interface" to mutableListOf(rec(".id" to "*1", "name" to "ether1", "type" to "ether", "rx-byte" to "1", "tx-byte" to "2"), rec(".id" to "*3", "name" to "ether3", "type" to "ether", "rx-byte" to "1", "tx-byte" to "2"), rec(".id" to "*9", "name" to "pppoe-out1", "type" to "pppoe-out", "rx-byte" to "9000000000", "tx-byte" to "800000000")),
        "interface/pppoe-client" to mutableListOf(rec(".id" to "*9", "name" to "pppoe-out1", "interface" to "ether1", "disabled" to "false", "running" to "true")),
        "ip/dhcp-client" to mutableListOf(),
        "ip/address" to mutableListOf(rec(".id" to "*1", "address" to "192.168.88.1/24", "interface" to "bridge", "disabled" to "false"), rec(".id" to "*2", "address" to "100.64.1.9/32", "interface" to "pppoe-out1", "disabled" to "false")),
        "ip/route" to mutableListOf(rec(".id" to "*1", "dst-address" to "0.0.0.0/0", "gateway" to "pppoe-out1", "immediate-gw" to "pppoe-out1", "active" to "true"), rec(".id" to "*2", "dst-address" to "192.168.88.0/24", "gateway" to "bridge", "active" to "true")),
        "ip/firewall/filter" to mutableListOf(
            rec(".id" to "*F0", "chain" to "forward", "action" to "passthrough", "comment" to "special dummy rule to show fasttrack counters", "dynamic" to "true", "disabled" to "false"),
            rec(".id" to "*1", "chain" to "input", "action" to "accept", "comment" to "defconf", "dynamic" to "false", "disabled" to "false"),
            rec(".id" to "*8", "chain" to "forward", "action" to "fasttrack-connection", "comment" to "defconf: fasttrack", "dynamic" to "false", "disabled" to "false"),
            rec(".id" to "*9", "chain" to "forward", "action" to "drop", "src-mac-address" to "00:11:32:AA:BB:CC", "comment" to "Block by dad", "dynamic" to "false", "disabled" to "false")),
        "ipv6/firewall/filter" to mutableListOf(rec(".id" to "*1", "chain" to "forward", "action" to "accept", "dynamic" to "false", "disabled" to "false")),
        "ip/firewall/connection" to mutableListOf(rec(".id" to "*A1", "src-address" to "192.168.88.20:50000", "dst-address" to "1.1.1.1:443"), rec(".id" to "*A2", "src-address" to "192.168.88.10:50000", "dst-address" to "1.1.1.1:443"))
    ).apply {
        if (classic) {
            put("interface/wireless", mutableListOf(
                rec(".id" to "*5", "name" to "w2", "ssid" to "بيت أحمد", "mode" to "ap-bridge", "band" to "2ghz-b/g/n", "frequency" to "auto", "channel-width" to "20mhz", "security-profile" to "default", "hide-ssid" to "false", "wps-mode" to "push-button", "disabled" to "false"),
                rec(".id" to "*6", "name" to "w5", "ssid" to "Home5", "mode" to "ap-bridge", "band" to "5ghz-a/n/ac", "frequency" to "5180", "channel-width" to "20/40/80mhz-XXXX", "security-profile" to "default", "hide-ssid" to "false", "wps-mode" to "disabled", "disabled" to "false")))
            put("interface/wireless/security-profiles", mutableListOf(rec(".id" to "*0", "name" to "default", "default" to "true", "mode" to "dynamic-keys", "authentication-types" to "wpa2-psk", "wpa-pre-shared-key" to "", "wpa2-pre-shared-key" to "old-wifi-pass", "group-key-update" to "5m")))
            put("interface/wireless/registration-table", mutableListOf(rec(".id" to "*1", "interface" to "w5", "mac-address" to "A4:5E:60:11:22:33", "ap" to "false", "bytes" to "0,0", "signal-strength" to "-52dBm@6Mbps", "tx-rate" to "866.6Mbps-80MHz/2S/SGI", "uptime" to "1h2m3s", "last-ip" to "192.168.88.20")))
        } else {
            put("interface/wifi", mutableListOf(
                rec(".id" to "*5", "name" to "w2", "configuration.ssid" to "بيت أحمد", "configuration.mode" to "ap", "channel.band" to "2ghz-ax", "channel.width" to "20mhz", "security.authentication-types" to "wpa2-psk,wpa3-psk", "security.passphrase" to "old-wifi-pass", "disabled" to "false", "running" to "true"),
                rec(".id" to "*6", "name" to "w5", "configuration.ssid" to "Home5", "configuration.mode" to "ap", "channel.frequency" to "5180", "channel.width" to "20/40/80mhz", "security.authentication-types" to "wpa2-psk", "security.passphrase" to "old-wifi-pass", "security.wps" to "disable", "disabled" to "false", "running" to "true"),
                rec(".id" to "*7", "name" to "guest", "configuration.ssid" to "Visitors", "master-interface" to "w2", "security.authentication-types" to "", "disabled" to "true")))
            put("interface/wifi/radio", mutableListOf(rec(".id" to "*1", "interface" to "w2", "2g-channels" to (1..13).joinToString(",") { "${2407 + 5 * it}" }), rec(".id" to "*2", "interface" to "w5", "5g-channels" to "5180,5200,5220,5240,5260,5745")))
            put("interface/wifi/registration-table", mutableListOf(rec(".id" to "*1", "interface" to "w5", "ssid" to "Home5", "mac-address" to "A4:5E:60:11:22:33", "uptime" to "1h2m3s", "signal" to "-52", "band" to "5ghz-ax", "tx-rate" to "866700000", "rx-rate" to "6000000", "bytes" to "0,0", "tx-bits-per-second" to "2000000", "rx-bits-per-second" to "64000")))
        }
    }
    var refusals = 0; var ignoreChanges = false; var reboots = 0
    fun advance(seconds: Int) { val r = menus[if (classic) "interface/wireless/registration-table" else "interface/wifi/registration-table"]!!; for (x in r) { val (a, b) = x["bytes"]!!.split(",").map { it.toLong() }; x["bytes"] = "${a + 1000L * seconds},${b + 100L * seconds}" } }

    private fun json(v: Any?, code: Int = 200) = SimReply(Json.str(v), code, "application/json")
    private fun err(code: Int, m: String, d: String? = null) = json(mapOf("error" to code, "message" to m) + if (d != null) mapOf("detail" to d) else emptyMap(), code)
    private fun norm(v: Any?): String = when (v) { true, "yes" -> "true"; false, "no" -> "false"; else -> v.toString() }

    override fun handle(r: SimRequest): SimReply {
        if (!r.path.startsWith("/rest/")) return if (r.path == "/") SimReply("<html><title>RouterOS router configuration page</title></html>") else SimReply("", 404)
        val auth = r.header("Authorization")
        if (auth != "Basic " + Crypto.b64("admin:$password".toByteArray())) { if (auth != null) refusals++; return err(401, "Unauthorized") }
        val path = r.path.removePrefix("/rest/"); val menu = path.substringBefore("/*"); val id = if ("/*" in path) "*" + path.substringAfter("/*") else null
        if (r.method == "GET" && path == "system/resource") return json(mapOf("uptime" to "1w2d3h4m5s", "version" to "7.24.4 (stable)", "board-name" to "hAP ax^2", "platform" to "MikroTik", "architecture-name" to "arm64", "cpu-load" to "7", "free-memory" to "600000000", "total-memory" to "1000000000"))
        if (r.method == "GET") { val l = menus[menu] ?: return err(400, "Bad Request", "no such command or directory"); return json(if (id == null) l else l.firstOrNull { it[".id"] == id } ?: return err(404, "Not Found")) }
        if (r.method != "DELETE" && r.header("Content-Type") != "application/json") return err(415, "Unsupported Media Type")
        val b = if (r.body.isEmpty()) emptyMap() else Json.obj(r.body)
        if (path == "interface/wifi/monitor" && !classic) { if (b["once"] != true) return err(400, "Bad Request", "Session closed"); return json(listOf(mapOf("state" to "running", "channel" to if (b["numbers"] == "w2") "2437/ax" else "5180/ax/Ceee"))) }
        if (readOnly) return err(500, "Internal Server Error", "not enough permissions (9)")
        if (path == "system/reboot" && r.method == "POST") { reboots++; return json(emptyList<Any>()) }
        when (r.method) {
            "DELETE" -> { val l = menus[menu] ?: return err(404, "Not Found"); val x = l.firstOrNull { it[".id"] == id } ?: return err(404, "Not Found"); if (x["dynamic"] == "true") return err(400, "Bad Request", "failure: can not remove builtin"); if (!ignoreChanges) l.remove(x); return SimReply("", 204) }
            "PUT" -> {
                val l = menus[path] ?: return err(400, "Bad Request", "no such command or directory")
                val x = rec(".id" to "*%X".format(++ids)); b.forEach { (k, v) -> if (k != "place-before") x[k] = norm(v) }; x.putIfAbsent("dynamic", "false"); x.putIfAbsent("disabled", "false")
                val at = b.s("place-before")?.let { p -> l.indexOfFirst { it[".id"] == p }.also { if (it < 0 || l[it]["dynamic"] == "true") return err(400, "Bad Request", "no such item") } } ?: l.size
                if (!ignoreChanges) l.add(at, x); return json(x, 201)
            }
            "POST" -> {
                val cmd = path.substringAfterLast('/'); val l = menus[path.substringBeforeLast('/')] ?: return err(400, "Bad Request", "no such command")
                val x = l.firstOrNull { it[".id"] == b.s(".id") } ?: return err(404, "Not Found", "no such item"); if (ignoreChanges) return json(emptyList<Any>())
                when (cmd) { "set" -> b.forEach { (k, v) -> if (k != ".id") x[k] = norm(v) }; "unset" -> x.remove(b.s("value-name")); else -> return err(400, "Bad Request", "no such command") }
                return json(emptyList<Any>())
            }
        }
        return err(400, "Bad Request")
    }
}
