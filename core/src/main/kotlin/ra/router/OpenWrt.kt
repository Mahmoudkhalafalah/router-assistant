package ra.router

import ra.*
import ra.net.Http
import java.io.IOException

/**
 * OpenWrt through ubus over HTTP, the way its own LuCI pages do it. Every sign-in has its own staging area for
 * settings on the router, so what this adapter applies never carries along changes that someone else left unsaved.
 */
object OpenWrtFamily : Family {
    override val id = "openwrt"
    override val label = "OpenWrt"
    override val defaultUser = "root"
    override val reported = emptyList<String>()
    override val source = "OpenWrt LuCI (Apache-2.0) and rpcd/uhttpd (ISC) public code; home-router-mcp (MIT); openwrt-ubus-rpc 0.0.3 (GPL-2.0, facts only)"
    override val possible = setOf(
        Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_USAGE, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK,
        Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.GUEST, Cap.WPS_READ, Cap.REBOOT
    )

    override fun detect(http: Http): Match? {
        val t = try { http.get("/cgi-bin/luci/").text } catch (e: IOException) { return null }
        if (!Regex("name=[\"']luci_password[\"']").containsMatchIn(t)) return null
        return if (t.contains("OpenWrt", true)) Match(95, "The sign-in page is OpenWrt's") else Match(80, "The sign-in page is LuCI, which OpenWrt uses")
    }
    override fun create(http: Http): RouterAdapter = OpenWrt(http)
}

class OpenWrt(private val http: Http) : RouterAdapter {
    override val family = OpenWrtFamily
    override var caps: Set<Cap> = emptySet(); private set
    internal var confirmSec = 30
    internal var pauseMs = 250L

    private var sid: String? = null
    private var details: Pair<String, String>? = null
    private var acl: Obj? = null
    /** Devices that were on Wi-Fi earlier: once they leave it they are away, although their address is still reserved. */
    private val onWifiBefore = HashSet<String>()
    private var usageTool = false
    private var sae = false

    // ---- calls ----
    private class Ended(val refused: Boolean = false) : Exception()

    private fun post(sid: String, obj: String, method: String, args: Obj): Any? {
        val body = Json.str(mapOf("jsonrpc" to "2.0", "id" to 1, "method" to "call", "params" to listOf(sid, obj, method, args)))
        val r = try { http.post("/ubus", body, "application/json") } catch (e: IOException) { throw offline(e) }
        if (r.code in 300..399) throw RouterException("The router wants a secure address. Try it with https:// in front", RouterException.Code.UNSUPPORTED)
        if (r.code == 404) throw RouterException("This router's remote control part (uhttpd-mod-ubus) isn't installed", RouterException.Code.UNSUPPORTED)
        val j = try { Json.obj(r.text) } catch (e: JsonException) { throw RouterException("The router's answer made no sense to the app", cause = e) }
        j.o("error")?.let { e ->
            when (e.l("code")) {
                -32002L, -32001L -> throw Ended()
                -32000L, -32601L -> no()
                else -> throw RouterException("The router reported an error")
            }
        }
        val res = j.a("result") ?: throw RouterException("The router's answer made no sense to the app")
        when ((res.getOrNull(0) as? Number)?.toInt()) {
            0 -> return res.getOrNull(1)
            3, 4, 8 -> no()
            5 -> return null
            6 -> throw Ended(true)
            7 -> throw RouterException("The router took too long to answer", RouterException.Code.BUSY)
            else -> throw RouterException("The router reported an error")
        }
    }

    /** Refused and ended sessions look the same, so the permissions given at sign-in tell them apart. */
    private fun call(obj: String, method: String, args: Obj = emptyMap(), again: Boolean = true): Any? {
        if (!may(obj, method)) throw denied()
        val s = sid ?: if (again && details != null) signIn() else throw ended()
        try { return post(s, obj, method, args) } catch (e: Ended) {
            if (e.refused && method == "apply") throw RouterException("Someone else is changing the router's settings right now. Try again in a minute", RouterException.Code.BUSY)
            sid = null
        }
        if (!again || details == null) throw ended()
        try { return post(signIn(), obj, method, args) } catch (e: Ended) { throw denied() }
    }
    @Suppress("UNCHECKED_CAST")
    private fun read(obj: String, method: String, args: Obj = emptyMap()): Obj = call(obj, method, args) as? Obj ?: emptyMap()
    /** One failing part must not hide the rest, but a lost connection or session concerns every part. */
    private fun part(obj: String, method: String, args: Obj = emptyMap()): Obj? = try { read(obj, method, args) } catch (e: RouterException) {
        if (e.code in setOf(RouterException.Code.NETWORK, RouterException.Code.SESSION, RouterException.Code.WRONG_PASSWORD)) throw e else null
    }

    private fun may(obj: String, method: String, scope: String = "ubus"): Boolean {
        val table = (acl ?: return true).o(scope) ?: return false
        return table.any { (k, v) -> glob(k, obj) && (v as? List<*>)?.any { it is String && glob(it, method) } == true }
    }
    private fun glob(p: String, s: String) = p == s || p.contains('*') && Regex(p.split('*').joinToString(".*") { Regex.escape(it) }).matches(s)
    private fun mayUci(config: String, write: Boolean) = if (write) may(config, "write", "uci") && listOf("set", "add", "delete", "apply", "confirm").all { may("uci", it) } else may(config, "read", "uci") && may("uci", "get")

    override fun login(user: String, password: String) {
        logout(); details = null; caps = emptySet(); onWifiBefore.clear()
        details = user to password
        try { signIn() } catch (e: Exception) { details = null; throw e }
        probe()
    }

    private fun signIn(): String {
        val (u, p) = details ?: throw ended()
        val r = try { post("0".repeat(32), "session", "login", mapOf("username" to u, "password" to p)) } catch (e: Ended) {
            details = null
            throw RouterException("The user name or password is wrong", RouterException.Code.WRONG_PASSWORD)
        }
        @Suppress("UNCHECKED_CAST") val o = r as? Obj
        acl = o?.o("acls")
        return (o?.s("ubus_rpc_session").orNull() ?: throw RouterException("The router didn't open a session")).also { sid = it }
    }

    override fun logout() {
        val s = sid; sid = null; details = null
        // LuCI's own way out. A session may not end itself through ubus.
        if (s != null) try { http.get("/cgi-bin/luci/admin/logout", mapOf("Cookie" to (if (http.secure) "sysauth_https=" else "sysauth_http=") + s), follow = false) } catch (e: IOException) { }
    }

    private fun probe() {
        val c = LinkedHashSet<Cap>()
        if (may("system", "board") || may("system", "info")) c += Cap.INFO
        if (may("network.interface", "dump")) { c += Cap.WAN; if (may("luci-rpc", "getNetworkDevices")) c += Cap.WAN_TRAFFIC }
        val hints = may("luci-rpc", "getHostHints") || may("luci-rpc", "getDHCPLeases")
        val radios = wireless()
        if (hints || radios.isNotEmpty() && may("iwinfo", "assoclist")) c += Cap.DEVICES
        usageTool = may("/usr/libexec/nlbwmon-action download *", "exec", "file") && usage() != null
        if (usageTool) c += Cap.DEVICE_USAGE
        if (may("iwinfo", "assoclist") && radios.any { it.objs("interfaces").any { i -> i.s("ifname") != null } }) {
            c += Cap.DEVICE_SIGNAL; c += Cap.OFFLINE_DEVICES
            // Older versions list the stations without byte counters. With nobody on Wi-Fi yet there is nothing to look at.
            if (stations().values.any { it.row.o("rx")?.l("bytes") != null }) c += Cap.DEVICE_USAGE
        }
        val fw = if (mayUci("firewall", false)) sections("firewall") else emptyMap()
        if (fw.values.any { it.s(".type") == "zone" }) { c += Cap.BLOCKED_LIST; if (mayUci("firewall", true)) c += Cap.BLOCK }
        val w = if (mayUci("wireless", false)) sections("wireless") else emptyMap()
        val aps = w.values.filter(::isAp)
        if (aps.isNotEmpty()) {
            c += Cap.WIFI; c += Cap.WPS_READ
            if (aps.any(::isGuest)) c += Cap.GUEST
            if (mayUci("wireless", true)) {
                c += setOf(Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.CHANNEL)
                if (w.values.any { width(it.s("htmode")) != null }) c += Cap.WIDTH
            }
            sae = part("luci", "getFeatures")?.o("hostapd")?.b("sae") == true
        }
        if (may("system", "reboot")) c += Cap.REBOOT
        caps = c
    }

    // ---- reading ----
    override fun info(): RouterInfo {
        val b = part("system", "board"); val i = part("system", "info"); val rel = b?.o("release"); val m = i?.o("memory")
        val total = m?.l("total"); val free = m?.l("available")
        return RouterInfo(
            rel?.s("distribution") ?: "OpenWrt", b?.s("model").orNull(), listOfNotNull(rel?.s("version"), rel?.s("revision")).joinToString(" ").orNull(),
            b?.s("board_name").orNull(), i?.l("uptime"), memPct = if (total != null && total > 0 && free != null) (100 - free * 100 / total).toInt() else null
        )
    }

    private fun Obj.defaultRoute() = objs("route").any { it.s("target") == "0.0.0.0" && it.l("mask") == 0L }
    private fun wanOf(ifs: List<Obj>) = ifs.firstOrNull { it.defaultRoute() } ?: ifs.firstOrNull { it.s("interface") == "wan" }

    override fun wan(): WanInfo {
        val w = wanOf(read("network.interface", "dump").objs("interface")) ?: return WanInfo(null)
        val ip = w.objs("ipv4-address").firstOrNull()?.s("address").orNull()
        val stats = w.s("l3_device")?.let { part("luci-rpc", "getNetworkDevices")?.o(it)?.o("stats") }
        return WanInfo(
            w.b("up")?.let { it && (ip != null || w.objs("ipv6-address").isNotEmpty()) }, w.s("proto").orNull(), ip, w.l("uptime"),
            w.a("dns-server")?.mapNotNull { it as? String } ?: emptyList(), stats?.l("rx_bytes"), stats?.l("tx_bytes"),
            lastError = w.objs("errors").firstOrNull()?.s("code")
        )
    }

    private fun wireless(): List<Obj> = part("luci-rpc", "getWirelessDevices")?.values?.mapNotNull { @Suppress("UNCHECKED_CAST") (it as? Obj) } ?: emptyList()

    private class Station(val row: Obj, val ssid: String?, val band: String?, val ifname: String)
    private fun stations(): Map<String, Station> {
        val out = LinkedHashMap<String, Station>()
        if (!may("iwinfo", "assoclist")) return out
        for (r in wireless()) for (i in r.objs("interfaces")) {
            if (i.o("config")?.s("mode").let { it != null && it != "ap" }) continue
            val ifn = i.s("ifname") ?: continue
            val band = band(r.o("config")) ?: when (i.o("iwinfo")?.l("frequency")) { in 2400L..2500L -> "2.4"; in 5000L..5924L -> "5"; in 5925L..7200L -> "6"; else -> null }
            for (a in part("iwinfo", "assoclist", mapOf("device" to ifn))?.objs("results") ?: continue) mac(a.s("mac"))?.let { out[it] = Station(a, i.o("config")?.s("ssid"), band, ifn) }
        }
        return out
    }

    /** What nlbwmon, an optional add-on, counted for each device in the current period: download, upload. */
    private fun usage(): Map<String, Pair<Long, Long>>? {
        val s = sid ?: return null
        val r = try { http.post("/cgi-bin/cgi-exec", Http.form("sessionid" to s, "command" to "/usr/libexec/nlbwmon-action download -g mac", "stderr" to "0")) } catch (e: IOException) { throw offline(e) }
        val j = try { if (r.code == 200) Json.obj(r.text) else return null } catch (e: JsonException) { return null }
        val cols = j.a("columns") ?: return null
        val m = cols.indexOf("mac"); val rx = cols.indexOf("rx_bytes"); val tx = cols.indexOf("tx_bytes")
        if (m < 0 || rx < 0 || tx < 0) return null
        val out = HashMap<String, Pair<Long, Long>>()
        for (row in j.a("data") ?: return null) {
            val l = row as? List<*> ?: continue; val k = mac(l.getOrNull(m) as? String) ?: continue; val o = out[k] ?: (0L to 0L)
            out[k] = o.first + ((l.getOrNull(rx) as? Number)?.toLong() ?: 0) to o.second + ((l.getOrNull(tx) as? Number)?.toLong() ?: 0)
        }
        return out
    }

    override fun devices(): List<Device> {
        val hints = part("luci-rpc", "getHostHints") ?: emptyMap()
        val leases = (part("luci-rpc", "getDHCPLeases")?.objs("dhcp_leases") ?: emptyList()).mapNotNull { l -> mac(l.s("macaddr"))?.let { it to l } }.toMap()
        val own = part("luci-rpc", "getNetworkDevices")?.values?.mapNotNull { @Suppress("UNCHECKED_CAST") mac((it as? Obj)?.s("mac")) }?.toSet() ?: emptySet()
        val ifs = part("network.interface", "dump")?.objs("interface") ?: emptyList()
        val wan = wanOf(ifs)
        val nets = ifs.filter { it !== wan && it.s("interface") != "loopback" }.flatMap { it.objs("ipv4-address") }.mapNotNull { a -> ipNum(a.s("address"))?.let { n -> a.l("mask")?.let { n to it.toInt() } } }
        fun home(ip: String) = nets.isEmpty() || ipNum(ip)?.let { n -> nets.any { (a, m) -> m in 0..32 && (a xor n) shr (32 - m) == 0L } } == true
        val sta = stations(); onWifiBefore += sta.keys
        val used = if (usageTool) usage() else null
        val blocked = if (Cap.BLOCKED_LIST in caps) rules().map { it.second }.toSet() else null
        val out = ArrayList<Device>()
        for (m in LinkedHashSet(hints.keys.mapNotNull(::mac) + leases.keys + sta.keys)) {
            if (m in own) continue
            @Suppress("UNCHECKED_CAST") val h = hints.entries.firstOrNull { mac(it.key) == m }?.value as? Obj
            val l = leases[m]; val s = sta[m]
            val ip = h?.a("ipaddrs")?.firstNotNullOfOrNull { x -> (x as? String)?.takeIf(::home) } ?: l?.s("ipaddr").orNull()
            if (ip == null && l == null && s == null) continue // also drops the provider's own box on the internet side
            // Everything on the Wi-Fi part is told from the router's side: what it received is what the device uploaded.
            val rate = s?.row?.o("tx")?.l("rate")
            out += Device(
                m, h?.s("name").orNull() ?: l?.s("hostname").orNull(), ip, online = s != null || m !in onWifiBefore, wired = if (s != null) false else null,
                band = s?.band, ssid = s?.ssid, signalDbm = s?.row?.l("signal")?.toInt()?.takeIf { it in -120..-1 }, linkMbps = rate?.takeIf { it > 0 }?.let { (it / 1000).toInt() },
                connectedSec = s?.row?.l("connected_time"), rxBytes = used?.let { it[m]?.first } ?: s?.row?.o("tx")?.l("bytes"), txBytes = used?.let { it[m]?.second } ?: s?.row?.o("rx")?.l("bytes"),
                blocked = blocked?.contains(m)
            )
        }
        return out
    }
    private fun ipNum(s: String?): Long? { val p = s?.split('.')?.map { it.toIntOrNull() ?: return null } ?: return null; return if (p.size == 4 && p.all { it in 0..255 }) p.fold(0L) { a, x -> a * 256 + x } else null }

    // ---- settings ----
    @Suppress("UNCHECKED_CAST")
    private fun sections(config: String): Map<String, Obj> = read("uci", "get", mapOf("config" to config)).o("values")?.mapNotNull { (k, v) -> (v as? Obj)?.let { k to it } }?.toMap() ?: emptyMap()
    private fun Obj.words(k: String): List<String> = when (val v = this[k]) { is List<*> -> v.mapNotNull { it as? String }; is String -> v.split(' ').filter { it.isNotEmpty() }; else -> emptyList() }

    /** Stages the steps and applies them the way LuCI does: unless the app confirms in time, the router takes the change back. */
    private fun commit(config: String, steps: List<Pair<String, Obj>>) {
        if (steps.isEmpty()) return
        if (!mayUci(config, true)) throw denied()
        try {
            for ((method, args) in steps) call("uci", method, mapOf("config" to config) + args, again = false)
            call("uci", "apply", mapOf("timeout" to confirmSec, "rollback" to true), again = false)
        } catch (e: Exception) { sid = null; throw e } // leaves the half-made change behind in a session that nobody uses again
        val end = System.currentTimeMillis() + confirmSec * 1000L
        while (true) {
            // A new Wi-Fi name can cut this phone off, so the first try comes at once and lost answers are asked for again.
            try { call("uci", "confirm", again = false); break } catch (e: RouterException) {
                if (System.currentTimeMillis() >= end) { sid = null; throw RouterException("The app lost the router after the change, so the router will go back to the old setting", RouterException.Code.NOT_APPLIED, e) }
                if (e.code == RouterException.Code.SESSION) throw e
            }
            Thread.sleep(pauseMs)
        }
        // Unapplied steps would still show up in this session's own view of the settings.
        if (may("uci", "changes") && !after { read("uci", "changes", mapOf("config" to config)) }.a("changes").isNullOrEmpty()) { sid = null; throw notApplied() }
    }

    /** Section and device of each rule that this app made. */
    private fun rules(): List<Pair<String, String>> = sections("firewall").filter { (_, s) ->
        s.s(".type") == "rule" && s.s("name")?.startsWith(TAG) == true && s.b("enabled") != false && s.s("target") in setOf("REJECT", "DROP")
    }.mapNotNull { (k, s) -> mac(s.words("src_mac").firstOrNull())?.let { k to it } }

    override fun blocked(): List<Blocked> {
        val r = rules(); if (r.isEmpty()) return emptyList()
        val names = part("luci-rpc", "getHostHints")
        return r.map { (_, m) -> @Suppress("UNCHECKED_CAST") Blocked(m, (names?.entries?.firstOrNull { mac(it.key) == m }?.value as? Obj)?.s("name").orNull()) }.distinctBy { it.mac }
    }

    override fun block(mac: String, name: String?) {
        val m = mac(mac) ?: throw badMac()
        if (rules().any { it.second == m }) return
        val fw = sections("firewall")
        val zones = fw.values.filter { it.s(".type") == "zone" }
        val lan = zones.firstOrNull { "lan" in it.words("network") } ?: zones.firstOrNull { it.s("name") == "lan" }
        val wan = zones.firstOrNull { "wan" in it.words("network") } ?: zones.firstOrNull { it.s("name") == "wan" }
        if (lan?.s("name") == null || wan?.s("name") == null) throw RouterException("This router's firewall has no plain home and internet sides, so the app leaves it alone", RouterException.Code.UNSUPPORTED)
        val sec = "ra_block_" + m.replace(":", "").lowercase()
        val old = if (sec in fw) listOf("delete" to mapOf("section" to sec)) else emptyList()
        commit("firewall", old + ("add" to mapOf("type" to "rule", "name" to sec, "values" to mapOf(
            "name" to TAG + m, "src" to lan.s("name"), "dest" to wan.s("name"), "src_mac" to m, "proto" to "all", "target" to "REJECT"))))
        if (rules().none { it.second == m }) throw notApplied()
    }

    override fun unblock(mac: String) {
        val m = mac(mac) ?: throw badMac()
        commit("firewall", rules().filter { it.second == m }.map { "delete" to mapOf("section" to it.first) })
        if (rules().any { it.second == m }) throw notApplied()
    }

    private fun isAp(s: Obj) = s.s(".type") == "wifi-iface" && (s.s("mode") ?: "ap") == "ap"
    private fun isGuest(s: Obj) = s.words("network").let { n -> "lan" !in n && n.any { it.contains("guest", true) } }
    private fun band(dev: Obj?) = when (dev?.s("band")) { "2g" -> "2.4"; "5g" -> "5"; "6g" -> "6"; else -> dev?.s("hwmode")?.let { if (it.endsWith("a")) "5" else if (it.endsWith("g") || it.endsWith("b")) "2.4" else null } }
    private fun width(ht: String?) = ht?.let { Regex("^(?:HT|VHT|HE|EHT)(\\d+)").find(it)?.groupValues?.get(1)?.toInt() }
    private fun security(enc: String?): String? = when (val e = (enc ?: "none").substringBefore('+')) {
        "none" -> "open"; "psk" -> "wpa"; "psk2" -> "wpa2"; "psk-mixed" -> "wpa+wpa2"; "sae" -> "wpa3"; "sae-mixed", "sae-compat" -> "wpa2+wpa3"; else -> if (e.startsWith("wep")) "wep" else null
    }

    override fun networks(): List<WifiNet> {
        val w = sections("wireless"); val sta = stations().values
        val ifn = wireless().flatMap { it.objs("interfaces") }.mapNotNull { i -> i.s("section")?.let { it to i.s("ifname") } }.toMap()
        return w.filterValues(::isAp).map { (k, s) ->
            val dev = w[s.s("device")]
            WifiNet(
                k, s.s("ssid") ?: "", band(dev), s.b("disabled") != true && dev?.b("disabled") != true, isGuest(s), s.b("hidden") ?: false, security(s.s("encryption")), s.s("device"),
                if (may("iwinfo", "assoclist")) sta.count { it.ifname == ifn[k] } else null, s.b("wps_pushbutton") ?: false, s.s("key").orNull()?.takeIf { security(s.s("encryption")) != "wep" }
            )
        }
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        val w = sections("wireless"); val s = w[id]?.takeIf(::isAp) ?: throw gone()
        val set = LinkedHashMap<String, Any?>(); val drop = LinkedHashSet<String>(); val steps = ArrayList<Pair<String, Obj>>()
        change.ssid?.let { if (it.toByteArray().size !in 1..32) throw RouterException("A Wi-Fi name needs 1 to 32 letters"); set["ssid"] = it }
        change.hidden?.let { set["hidden"] = if (it) "1" else "0" }
        val now = security(s.s("encryption")); val want = change.security ?: now
        if (change.security != null && want != now) {
            if (want in setOf("wpa3", "wpa2+wpa3") && !sae) throw RouterException("This router's software can't do WPA3", RouterException.Code.UNSUPPORTED)
            set["encryption"] = when (want) { "open" -> "none"; "wpa2" -> "psk2"; "wpa2+wpa3" -> "sae-mixed"; "wpa3" -> "sae"; else -> no() }
            if (want == "open") drop += "key" else if (change.password == null && (now == "open" || now == "wep" || now == null || s.s("key").orNull() == null)) throw RouterException("This network needs a password for that kind of protection")
        }
        change.password?.let { p ->
            if (want == "open" || want == "wep" || want == null) throw RouterException("This network's kind of protection takes no such password. Choose WPA2 first", RouterException.Code.UNSUPPORTED)
            if (p.toByteArray().size !in 8..63) throw RouterException("A Wi-Fi password needs 8 to 63 letters")
            set["key"] = p; drop += listOf("key1", "key2", "key3", "key4")
        }
        val dev = s.s("device")
        when (change.enabled) {
            true -> { drop += "disabled"; if (dev != null && w[dev]?.containsKey("disabled") == true) steps += "delete" to mapOf("section" to dev, "options" to listOf("disabled")) }
            false -> set["disabled"] = "1"
            null -> {}
        }
        if (set.isNotEmpty()) steps += "set" to mapOf("section" to id, "values" to set)
        drop.filter { it in s }.let { if (it.isNotEmpty()) steps += "delete" to mapOf("section" to id, "options" to it) }
        commit("wireless", steps)
        val n = after { networks().firstOrNull { it.id == id } }
        if (n == null || change.ssid != null && n.ssid != change.ssid || change.password != null && n.password != change.password || change.hidden != null && n.hidden != change.hidden ||
            change.enabled != null && n.enabled != change.enabled || change.security != null && n.security != change.security) throw notApplied()
    }

    override fun radios(): List<Radio> {
        val live = part("luci-rpc", "getWirelessDevices") ?: emptyMap()
        return sections("wireless").filterValues { it.s(".type") == "wifi-device" }.mapNotNull { (k, s) ->
            val b = band(s) ?: return@mapNotNull null
            val iw = live.o(k)?.o("iwinfo"); val ch = s.s("channel")
            val ifn = live.o(k)?.objs("interfaces")?.firstNotNullOfOrNull { it.s("ifname") }
            val list = if (ifn != null) part("iwinfo", "freqlist", mapOf("device" to ifn))?.objs("results") ?: emptyList() else emptyList()
            val kind = s.s("htmode")?.takeWhile { it.isLetter() }
            Radio(
                k, b, s.b("disabled") != true, ch?.toIntOrNull()?.takeIf { it > 0 } ?: iw?.l("channel")?.toInt()?.takeIf { it > 0 }, ch == null || ch == "auto" || ch == "0", width(s.s("htmode")),
                channels = list.filter { it.b("restricted") != true && (it.l("band") == null || it.l("band").toString() == b.take(1)) }.mapNotNull { it.l("channel")?.toInt() },
                widths = iw?.a("htmodes")?.mapNotNull { m -> (m as? String)?.takeIf { it.takeWhile(Char::isLetter) == kind }?.let(::width) }?.distinct()?.sorted() ?: emptyList()
            )
        }
    }

    override fun updateRadio(id: String, change: RadioChange) {
        val r = radios().firstOrNull { it.id == id } ?: throw gone()
        val set = LinkedHashMap<String, Any?>()
        change.channel?.let { if (it != 0 && r.channels.isNotEmpty() && it !in r.channels) throw RouterException("The router doesn't allow that channel here"); set["channel"] = if (it == 0) "auto" else it.toString() }
        change.widthMhz?.let {
            val kind = sections("wireless")[id]?.s("htmode")?.takeIf { h -> width(h) != null }?.takeWhile(Char::isLetter)
            if (it == 0 || kind == null || r.widths.isNotEmpty() && it !in r.widths) throw RouterException("The router doesn't offer that channel width", RouterException.Code.UNSUPPORTED)
            set["htmode"] = kind + it
        }
        if (set.isEmpty()) return
        commit("wireless", listOf("set" to mapOf("section" to id, "values" to set)))
        val n = after { sections("wireless")[id] }
        if (set.any { (k, v) -> n?.s(k) != v }) throw notApplied()
    }

    /** Wi-Fi restarts after such a change, and it may be the Wi-Fi this phone is on. */
    private fun <T> after(read: () -> T): T {
        repeat(20) { try { return read() } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e }; Thread.sleep(pauseMs * 4) }
        throw RouterException("The router took the change, but the app can't reach it now. Join the Wi-Fi again and check", RouterException.Code.NETWORK)
    }

    override fun reboot() { call("system", "reboot"); sid = null }

    private fun offline(e: IOException) = RouterException("The app can't reach the router", RouterException.Code.NETWORK, e)
    private fun ended() = RouterException("The router ended the session. Sign in again", RouterException.Code.SESSION)
    private fun denied() = RouterException("This account isn't allowed to do that on the router", RouterException.Code.UNSUPPORTED)
    private fun notApplied() = RouterException("The router accepted the change but didn't apply it", RouterException.Code.NOT_APPLIED)
    private fun gone() = RouterException("That Wi-Fi isn't on the router any more")
    private fun badMac() = RouterException("That device address isn't valid")
    private companion object { const val TAG = "RA-block-" }
}
