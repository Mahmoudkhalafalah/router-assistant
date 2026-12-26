package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import java.io.IOException

/** MikroTik with RouterOS 7 through its REST interface. There is no session: every request carries the name and password. */
object MikroTikFamily : Family {
    override val id = "mikrotik"
    override val label = "MikroTik (RouterOS 7)"
    override val defaultUser = "admin"
    override val reported = listOf("CCR2004-16G-2S+")
    override val source = "MikroTik's public RouterOS manual (REST API and command reference); routeros_ha (MIT)"
    override val possible = setOf(
        Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_USAGE, Cap.DEVICE_RATE, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK,
        Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.WPS_READ, Cap.REBOOT
    )

    override fun detect(http: Http): Match? = try {
        val page = http.get("/").text
        // Asked without a name, so this is no sign-in. A router that has REST answers 401 with its own error text.
        val rest = http.get("/rest/system/resource").let { r -> r.code == 401 && try { Json.obj(r.text).l("error") == 401L } catch (e: JsonException) { false } }
        val named = page.contains("RouterOS") || page.contains("mikrotik", true)
        when { named && rest -> Match(97, "The page names RouterOS and its REST interface answers"); named -> Match(75, "The page names RouterOS, but its REST interface doesn't answer"); rest -> Match(60, "It answers like RouterOS's REST interface"); else -> null }
    } catch (e: IOException) { null }
    override fun create(http: Http): RouterAdapter = MikroTik(http)
}

class MikroTik(private val http: Http) : RouterAdapter {
    override val family = MikroTikFamily
    internal var pauseMs = 1000L
    private var auth: String? = null
    private val has = LinkedHashSet<Cap>()
    private var mayWrite = true
    override val caps: Set<Cap> get() = if (mayWrite) has.toSet() else has - WRITES

    // ---- calls ----
    private class Refused(val http: Int, val detail: String) : Exception(detail)

    private fun send(method: String, path: String, body: Obj? = null): Any? {
        val a = auth ?: throw ended()
        val r = try { http.send(method, "/rest/$path", body?.let { Json.str(it).toByteArray() }, body?.let { "application/json" }, mapOf("Authorization" to a), false) } catch (e: IOException) { throw RouterException("The app can't reach the router", RouterException.Code.NETWORK, e) }
        if (r.code == 401) { auth = null; throw ended() }
        val v = if (r.bytes.isEmpty()) null else try { Json.parse(r.text) } catch (e: JsonException) { if (r.code < 300) throw RouterException("The router's answer made no sense to the app", cause = e) else null }
        if (r.code >= 300) { @Suppress("UNCHECKED_CAST") throw Refused(r.code, ((v as? Obj)?.let { it.s("detail") ?: it.s("message") } ?: "").take(120)) }
        return v
    }
    private fun write(method: String, path: String, body: Obj? = null): Any? = try { send(method, path, body) } catch (e: Refused) {
        if (e.detail.contains("not enough permissions")) { mayWrite = false; throw RouterException("This account isn't allowed to change that on the router", RouterException.Code.UNSUPPORTED, e) }
        throw RouterException("The router refused the change" + if (e.detail.isNotBlank()) ": " + e.detail else "", cause = e)
    }
    /** Null when this router has no such menu or doesn't show it to this account. */
    @Suppress("UNCHECKED_CAST")
    private fun list(path: String): List<Obj>? = try { when (val v = send("GET", path)) { is List<*> -> v.mapNotNull { it as? Obj }; is Map<*, *> -> listOf(v as Obj); else -> emptyList() } } catch (e: Refused) { null }
    private fun must(path: String) = list(path) ?: throw RouterException("The router didn't show that to this account", RouterException.Code.UNSUPPORTED)

    override fun login(user: String, password: String) {
        logout(); has.clear(); mayWrite = true
        auth = "Basic " + Crypto.b64("$user:$password".toByteArray())
        try { send("GET", "system/resource") } catch (e: Refused) {
            auth = null
            throw RouterException(when (e.http) {
                404 -> "The router has no REST interface. It needs RouterOS 7.1 or newer"
                403 -> "The router takes this only over a secure address. Try it with https:// in front"
                else -> "The router didn't let this account in" + if (e.detail.isNotBlank()) ": " + e.detail else ""
            }, RouterException.Code.UNSUPPORTED, e)
        } catch (e: RouterException) {
            auth = null
            throw if (e.code == RouterException.Code.SESSION) RouterException("The user name or password is wrong, or this account may not use the router's REST interface", RouterException.Code.WRONG_PASSWORD) else e
        }
        probe()
    }
    override fun logout() { auth = null }

    private fun probe() {
        has += Cap.INFO; has += Cap.REBOOT
        if (list("ip/route") != null) { has += Cap.WAN; if (list("interface")?.any { it.l("rx-byte") != null } == true) has += Cap.WAN_TRAFFIC }
        val leases = list("ip/dhcp-server/lease"); val reg = regs()
        if (leases != null || reg != null) { has += Cap.DEVICES; if (leases != null) has += Cap.OFFLINE_DEVICES }
        val wifi = modern(); val old = classic()
        if (reg != null && (wifi.isNotEmpty() || old.isNotEmpty())) { has += Cap.DEVICE_SIGNAL; has += Cap.DEVICE_USAGE; if (wifi.isNotEmpty()) has += Cap.DEVICE_RATE }
        if (list("ip/firewall/filter") != null) { has += Cap.BLOCKED_LIST; has += Cap.BLOCK }
        if (wifi.isNotEmpty() || old.isNotEmpty()) has += setOf(Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.WPS_READ)
    }

    // ---- reading ----
    /** "3w6d11h27m20s", or "00:12:33". */
    private fun seconds(s: String?): Long? {
        if (s.isNullOrEmpty()) return null
        Regex("^(\\d+):(\\d+):(\\d+)$").find(s)?.destructured?.let { (h, m, x) -> return h.toLong() * 3600 + m.toLong() * 60 + x.toLong() }
        val p = Regex("(\\d+)(ms|us|ns|[wdhms])").findAll(s).toList(); if (p.isEmpty()) return null
        return p.sumOf { it.groupValues[1].toLong() * when (it.groupValues[2]) { "w" -> 604800L; "d" -> 86400L; "h" -> 3600L; "m" -> 60L; "s" -> 1L; else -> 0L } }
    }
    private fun pair(s: String?): Pair<Long?, Long?> = s?.split(',')?.let { it.getOrNull(0)?.trim()?.toLongOrNull() to it.getOrNull(1)?.trim()?.toLongOrNull() } ?: (null to null)
    private fun mbps(s: String?): Int? = s?.let { Regex("^([\\d.]+)\\s*(Mbps|Gbps)?").find(it) }?.let { m ->
        val n = m.groupValues[1].toDoubleOrNull() ?: return null
        when (m.groupValues[2]) { "Mbps" -> n; "Gbps" -> n * 1000; else -> if (n >= 1_000_000) n / 1_000_000 else return null }.toInt()
    }

    override fun info(): RouterInfo {
        val r = must("system/resource").firstOrNull() ?: emptyMap(); val total = r.l("total-memory"); val free = r.l("free-memory")
        return RouterInfo(
            r.s("platform").orNull() ?: "MikroTik", r.s("board-name").orNull(), r.s("version").orNull(), r.s("architecture-name").orNull(), seconds(r.s("uptime")), r.l("cpu-load")?.toInt(),
            if (total != null && total > 0 && free != null) (100 - free * 100 / total).toInt() else null
        )
    }

    override fun wan(): WanInfo {
        val route = must("ip/route").firstOrNull { it.s("dst-address") == "0.0.0.0/0" && it.b("active") == true }
        // The way out is written as "1.2.3.4%ether1", or as the name of a dial-up interface alone.
        val out = (route?.s("immediate-gw") ?: route?.s("gateway"))?.substringAfterLast('%')
        val dial = list("interface/pppoe-client"); val dhcp = list("ip/dhcp-client")
        val name = out?.takeUnless { it.matches(Regex("[\\d.]+")) } ?: dial?.firstOrNull { it.b("disabled") != true }?.s("name") ?: dhcp?.firstOrNull { it.b("disabled") != true }?.s("interface") ?: return WanInfo(route != null)
        val c = dhcp?.firstOrNull { it.s("interface") == name && it.b("disabled") != true }; val i = list("interface")?.firstOrNull { it.s("name") == name }
        return WanInfo(
            route != null, when { dial?.any { it.s("name") == name } == true -> "pppoe"; c != null -> "dhcp"; else -> null },
            (list("ip/address")?.firstOrNull { it.s("interface") == name && it.b("disabled") != true }?.s("address") ?: c?.s("address"))?.substringBefore('/').orNull(),
            dns = listOfNotNull(c?.s("primary-dns").orNull(), c?.s("secondary-dns").orNull()), rxBytes = i?.l("rx-byte"), txBytes = i?.l("tx-byte")
        )
    }

    /** Devices on Wi-Fi, from whichever of the two Wi-Fi packages is there. */
    private fun regs(): Map<String, Obj>? {
        val a = list("interface/wifi/registration-table"); val b = list("interface/wireless/registration-table")
        if (a == null && b == null) return null
        return ((a ?: emptyList()) + (b ?: emptyList()).filter { it.b("ap") != true }).mapNotNull { r -> mac(r.s("mac-address"))?.let { it to r } }.toMap()
    }

    override fun devices(): List<Device> {
        val leases = list("ip/dhcp-server/lease") ?: emptyList(); val reg = regs() ?: emptyMap()
        val hosts = list("interface/bridge/host")?.filter { it.b("local") != true }?.mapNotNull { h -> mac(h.s("mac-address"))?.let { it to h.s("on-interface") } }?.toMap() ?: emptyMap()
        val air = (modern() + classic()).associateBy { it.s("name") }; val wires = list("interface")?.filter { it.s("type") == "ether" }?.map { it.s("name") }?.toSet() ?: emptySet()
        val byMac = LinkedHashMap<String, Obj>()
        for (l in leases) { if (l.b("disabled") == true) continue; val m = mac(l.s("active-mac-address")) ?: mac(l.s("mac-address")) ?: continue; if (m !in byMac || l.s("status") == "bound") byMac[m] = l }
        val off = if (Cap.BLOCKED_LIST in has) mine().map { it.second }.toSet() else null
        return LinkedHashSet(byMac.keys + reg.keys + hosts.keys).map { m ->
            val l = byMac[m]; val r = reg[m]; val at = r?.s("interface") ?: hosts[m]; val w = air[at]
            // Both Wi-Fi packages write what the router sent first, and that is what the device downloaded.
            val (sent, got) = pair(r?.s("bytes"))
            Device(
                m, l?.s("comment").orNull() ?: l?.s("host-name").orNull() ?: r?.s("dhcp-hostname").orNull(),
                l?.s("active-address").orNull() ?: l?.s("address")?.takeIf { it.matches(Regex("[\\d.]+")) }.orNull() ?: r?.s("dhcp-address").orNull() ?: r?.s("last-ip").orNull(),
                // A lease stays "bound" long after its device left, so the list of addresses seen on the ports decides when there is one.
                online = r != null || if (hosts.isNotEmpty()) m in hosts else l?.s("status") == "bound", wired = if (r != null || w != null) false else if (at in wires) true else null,
                band = band(r?.s("band")?.substringBefore(',')) ?: w?.let(::bandOfIface), ssid = r?.s("ssid").orNull() ?: w?.ssid(), signalDbm = (r?.s("signal") ?: r?.s("signal-strength"))?.let { Regex("^-\\d+").find(it)?.value?.toIntOrNull() },
                linkMbps = mbps(r?.s("tx-rate")), connectedSec = seconds(r?.s("uptime")), rxBytes = sent, txBytes = got,
                downKbps = r?.l("tx-bits-per-second")?.let { it / 1000 }, upKbps = r?.l("rx-bits-per-second")?.let { it / 1000 }, blocked = off?.contains(m)
            )
        }
    }

    // ---- blocking ----
    private fun rules(v6: Boolean = false) = list(if (v6) "ipv6/firewall/filter" else "ip/firewall/filter")
    private fun List<Obj>.mine() = filter { it.s("comment")?.startsWith(TAG) == true && it.s("chain") == "forward" && it.s("action") == "drop" }.mapNotNull { r -> mac(r.s("src-mac-address"))?.let { r to it } }
    private fun mine() = (rules() ?: throw RouterException("The router didn't show that to this account", RouterException.Code.UNSUPPORTED)).mine().filter { it.first.b("disabled") != true }

    override fun blocked(): List<Blocked> {
        val b = mine(); if (b.isEmpty()) return emptyList()
        val l = list("ip/dhcp-server/lease") ?: emptyList()
        return b.map { it.second }.distinct().map { m -> Blocked(m, l.firstOrNull { mac(it.s("mac-address")) == m }?.let { it.s("comment").orNull() ?: it.s("host-name").orNull() }) }
    }

    /** A rule at the very top for the old and the new kind of address, since a device that loses one uses the other. */
    override fun block(mac: String, name: String?) {
        val m = mac(mac) ?: throw badMac()
        val made = ArrayList<String>()
        try {
            for (v6 in listOf(false, true)) {
                val menu = if (v6) "ipv6/firewall/filter" else "ip/firewall/filter"
                val now = rules(v6) ?: if (v6) continue else no()
                val (on, stale) = now.mine().filter { it.second == m }.map { it.first }.partition { it.b("disabled") != true }
                stale.forEach { r -> write("DELETE", "$menu/${r.s(".id")}") }
                if (on.isNotEmpty()) continue
                // The router puts some counters-only lines of its own on top, and nothing can go before those.
                val first = now.firstOrNull { it.b("dynamic") != true && it !in stale }?.s(".id")
                val rule = linkedMapOf<String, Any?>("chain" to "forward", "src-mac-address" to m, "action" to "drop", "comment" to TAG + m)
                if (first != null) rule["place-before"] = first
                @Suppress("UNCHECKED_CAST") (write("PUT", menu, rule) as? Obj)?.s(".id")?.let { made += "$menu/$it" }
                val order = (rules(v6) ?: no()).filter { it.s("chain") == "forward" && it.b("dynamic") != true && it.b("disabled") != true }
                if (order.mine().none { it.second == m } || order.takeWhile { it.s("comment")?.startsWith(TAG) == true }.mine().none { it.second == m }) throw notApplied()
            }
        } catch (e: RouterException) { made.forEach { try { send("DELETE", it) } catch (x: Exception) { } }; throw e }
        endConnections(m)
    }

    /** Open downloads run past the firewall on a fast path, so they go on until they are taken off the router's list. */
    private fun endConnections(m: String) {
        try {
            val ip = list("ip/dhcp-server/lease")?.firstOrNull { mac(it.s("mac-address")) == m }?.s("active-address").orNull() ?: return
            list("ip/firewall/connection?.proplist=.id,src-address")?.filter { it.s("src-address")?.substringBefore(':') == ip }?.take(200)?.forEach { c -> try { send("DELETE", "ip/firewall/connection/${c.s(".id")}") } catch (e: Refused) { } }
        } catch (e: RouterException) { } // the rule already stands
    }

    override fun unblock(mac: String) {
        val m = mac(mac) ?: throw badMac()
        for (menu in listOf("ip/firewall/filter", "ipv6/firewall/filter")) list(menu)?.mine()?.filter { it.second == m }?.forEach { (r, _) -> write("DELETE", "$menu/${r.s(".id")}") }
        if (mine().any { it.second == m } || rules(true)?.mine()?.any { it.second == m } == true) throw notApplied()
    }

    // ---- Wi-Fi: "wifi" is the newer package, "wireless" the older one ----
    private fun modern(): List<Obj> = list("interface/wifi")?.filter { (it.s("configuration.mode") ?: "ap") == "ap" && it.s(".id") != null } ?: emptyList()
    private fun classic(): List<Obj> = list("interface/wireless")?.filter { it.s("mode") in setOf("ap-bridge", "bridge", "wds-slave") && it.s(".id") != null } ?: emptyList()
    private fun Obj.isNew() = "configuration.ssid" in this || "ssid" !in this
    private fun Obj.ssid() = s("configuration.ssid") ?: s("ssid")
    private fun Obj.isMaster() = s("master-interface").let { it.isNullOrEmpty() || it == "none" }
    private fun menu(w: Obj) = if (w.isNew()) "interface/wifi" else "interface/wireless"
    private fun id(w: Obj) = (if (w.isNew()) "wifi:" else "wireless:") + w.s(".id")
    private fun find(id: String) = (if (id.startsWith("wifi:")) modern() else classic()).firstOrNull { id(it) == id } ?: throw RouterException("That Wi-Fi isn't on the router any more")
    private fun band(s: String?) = when { s == null -> null; s.startsWith("2") -> "2.4"; s.startsWith("5") -> "5"; s.startsWith("6ghz") -> "6"; else -> null }
    private fun bandOfMhz(f: Int?) = when (f) { in 2400..2500 -> "2.4"; in 5000..5924 -> "5"; in 5925..7200 -> "6"; else -> null }
    private fun mhzs(s: String?) = s?.let { Regex("\\b(\\d{4})\\b").findAll(it).map { m -> m.groupValues[1].toInt() }.toList() } ?: emptyList()
    private fun channelOf(f: Int) = when (f) { 2484 -> 14; in 2412..2472 -> (f - 2407) / 5; in 5000..5924 -> (f - 5000) / 5; in 5925..7200 -> (f - 5950) / 5; else -> null }
    private fun mhzOf(ch: Int, band: String) = when (band) { "2.4" -> if (ch == 14) 2484 else 2407 + 5 * ch; "5" -> 5000 + 5 * ch; else -> 5950 + 5 * ch }
    private fun bandOfIface(w: Obj): String? = band(w.s("channel.band") ?: w.s("band")) ?: bandOfMhz(mhzs(w.s("channel.frequency") ?: w.s("frequency")).firstOrNull())
    private fun width(s: String?) = s?.let { Regex("^([\\d/]+)mhz").find(it) }?.groupValues?.get(1)?.split('/')?.last()?.toIntOrNull()?.takeIf { it >= 20 }

    private fun security(types: String?, open: Boolean): String? { val t = types?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: return if (open) "open" else null
        val w3 = t.any { it.startsWith("wpa3-psk") }; val w2 = t.any { it.startsWith("wpa2-psk") }
        return when { w3 && w2 -> "wpa2+wpa3"; w3 -> "wpa3"; w2 -> "wpa2"; "wpa-psk" in t -> "wpa"; t.isEmpty() -> "open"; else -> null }
    }

    private class Radios(val bands: Map<String?, String?>, val lists: Map<String?, List<Int>>)
    private fun hardware(): Radios {
        val r = list("interface/wifi/radio") ?: emptyList()
        fun chans(x: Obj): List<Int> = mhzs(x.s("current-channels")).ifEmpty { mhzs(listOf("2g", "5g", "6g").mapNotNull { x.s("$it-channels") }.joinToString(",")) }.distinct()
        return Radios(r.associate { x -> x.s("interface") to listOf("2g", "5g", "6g").filter { !x.s("$it-channels").isNullOrEmpty() }.singleOrNull()?.let(::band) }, r.associate { it.s("interface") to chans(it) })
    }
    private fun bandIn(w: Obj, all: List<Obj>, hw: Radios): String? = bandOfIface(w) ?: hw.bands[w.s("name")] ?: if (w.isMaster()) null else all.firstOrNull { it.s("name") == w.s("master-interface") }?.let { bandIn(it, all, hw) }

    override fun networks(): List<WifiNet> {
        val all = modern() + classic(); val hw = hardware(); val profiles = if (all.any { !it.isNew() }) list("interface/wireless/security-profiles")?.associateBy { it.s("name") } ?: emptyMap() else emptyMap()
        val on = regs()?.values?.groupingBy { it.s("interface") }?.eachCount()
        return all.mapNotNull { w ->
            val p = if (w.isNew()) null else profiles[w.s("security-profile")]; val master = if (w.isMaster()) w else all.firstOrNull { it.s("name") == w.s("master-interface") }
            WifiNet(
                id(w), w.ssid() ?: return@mapNotNull null, bandIn(w, all, hw), w.b("disabled") != true && master?.b("disabled") != true, hidden = w.b("configuration.hide-ssid") ?: w.b("hide-ssid") ?: false,
                security = if (w.isNew()) security(w.s("security.authentication-types"), false) else if (p?.s("mode") == "none") "open" else if (p?.s("mode")?.startsWith("static-keys") == true) "wep" else p?.let { security(it.s("authentication-types"), false) },
                radioId = master?.let(::id), clients = on?.let { it[w.s("name")] ?: 0 }, wps = (w.s("security.wps") ?: w.s("wps-mode"))?.let { it != "disable" && it != "disabled" },
                password = if (w.isNew()) w.s("security.passphrase").orNull() else p?.takeIf { it.s("mode") == "dynamic-keys" }?.let { it.s("wpa2-pre-shared-key").orNull() ?: it.s("wpa-pre-shared-key").orNull() }
            )
        }
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        change.ssid?.let { if (it.toByteArray().size !in 1..32) throw RouterException("A Wi-Fi name needs 1 to 32 letters") }
        change.password?.let { if (it.length !in 8..63 || it.any { c -> c.code !in 32..126 }) throw RouterException("A Wi-Fi password needs 8 to 63 English letters, digits or signs") }
        val w = own(find(id)); val old = networks().firstOrNull { it.id == id } ?: throw RouterException("That Wi-Fi isn't on the router any more")
        if (change.security != null && change.security != old.security) no()
        if (change.password != null && old.security in setOf("open", "wep")) throw RouterException("This network has no such password. Give it WPA2 on the router's own page first", RouterException.Code.UNSUPPORTED)
        val set = LinkedHashMap<String, Any?>()
        change.ssid?.let { set[if (w.isNew()) "configuration.ssid" else "ssid"] = it }
        change.hidden?.let { set[if (w.isNew()) "configuration.hide-ssid" else "hide-ssid"] = yes(it) }
        change.enabled?.let { set["disabled"] = yes(!it) }
        if (change.enabled == true && !w.isMaster()) (modern() + classic()).firstOrNull { it.s("name") == w.s("master-interface") && it.isNew() == w.isNew() }?.let { if (it.b("disabled") == true) throw RouterException("The band this network runs on is off. Turn that on first") }
        change.password?.let { p -> if (w.isNew()) set["security.passphrase"] = p else classicPassword(w, p)?.let { set["security-profile"] = it } }
        if (set.isNotEmpty()) write("POST", menu(w) + "/set", mapOf(".id" to w.s(".id")) + set)
        check {
            val n = networks().firstOrNull { it.id == id }
            // The router hides passwords from accounts without the "sensitive" right, and then there is nothing to compare.
            n != null && (change.ssid == null || n.ssid == change.ssid) && (change.hidden == null || n.hidden == change.hidden) && (change.enabled == null || n.enabled == change.enabled) && (change.password == null || n.password == null || n.password == change.password)
        }
    }

    /** Networks can share one set of security settings. Then this network gets a copy of its own, so the others keep their password. */
    private fun classicPassword(w: Obj, p: String): String? {
        val menu = "interface/wireless/security-profiles"; val name = w.s("security-profile")
        val s = must(menu).firstOrNull { it.s("name") == name } ?: throw RouterException("The router didn't show this network's security settings", RouterException.Code.UNSUPPORTED)
        val keys = (s.s("authentication-types") ?: "").split(',').map { it.trim() }.filter { it == "wpa-psk" || it == "wpa2-psk" }.associate { (if (it == "wpa-psk") "wpa-pre-shared-key" else "wpa2-pre-shared-key") to p }
        if (keys.isEmpty()) throw RouterException("This network has no such password", RouterException.Code.UNSUPPORTED)
        val shared = (list("interface/wireless") ?: emptyList()).any { it.s("security-profile") == name && it.s(".id") != w.s(".id") }
        if (!shared) { write("POST", "$menu/set", mapOf(".id" to s.s(".id")) + keys); return null }
        val copy = "ra-" + w.s("name"); val had = must(menu).firstOrNull { it.s("name") == copy }
        if (had != null) { write("POST", "$menu/set", mapOf(".id" to had.s(".id")) + s.filterKeys { it !in NOT_COPIED } + keys); return copy }
        write("PUT", menu, mapOf("name" to copy) + s.filterKeys { it !in NOT_COPIED } + keys)
        return copy
    }

    /** Networks that a central controller hands out can't be changed on the device itself. */
    private fun own(w: Obj) = if (w.b("dynamic") == true) throw RouterException("Another MikroTik device manages this Wi-Fi, so change it there", RouterException.Code.UNSUPPORTED) else w
    private fun yes(b: Boolean) = if (b) "yes" else "no"

    override fun radios(): List<Radio> {
        val all = modern() + classic(); val hw = hardware()
        return all.filter { it.isMaster() }.mapNotNull { w ->
            val b = bandIn(w, all, hw) ?: return@mapNotNull null
            val set = mhzs(w.s("channel.frequency") ?: w.s("frequency")); val fixed = set.singleOrNull()?.let(::channelOf)
            val live = if (fixed == null && w.b("disabled") != true) live(w) else null; val bw = width(w.s("channel.width") ?: w.s("channel-width"))
            Radio(id(w), b, w.b("disabled") != true, fixed ?: live, fixed == null, bw, bw == null, (hw.lists[w.s("name")] ?: emptyList()).filter { bandOfMhz(it) == b }.mapNotNull(::channelOf), if (b == "2.4") listOf(20, 40) else listOf(20, 40, 80, 160))
        }
    }
    private fun live(w: Obj): Int? = if (!w.isNew()) null else try {
        val v = send("POST", "interface/wifi/monitor", mapOf("numbers" to w.s("name"), "once" to true))
        @Suppress("UNCHECKED_CAST") mhzs(((v as? List<*>)?.firstOrNull() as? Obj)?.s("channel")).firstOrNull()?.let(::channelOf)
    } catch (e: Refused) { null }

    override fun updateRadio(id: String, change: RadioChange) {
        val w = own(find(id)); val r = radios().firstOrNull { it.id == id } ?: no(); val set = LinkedHashMap<String, Any?>(); val new = w.isNew()
        change.channel?.let { ch ->
            if (ch != 0 && r.channels.isNotEmpty() && ch !in r.channels) throw RouterException("The router doesn't allow that channel here")
            if (ch != 0) set[if (new) "channel.frequency" else "frequency"] = mhzOf(ch, r.band).toString() else if (!new) set["frequency"] = "auto"
        }
        change.widthMhz?.let { x ->
            if (x != 0 && x !in r.widths) throw RouterException("The router doesn't offer that channel width")
            if (x == 0) { if (!new) throw RouterException("This router has no automatic channel width", RouterException.Code.UNSUPPORTED) }
            else { val s = listOf(20, 40, 80, 160).filter { it <= x }.joinToString("/") + "mhz"; set[if (new) "channel.width" else "channel-width"] = if (new || x == 20) s else s + "-" + "X".repeat(x / 20) }
        }
        if (set.isNotEmpty()) write("POST", menu(w) + "/set", mapOf(".id" to w.s(".id")) + set)
        // The newer package has no word for automatic: a setting that is not there is chosen by the router.
        if (new) listOfNotNull("channel.frequency".takeIf { change.channel == 0 }, "channel.width".takeIf { change.widthMhz == 0 }).filter { it in w }.forEach { write("POST", menu(w) + "/unset", mapOf(".id" to w.s(".id"), "value-name" to it)) }
        check { val n = radios().firstOrNull { it.id == id }; n != null && (change.channel == null || if (change.channel == 0) n.autoChannel == true else n.channel == change.channel && n.autoChannel == false) && (change.widthMhz == null || if (change.widthMhz == 0) n.autoWidth == true else n.widthMhz == change.widthMhz) }
    }

    /** The phone may be on the Wi-Fi that just restarted, so lost answers are asked for again. */
    private fun check(done: () -> Boolean) {
        repeat(15) { try { if (done()) return else throw notApplied() } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e }; Thread.sleep(pauseMs) }
        throw RouterException("The router took the change, but the app can't reach it now. Join the Wi-Fi again and check", RouterException.Code.NETWORK)
    }

    override fun reboot() { try { write("POST", "system/reboot", emptyMap()) } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e } } // it can go down before it answers

    private fun ended() = RouterException("The router no longer accepts this sign-in. Sign in again", RouterException.Code.SESSION)
    private fun notApplied() = RouterException("The router accepted the change but didn't apply it", RouterException.Code.NOT_APPLIED)
    private fun badMac() = RouterException("That device address isn't valid")
    private companion object {
        const val TAG = "RA-block-"
        val NOT_COPIED = setOf(".id", "name", "default", "dynamic")
        val WRITES = setOf(Cap.BLOCK, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH)
    }
}
