package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import java.io.IOException

/** Xiaomi and Redmi routers with Xiaomi's own software (MiWiFi). */
object XiaomiFamily : Family {
    override val id = "xiaomi"
    override val label = "Xiaomi / Redmi"
    override val defaultUser = "admin"
    override val asksUser = false
    override val reported = listOf("Mi Router 3C (R3L)", "Xiaomi Router BE6500 Pro (RD08)", "Xiaomi Router BE3600 (RN06)", "Xiaomi Router AX6000 (RA72)")
    override val source = "pymiwifi 0.0.2 (MIT); home-router-mcp (MIT); MiWiFi-API (MIT); xiaomi-router-cli (MIT); hass-miwifi (Apache-2.0)"
    override val possible = setOf(
        Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_USAGE, Cap.DEVICE_RATE, Cap.BLOCKED_LIST, Cap.BLOCK,
        Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.GUEST, Cap.REBOOT
    )

    override fun detect(http: Http): Match? {
        val o = try { Json.obj(http.get(INIT).text) } catch (e: IOException) { return null } catch (e: JsonException) { return null }
        if (o.l("code") != 0L || "romversion" !in o && "hardware" !in o) return null
        return Match(97, "It answers like Xiaomi's own software", o.s("displayName").orNull() ?: o.s("hardware").orNull())
    }
    override fun create(http: Http): RouterAdapter = Xiaomi(http)
    internal const val INIT = "/cgi-bin/luci/api/xqsystem/init_info"
}

class Xiaomi(private val http: Http) : RouterAdapter {
    override val family = XiaomiFamily
    private val seen = LinkedHashSet<Cap>()
    override val caps: Set<Cap> get() = seen.toSet()
    internal var pauseMs = 1500L

    private var token: String? = null
    private var secret: String? = null
    private var lastNonce = 0L
    private var init: Obj = emptyMap()
    /** What the numbers in the device list's "type" mean. They differ between versions, and the home page says which apply. */
    private var types: Map<Int, String>? = null
    /** How this router's own Wi-Fi page saves: all bands in one request, one band at a time, or null when the app doesn't know the page. */
    private var wifiWay: String? = null
    private var asksConfirm = false

    // ---- calls ----
    private fun raw(path: String, form: String?): ra.net.Resp = try {
        if (form == null) http.get(path) else http.post(path, form)
    } catch (e: IOException) { throw RouterException("The app can't reach the router", RouterException.Code.NETWORK, e) }
    finally { for (i in http.log.indices) http.log[i] = http.log[i].replace(Regex(";stok=[^/ ]*"), ";stok=…") } // the session key is part of the address here

    private fun api(path: String, args: List<Pair<String, String>> = emptyList(), post: Boolean = false, again: Boolean = true): Obj {
        val t = token ?: if (again && secret != null) signIn() else throw ended()
        val at = "/cgi-bin/luci/;stok=$t/api/$path"
        val r = if (post) raw(at, Http.form(args)) else raw(if (args.isEmpty()) at else at + "?" + Http.form(args), null)
        if (r.code == 404) no()
        val o = try { Json.obj(r.text) } catch (e: JsonException) { if (r.code == 200 && r.text.contains("<html", true) || r.code in listOf(401, 403)) null else throw RouterException("The router's answer made no sense to the app", cause = e) }
        val code = if (r.code == 401 || o == null) 401L else o.l("code")
        if (code == 401L) { token = null; if (again && secret != null) { signIn(); return api(path, args, post, false) }; throw ended() }
        if (code != 0L) throw RouterException("The router refused that (its code is $code)")
        return o!!
    }
    private fun part(path: String, vararg args: Pair<String, String>): Obj? = try { api(path, args.toList()) } catch (e: RouterException) {
        if (e.code in setOf(RouterException.Code.NETWORK, RouterException.Code.SESSION, RouterException.Code.WRONG_PASSWORD, RouterException.Code.LOCKED)) throw e else null
    }
    private fun page(path: String): String? = token?.let { t -> raw("/cgi-bin/luci/;stok=$t/web/$path", null) }?.takeIf { it.code == 200 && !it.text.trimStart().startsWith("{") }?.text

    override fun login(user: String, password: String) {
        logout(); seen.clear(); types = null; wifiWay = null
        secret = password
        try { signIn() } catch (e: Exception) { secret = null; throw e }
        probe()
    }

    private fun signIn(): String {
        val pw = secret ?: throw ended()
        init = try { Json.obj(raw(XiaomiFamily.INIT, null).text) } catch (e: JsonException) { throw RouterException("This doesn't answer like a Xiaomi router", RouterException.Code.UNSUPPORTED, e) }
        if (init.l("inited") == 0L) throw RouterException("This router isn't set up yet. Finish its first setup, then come back", RouterException.Code.UNSUPPORTED)
        val web = try { raw("/cgi-bin/luci/web", null).text } catch (e: RouterException) { "" }
        val key = Regex("\\bkey:\\s*'([0-9a-fA-F]{16,})'").find(web)?.groupValues?.get(1) ?: KEY
        val dev = Regex("\\bdeviceId\\s*=\\s*'([0-9a-fA-F:]+)'").find(web)?.groupValues?.get(1) ?: ""
        // The router takes a sign-in only when its time is later than the last one it saw from the same device.
        lastNonce = maxOf(System.currentTimeMillis() / 1000, lastNonce + 1)
        val nonce = "0_${dev}_${lastNonce}_${Crypto.random.nextInt(10000)}"
        val h: (String) -> String = if (init.l("newEncryptMode") == 1L) Crypto::sha256Hex else Crypto::sha1Hex
        val r = raw("/cgi-bin/luci/api/xqsystem/login", Http.form("username" to "admin", "password" to h(nonce + h(pw + key)), "logtype" to "2", "nonce" to nonce))
        val o = try { Json.obj(r.text) } catch (e: JsonException) { emptyMap() }
        val t = o.s("token").orNull()
        if (o.l("code") == 0L && t != null) { token = t; return t }
        secret = null
        throw when {
            r.code == 403 || o.l("code") == 403L -> RouterException("The router has stopped taking sign-ins for a while, usually after wrong passwords. Wait a few minutes", RouterException.Code.LOCKED)
            r.code == 401 || o.l("code") == 401L -> RouterException("The password is wrong", RouterException.Code.WRONG_PASSWORD)
            else -> RouterException("The router refused the sign-in" + (o.l("code")?.let { " (its code is $it)" } ?: ""))
        }
    }

    override fun logout() {
        val t = token; token = null; secret = null
        if (t != null) try { raw("/cgi-bin/luci/;stok=$t/web/logout", null) } catch (e: RouterException) { }
    }

    private fun probe() {
        seen += Cap.INFO; seen += Cap.REBOOT
        page("home")?.let { h ->
            val dict = Regex("typeDict\\s*=\\s*\\{([^}]*)\\}").find(h)?.groupValues?.get(1)
            types = dict?.let { d -> Regex("\\[?[\"']?(\\w+)[\"']?\\]?\\s*:\\s*(\\d+)").findAll(d).associate { it.groupValues[2].toInt() to it.groupValues[1] } }
                ?: mapOf(0 to "wired", 1 to "2g", 2 to "5g", 3 to "guest", 6 to "5gGame")
        }
        part("misystem/status")?.let { s ->
            if (s.o("wan")?.l("download") != null) seen += Cap.WAN_TRAFFIC
            if (s.objs("dev").any { it.l("download") != null }) seen += Cap.DEVICE_USAGE
        }
        if (part("xqnetwork/wan_info") != null || part("xqnetwork/pppoe_status") != null) seen += Cap.WAN
        list()
        val w = part("xqnetwork/wifi_detail_all")?.takeIf { it.objs("info").isNotEmpty() } ?: return
        seen += Cap.WIFI
        if (guest(w) != null) seen += Cap.GUEST
        val p = page("setting/wifi") ?: ""
        asksConfirm = p.contains("user_confirm")
        wifiWay = if (p.contains("xqnetwork/set_all_wifi")) "all" else if (Regex("xqnetwork/set_wifi\\b").containsMatchIn(p)) "one" else null
        if (wifiWay != null) seen += setOf(Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH)
    }

    // ---- reading ----
    override fun info(): RouterInfo {
        val s = part("misystem/status"); val hw = s?.o("hardware")
        return RouterInfo(
            if (init.l("isRedmi") == 1L) "Redmi" else "Xiaomi", init.s("displayName").orNull() ?: hw?.s("displayName").orNull() ?: init.s("hardware").orNull() ?: hw?.s("platform").orNull(),
            init.s("romversion").orNull() ?: hw?.s("version").orNull(), init.s("hardware").orNull() ?: hw?.s("platform").orNull(), s?.l("upTime"),
            memPct = s?.o("mem")?.d("usage")?.takeIf { it in 0.0..1.0 }?.let { Math.round(it * 100).toInt() }
        )
    }

    override fun wan(): WanInfo {
        val p = part("xqnetwork/pppoe_status"); val i = part("xqnetwork/wan_info")?.o("info"); val s = part("misystem/status")?.o("wan")
        if (p == null && i == null && s == null) no()
        val up = i?.l("uptime"); val state = p?.l("status")
        val dns = p?.a("dns")?.mapNotNull { it as? String } ?: listOfNotNull(i?.s("dnsAddrs"), i?.s("dnsAddrs1"))
        return WanInfo(
            if (state != null) state == 2L else up?.let { it > 0 }, p?.s("proto").orNull() ?: i?.o("details")?.s("wanType").orNull(),
            p?.o("ip")?.s("address").orNull() ?: i?.objs("ipv4")?.firstOrNull()?.s("ip").orNull(), up, dns.filter { it.orNull() != null },
            s?.l("download"), s?.l("upload"), kbps(s?.l("downspeed")), kbps(s?.l("upspeed")), lastError = if (state == 3L) "Dialing the provider failed" else null
        )
    }
    /** Speeds come in bytes a second. */
    private fun kbps(v: Long?) = v?.let { it * 8 / 1000 }

    private fun list(): List<Obj> {
        val l = part("misystem/devicelist", "mlo" to "1")?.also { seen += Cap.DEVICES }?.objs("list") ?: return emptyList()
        if (l.any { it.b("online") == false }) seen += Cap.OFFLINE_DEVICES
        if (l.any { it.o("statistics")?.l("downspeed") != null }) seen += Cap.DEVICE_RATE
        if (l.any { it.o("authority")?.l("wan") != null }) { seen += Cap.BLOCKED_LIST; seen += Cap.BLOCK }
        return l
    }
    private fun Obj.name() = s("name").orNull() ?: s("oname").orNull()

    override fun devices(): List<Device> {
        val count = part("misystem/status")?.objs("dev")?.mapNotNull { d -> mac(d.s("mac"))?.let { it to d } }?.toMap() ?: emptyMap()
        return list().mapNotNull { r ->
            val m = mac(r.s("mac")) ?: return@mapNotNull null
            val c = count[m]; val st = r.o("statistics"); val kind = r.l("type")?.let { types?.get(it.toInt()) }; val on = r.b("online") ?: true
            Device(
                m, r.name(), (r.objs("ip").firstOrNull { it.l("active") == 1L } ?: r.objs("ip").firstOrNull())?.s("ip").orNull(), on, when (kind) { null, "mesh" -> null; "wired" -> true; else -> false },
                band = when (kind) { "2g" -> "2.4"; "5g", "5gGame", "5g2" -> "5"; "6g" -> "6"; else -> null }, connectedSec = if (on) st?.l("online") ?: c?.l("online") else null,
                rxBytes = c?.l("download"), txBytes = c?.l("upload"), downKbps = kbps(st?.l("downspeed") ?: c?.l("downspeed")), upKbps = kbps(st?.l("upspeed") ?: c?.l("upspeed")),
                blocked = r.o("authority")?.l("wan")?.let { it == 0L }
            )
        }
    }

    // ---- blocking ----
    override fun blocked(): List<Blocked> = list().filter { it.o("authority")?.l("wan") == 0L }.mapNotNull { r -> mac(r.s("mac"))?.let { Blocked(it, r.name()) } }
    override fun block(mac: String, name: String?) = allow(mac, false)
    override fun unblock(mac: String) = allow(mac, true)

    private fun allow(mac: String, yes: Boolean) {
        val m = mac(mac) ?: throw RouterException("That device address isn't valid")
        fun row() = list().firstOrNull { mac(it.s("mac")) == m }
        val r = row() ?: throw RouterException("The router doesn't list that device now. Connect it once, then try again", RouterException.Code.UNSUPPORTED)
        if (r.l("isap") == 8L) throw RouterException("That is one of the router's own Wi-Fi extenders, so the app won't block it", RouterException.Code.UNSUPPORTED)
        val now = r.o("authority")?.l("wan") ?: no()
        val want = if (yes) 1L else 0L
        if (now == want) return
        api("xqsystem/set_mac_filter", listOf("mac" to m, "wan" to want.toString()))
        // A blocked device may leave the list at once. Then there is nothing to compare.
        if (!until { row()?.o("authority")?.l("wan").let { it == null || it == want } }) throw notApplied()
    }

    // ---- Wi-Fi ----
    private val slots = listOf("wl1", "wl0", "wl2") // the page's bands 1, 2 and 3
    private fun bandName(ifn: String?) = when (ifn) { "wl1" -> "2.4"; "wl0", "wl2" -> "5"; else -> null }
    private fun Obj.on() = (l("status") ?: 0) > 0
    /** The set value, where 0 is automatic. Some versions give only the one in use. */
    private fun Obj.set(k: String) = s(k) ?: o("channelInfo")?.s(k)
    private fun security(e: String?) = when (e) { "none" -> "open"; "wep" -> "wep"; "psk" -> "wpa"; "psk2" -> "wpa2"; "psk-mixed", "mixed-psk" -> "wpa+wpa2"; else -> null }
    private fun detail() = api("xqnetwork/wifi_detail_all")
    private fun Obj.row(ifn: String) = objs("info").firstOrNull { it.s("ifname") == ifn }
    private fun guest(w: Obj) = w.row("wl14") ?: part("xqnetwork/wifi_diag_detail_all")?.row("wl14")

    private fun net(r: Obj, id: String, band: String?, isGuest: Boolean = false) = WifiNet(
        id, r.s("ssid") ?: "", band, r.on(), isGuest, r.b("hidden"), security(r.s("encryption")), if (isGuest || id == ONE) null else id, password = r.s("password").orNull())

    override fun networks(): List<WifiNet> {
        val w = detail(); val rows = slots.mapNotNull { w.row(it) }
        // With one name for all bands the router keeps a single network, whose settings are those of the first band.
        val main = if (w.l("bsd") == 1L && rows.isNotEmpty()) listOf(net(rows[0], ONE, null)) else rows.map { net(it, it.s("ifname")!!, bandName(it.s("ifname"))) }
        return main + listOfNotNull(guest(w)?.let { net(it, "wl14", null, true) })
    }

    override fun radios(): List<Radio> {
        val w = detail()
        return slots.mapNotNull { w.row(it) }.map { r ->
            val set = r.s("channel")?.toIntOrNull(); val bw = r.set("bandwidth")?.toIntOrNull(); val list = r.objs("available_channels"); val ifn = r.s("ifname")!!
            Radio(
                ifn, bandName(ifn)!!, r.on(), r.o("channelInfo")?.l("channel")?.toInt()?.takeIf { it > 0 } ?: set?.takeIf { it > 0 }, set?.let { it == 0 }, bw?.takeIf { it > 0 }, bw?.let { it == 0 },
                list.mapNotNull { it.l("c")?.toInt()?.takeIf { c -> c > 0 } }, r.o("channelInfo")?.a("bandList")?.mapNotNull { it.toString().toIntOrNull() } ?: emptyList()
            )
        }
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        if (id == "wl14") throw RouterException("The app can only show this router's guest network, not change it", RouterException.Code.UNSUPPORTED)
        change.ssid?.let { if (it.toByteArray().size !in 1..32) throw RouterException("A Wi-Fi name needs 1 to 32 letters") }
        change.password?.let { if (it.length !in 8..63 || it.any { c -> c.code !in 32..126 }) throw RouterException("A Wi-Fi password needs 8 to 63 English letters, digits or signs") }
        val old = networks().firstOrNull { it.id == id } ?: throw RouterException("That Wi-Fi isn't on the router any more")
        if (change.security != null && change.security != old.security) no()
        if (change.password != null && old.security !in setOf("wpa", "wpa2", "wpa+wpa2", null)) throw RouterException("This network has no such password", RouterException.Code.UNSUPPORTED)
        val new = listOfNotNull(change.ssid?.let { "ssid" to it }, change.password?.let { "pwd" to it }, change.hidden?.let { "hidden" to bit(it) }, change.enabled?.let { "on" to bit(it) }).toMap()
        save(if (id == ONE) "wl1" else id, new) {
            val n = networks().firstOrNull { it.id == id }
            if (n == null) change.enabled == false // a band that is off can drop out of the list
            else (change.enabled == null || n.enabled == change.enabled) && (!n.enabled || (change.ssid == null || n.ssid == change.ssid) && (change.password == null || n.password == change.password) && (change.hidden == null || n.hidden == change.hidden))
        }
    }
    private fun bit(b: Boolean) = if (b) "1" else "0"

    override fun updateRadio(id: String, change: RadioChange) {
        val r = radios().firstOrNull { it.id == id } ?: throw RouterException("That Wi-Fi isn't on the router any more")
        change.channel?.let { if (it != 0 && r.channels.isNotEmpty() && it !in r.channels) throw RouterException("The router doesn't allow that channel here") }
        change.widthMhz?.let { if (it != 0 && r.widths.isNotEmpty() && it !in r.widths) throw RouterException("The router doesn't offer that channel width") }
        val new = listOfNotNull(change.channel?.let { "channel" to it.toString() }, change.widthMhz?.let { "bandwidth" to it.toString() }).toMap()
        save(id, new) { detail().row(id)?.let { x -> new.all { (k, v) -> x.set(k) == v } } == true }
    }

    /** Sends every field that the router's own page sends, with [new] in place for one band. */
    private fun save(ifn: String, new: Map<String, String>, done: () -> Boolean) {
        if (new.isEmpty()) return
        val way = wifiWay ?: no()
        val w = detail(); val one = w.l("bsd") == 1L
        if (one && (ifn != "wl1" || way == "one")) throw RouterException("The router runs all bands under one name now, so this can't be set for one band alone", RouterException.Code.UNSUPPORTED)
        fun fields(r: Obj, mine: Boolean, keys: Map<String, String>): List<Pair<String, String>> = keys.map { (k, from) ->
            val v = (if (mine) new[k] else null) ?: (if (from == "channel" || from == "bandwidth") r.set(from) else r.s(from))
                ?: throw RouterException("The router doesn't show all its Wi-Fi settings, so the app won't risk a change", RouterException.Code.UNSUPPORTED)
            // The page decodes these signs in a password before it sends it back, in a way that is not known.
            if (k == "pwd" && !(mine && "pwd" in new) && v.any { it in "&<>\"'%\\" }) throw RouterException("The Wi-Fi password has a sign that the app can't send back safely. Change this on the router's own page", RouterException.Code.UNSUPPORTED)
            k to v
        }
        val time = http.timeoutMs
        try {
            http.timeoutMs = maxOf(time, 50_000) // the router answers only after its Wi-Fi restarted
            if (way == "one") {
                val r = w.row(ifn) ?: throw notApplied(); val index = slots.indexOf(ifn) + 1
                if (index > 2) throw RouterException("The app can't change this band", RouterException.Code.UNSUPPORTED)
                quiet { api("xqnetwork/set_wifi", fields(r, true, FIELDS + EXTRA.filter { r.s(it.value) != null }) + ("wifiIndex" to index.toString())) }
            } else {
                val bands = if (one) listOf("wl1") else slots.filter { it != "wl2" || w.row(it) != null }
                val form = arrayListOf("bsd" to bit(one))
                for ((i, b) in bands.withIndex()) {
                    val r = w.row(b) ?: throw RouterException("One band is off and the router hides its settings. Turn it on from the router's own page first", RouterException.Code.UNSUPPORTED)
                    form += fields(r, b == ifn, FIELDS).map { (k, v) -> k + (i + 1) to v }
                }
                fun send(ok: String) = quiet { api("xqnetwork/set_all_wifi", if (asksConfirm && !one) form + ("user_confirm" to ok) else form, post = true) }
                // A channel that radar may use needs a wait, and the page asks for a second go for it.
                if (send("0")?.l("need_confirm") == 1L && asksConfirm) send("1")
            }
        } finally { http.timeoutMs = time }
        if (!until(done)) throw notApplied()
    }
    /** The Wi-Fi restart can swallow the answer. Reading back tells whether it worked. */
    private fun quiet(f: () -> Obj): Obj? = try { f() } catch (e: RouterException) { if (e.code == RouterException.Code.NETWORK) null else throw e }

    private fun until(done: () -> Boolean): Boolean {
        var lost: RouterException? = null
        repeat(10) {
            try { if (done()) return true; lost = null } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e; lost = e }
            Thread.sleep(pauseMs)
        }
        lost?.let { throw RouterException("The router took the change, but the app can't reach it now. Join the Wi-Fi again and check", RouterException.Code.NETWORK, it) }
        return false
    }

    override fun reboot() { api("xqsystem/reboot", listOf("client" to "web")); token = null }

    private fun ended() = RouterException("The router ended the session. Sign in again", RouterException.Code.SESSION)
    private fun notApplied() = RouterException("The router accepted the change but didn't apply it", RouterException.Code.NOT_APPLIED)
    private companion object {
        /** Public: every MiWiFi sign-in page carries the same one. */
        const val KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"
        const val ONE = "all"
        /** The router's field for each field that the page sends. */
        val FIELDS = linkedMapOf("on" to "status", "ssid" to "ssid", "encryption" to "encryption", "channel" to "channel", "bandwidth" to "bandwidth", "hidden" to "hidden", "txpwr" to "txpwr", "pwd" to "password")
        val EXTRA = linkedMapOf("txbf" to "txbf", "weakenable" to "weakenable", "weakthreshold" to "weakthreshold", "kickthreshold" to "kickthreshold")
    }
}
