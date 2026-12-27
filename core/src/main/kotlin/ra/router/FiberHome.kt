package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import java.io.IOException

/**
 * FiberHome fibre routers whose page asks `/cgi-bin/ajax?ajaxmethod=…`. The provider decides what an account may do there.
 * This adapter asks only for what that account's own menu holds, even if the router would answer more.
 */
object FiberHomeFamily : Family {
    override val id = "fiberhome"
    override val label = "FiberHome (HG6145 series)"
    /** Left empty: some of these routers have a second account that belongs to the provider. */
    override val defaultUser = ""
    override val reported = listOf("HG6145F", "HG6145F1")
    override val source = "Facts only, no code: the router's own pages as kept in github.com/dexter21767/socratech-webui-hg6145f1 (HG6145F1; they also name the HG6145F3 and a Telecom Egypt menu), " +
        "and the sign-in as described by github.com/zMazenDawood/fiberhome_exporter (GPL-3.0, HG6145F)."
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK, Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD,
        Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.WPS_READ, Cap.REBOOT)

    override fun detect(http: Http): Match? {
        // As the page itself asks. A router that checks where a request comes from refuses it without this.
        val from = mapOf("Referer" to "${http.base}/")
        fun ask(m: String): Obj? = try { FiberHome.parse(http.get("${FiberHome.AJAX}?ajaxmethod=$m&_=0.5", from).text) } catch (e: Exception) { null }
        val model = ask("get_device_name")?.s("ModelName").orNull()?.takeIf { Regex("[A-Za-z0-9 _.-]{2,30}").matches(it) }
        // The same answer holds the serial number, which the app leaves alone.
        val about = ask("get_operator"); val profile = about?.s("operator_name")?.takeIf { Regex("[A-Z0-9_]{2,30}").matches(it) }
        val sure = when {
            model != null -> 97
            ask("get_login_user")?.let { it.s("sessionid").orNull() != null && "session_valid" in it } == true || ask("get_acs_random")?.s("acsRandom").orNull() != null -> 85
            profile != null && "operators_code" in about -> 80
            else -> return null
        }
        return Match(sure, "Its sign-in page answers like FiberHome pages" + (profile?.let { ", provider profile $it" } ?: ""), model)
    }
    override fun create(http: Http): RouterAdapter = FiberHome(http)
}

class FiberHome(private val http: Http, private val pollMs: Long = 2000) : RouterAdapter {
    override val family = FiberHomeFamily
    private val found = java.util.EnumSet.noneOf(Cap::class.java)
    override val caps: Set<Cap> get() = found.toSet()
    private var user = ""; private var password = ""; private var signedIn = false; private var fresh = false
    /** From the router, for this session. It hides the password, the Wi-Fi names and the Wi-Fi passwords from a quick look. */
    private var key = OLD_KEY
    private var kind = 0
    private var model: String? = null; private var profile: String? = null
    private val missing = HashSet<String>()
    private var facts: List<String> = emptyList()

    // Requests

    private fun page(name: String) = mapOf("Referer" to "${http.base}/html/$name.html")
    private fun ask(method: String, at: String = "main_inter"): Obj? = try { http.get("$AJAX?ajaxmethod=$method&_=${Math.random()}", page(at)).let { if (it.code == 200) parse(it.text) else null } } catch (e: IOException) { throw zteNet(e) }
    private fun post(method: String, form: List<Pair<String, String>>, at: String = "main_inter"): Obj? {
        // The page asks for a new number before each change.
        val session = ask("get_refresh_sessionid", at)?.s("sessionid").orNull() ?: ask("get_login_user", at)?.s("sessionid").orNull()
            ?: throw RouterException("The router didn't give the code that this needs.", if (signedIn) RouterException.Code.OTHER else RouterException.Code.UNSUPPORTED)
        return try { http.post(AJAX, Http.form(form + listOf("sessionid" to session, "ajaxmethod" to method, "_" to Math.random().toString())), "application/x-www-form-urlencoded", page(at) + ("Origin" to http.base)).let { if (it.code == 200) parse(it.text) else null } } catch (e: IOException) { throw zteNet(e) }
    }

    private fun seal(s: String): String = Crypto.hex(Crypto.aesCbc(true, key, key, s.toByteArray())).uppercase()
    /** Null when it is hidden in a way that the app can't undo. */
    private fun unseal(s: String?): String? = when {
        s == null -> null
        s.length >= 32 && s.length % 32 == 0 && s.all { it in '0'..'9' || it in 'A'..'F' || it in 'a'..'f' } -> try { String(Crypto.aesCbc(false, key, key, Crypto.unhex(s)), Charsets.UTF_8) } catch (e: Exception) { null }
        else -> s
    }

    override fun login(user: String, password: String) {
        found.clear(); missing.clear(); good = null; signedIn = false
        if (user.isBlank()) throw RouterException("Type the user name too. It is on the label of the router, next to the password of its page.")
        signIn(user.trim(), password)
        this.user = user.trim(); this.password = password; signedIn = true; fresh = true
        try { probe() } finally { fresh = false }
    }

    /** One try, never more: the router locks after three wrong ones. */
    private fun signIn(user: String, password: String) {
        http.cookies.clear()
        val code = ask("get_acs_random", LOGIN)?.s("acsRandom").orNull()
        key = when { code == null -> OLD_KEY; code.length >= 22 -> code.substring(6, 22).toByteArray(); else -> throw unknown() }
        if (key.size != 16) throw unknown()
        val r = post("do_login", listOf("username" to user, "loginpd" to seal(password), "port" to "0"), LOGIN)
        when (r?.l("login_result")) {
            0L -> { }
            1L -> throw RouterException("Someone else is signed in to the router now. Close the router's page on the other phone or computer and try again.", RouterException.Code.BUSY)
            2L -> throw zteLocked(0)
            3L, 9L -> throw RouterException("The provider has turned this account off on the router.", RouterException.Code.UNSUPPORTED)
            4L -> throw RouterException(ZTE_REFUSED, RouterException.Code.WRONG_PASSWORD)
            null -> throw RouterException("The router gave no clear answer to the sign-in.")
            else -> throw RouterException("The router refused the sign-in and gave a reason that the app doesn't know (${r.l("login_result")}).")
        }
        val me = try { http.post("/cgi-bin/is_logined.cgi?_=${Math.random()}", "", "application/x-www-form-urlencoded", page("main_inter")).let { if (it.code == 200) parse(it.text) else null } } catch (e: IOException) { null }
        if (me?.s("result") == "0") { http.cookies.clear(); throw RouterException("The router took the password but opened no session. Close its page on other devices and try again.", RouterException.Code.BUSY) }
        kind = (me?.l("user") ?: ask("get_login_user")?.l("login_user") ?: 1).toInt()
    }
    private fun unknown() = RouterException("The router's sign-in page answered in a way the app doesn't know.", RouterException.Code.UNSUPPORTED)
    private fun ended() = RouterException("The router ended the session, probably because someone else signed in. Sign in again.", RouterException.Code.SESSION)

    override fun logout() {
        if (!signedIn) return
        try { post("do_logout", listOf("username" to if (kind == 4) "fiber" else if (kind == 2) "admin" else "common")) } catch (e: RouterException) { }
        signedIn = false; password = ""; http.cookies.clear()
    }

    /** [method] must be one that the signed-in account's own pages use. */
    private fun read(method: String): Obj {
        if (!signedIn) throw ended()
        var r = if (method in missing) null else ask(method)
        // The answer is the same for a session that ended and for a page that this account doesn't get, so a page that worked tells them apart.
        if (r?.l("session_valid") == 0L && !fresh && (method == good || good == null || ask(good!!)?.l("session_valid") != 1L)) {
            signedIn = false
            try { signIn(user, password) } catch (e: RouterException) { password = ""; throw if (e.code == RouterException.Code.WRONG_PASSWORD) ended() else e }
            signedIn = true
            r = ask(method)
        }
        // Right after a sign-in, "no session" means that this account doesn't get the answer.
        if (r == null || r.l("session_valid") == 0L) { missing += method; throw RouterException("This router doesn't have the page that the app needs for this.", RouterException.Code.UNSUPPORTED) }
        if (good == null) good = method
        return r
    }
    private var good: String? = null
    private fun <T> part(f: () -> T): T? = try { f() } catch (e: RouterException) { if (e.code in setOf(RouterException.Code.SESSION, RouterException.Code.BUSY, RouterException.Code.LOCKED)) throw e; null }

    private fun change(method: String, form: List<Pair<String, String>>) {
        // A change to the Wi-Fi can cut the reply off, so reading back decides.
        val r = try { post(method, form) } catch (e: RouterException) { if (sent(e)) return else throw e }
        if (r?.l("session_valid") == 0L) throw RouterException("The router ended the session before it made the change. Try again.", RouterException.Code.SESSION)
    }
    private fun confirm(check: () -> Boolean) {
        var last: RouterException? = null
        for (i in 1..5) {
            last = null
            try { if (check()) return } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; last = e }
            if (i < 5) Thread.sleep(pollMs)
        }
        if (last != null) throw RouterException("The change was sent, but the app couldn't check it. If the phone lost the Wi-Fi, connect again and look.", last.code, last)
        throw RouterException("The router accepted the change but didn't make it. The provider may have closed this setting for your account.", RouterException.Code.NOT_APPLIED)
    }

    // What this router has

    /** The provider's menu shows the filter pages only to the administrator's account. */
    private val manages get() = kind == 2 || kind == 4

    private fun probe() {
        val caps = part { read("show_device_info") }
        model = caps?.s("ModelName").orNull() ?: part { read("get_device_name").s("ModelName").orNull() }
        profile = caps?.s("operator_name").orNull()
        val base = part { read("get_base_info") }
        if (base != null) { found += Cap.INFO; model = model ?: base.s("ModelName").orNull() }
        if (part { lines().isNotEmpty() } == true) { found += Cap.WAN; if (base?.l("ponBytesReceived") != null) found += Cap.WAN_TRAFFIC }
        val hosts = part { hosts() }
        if (hosts != null) { found += Cap.DEVICES; found += Cap.OFFLINE_DEVICES; learn(hosts) }
        val nets = part { nets() }.orEmpty()
        if (nets.isNotEmpty()) {
            found += listOf(Cap.WIFI, Cap.WIFI_SWITCH)
            if (nets.any { it.ssid != null }) found += listOf(Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE)
            if (listOf("2.4", "5").any { b -> part { radio(b) } != null }) found += listOf(Cap.CHANNEL, Cap.WIDTH)
            if (part { read("get_wps_info").s("Enable2g") } != null) found += Cap.WPS_READ
        }
        if (manages && part { filter() } != null) { found += Cap.BLOCKED_LIST; found += Cap.BLOCK }
        found += Cap.REBOOT // in the menu of both accounts
        facts = listOf("Account" to when (kind) { 1 -> "ordinary"; 2 -> "administrator"; 4 -> "provider"; else -> "kind $kind" }, "Provider profile" to (profile ?: "not told"), "Key for sign-in" to if (key === OLD_KEY) "older kind" else "from the router",
            // Names of fields only, never what is in them.
            "Fields of a device" to hosts?.firstOrNull()?.keys?.joinToString(" "), "Fields of a network" to nets.firstOrNull()?.row?.keys?.joinToString(" "), "Fields of the filter" to if (Cap.BLOCK in found) part { filter().keys.joinToString(" ") } else "not in this account's menu",
            "One name for both bands" to nets.any { it.steered }.toString(), "Pages without an answer" to missing.joinToString(" ").ifEmpty { "none" }).map { "${it.first}: ${it.second ?: "none"}" }
    }
    override fun facts() = facts
    override fun why(cap: Cap): String? = if ((cap == Cap.BLOCK || cap == Cap.BLOCKED_LIST) && signedIn && !manages) "This router shows its blocking page only to the administrator's account, which providers often keep. The account you signed in with doesn't have it, so ask your provider." else null

    override fun info(): RouterInfo {
        val r = read("get_base_info"); val total = r.l("mem_total") ?: 0; val free = r.l("mem_free")
        return RouterInfo("FiberHome", r.s("ModelName").orNull() ?: model, r.s("SoftwareVersion").orNull(), r.s("HardwareVersion").orNull(), r.l("uptime"), r.d("cpu_usage")?.toInt()?.takeIf { it in 0..100 },
            if (total > 0 && free != null && free in 0..total) ((total - free) * 100 / total).toInt() else null)
    }

    private fun lines(): List<Obj> = read("get_allwan_info").objs("wan")
    override fun wan(): WanInfo {
        // There are other lines for the phone and for the provider's own use.
        val w = lines().filter { "INTERNET" in it.s("ServiceList").orEmpty().uppercase() }.let { l -> l.firstOrNull(::up) ?: l.firstOrNull() } ?: throw RouterException("The router didn't say anything about the internet connection.")
        val base = part { read("get_base_info") }; val on = up(w)
        return WanInfo(on, w.s("AddressingType").orNull(), w.s("ExternalIPAddress").orNull().takeIf { on }, w.l("Uptime"), w.s("DNSServers").orEmpty().split(",").mapNotNull { it.orNull() },
            // Counted on the fibre, so what the router received is the home's download.
            base?.l("ponBytesReceived"), base?.l("ponBytesSent"), lastError = w.s("LastConnectionError").orNull()?.takeIf { it != "ERROR_NONE" })
    }
    private fun up(w: Obj) = w.s("ConnectionStatus").equals("Connected", true)

    // Devices

    private fun hosts(): List<Obj> = (read("get_lan_status").o("lan_status") ?: throw RouterException("The router didn't show its devices.")).objs("data")
    private fun learn(l: List<Obj>) { if (l.any { signal(it) != null }) found += Cap.DEVICE_SIGNAL }
    private fun signal(h: Obj): Int? = h.l("rssi")?.toInt()?.takeIf { it in -120..-1 }

    /** The router's own mesh boxes. */
    private fun box(h: Obj) = h.s("DeviceType").orEmpty().uppercase() in setOf("AGENT", "AP")
    /** The page leaves out the others: gone, without an address, or with a lease that has run out. */
    private fun online(h: Obj) = h.s("Active") != "0" && h.s("flag") != "-1" && h.s("IPAddress").orNull() != null && !(h.s("AddressSource").equals("DHCP", true) && h.s("LeaseTimeRemaining") == "0")

    override fun devices(): List<Device> {
        val list = hosts(); learn(list)
        val names = part { nets() }.orEmpty()
        val blocked = if (Cap.BLOCKED_LIST in found) part { blocked().map { it.mac }.toSet() } else null
        return list.filter { !box(it) }.mapNotNull { h ->
            val m = mac(h.s("MACAddress")) ?: return@mapNotNull null
            val ip = h.s("IPAddress").orNull(); val port = h.s("Layer2Interface").orEmpty()
            val wired = if (h.s("InterfaceType").equals("Ethernet", true) || "LANEthernet" in port) true else if ("WLAN" in port || h.s("InterfaceType").orNull() != null) false else null
            // 1 to 4 are the 2.4 GHz networks, the rest are 5 GHz.
            val n = if (wired == false) port.split(".").getOrNull(4)?.toIntOrNull() else null
            val online = online(h)
            Device(m, h.s("HostName").orNull()?.takeIf { it != "HostName_unknow" }, ip, online, wired, n?.let { if (it <= 4) "2.4" else "5" }, names.firstOrNull { it.index == n }?.ssid, if (wired == true) null else signal(h),
                if (wired == true) null else h.l("Tx_rate")?.let { (it / 1000).toInt() }?.takeIf { it > 0 }, h.l("ClientUpTime")?.takeIf { online && it > 0 }, blocked = blocked?.contains(m))
        }
    }

    // Blocking: the router's filter of device addresses, which keeps a device from the internet

    private fun filter(): Obj = read("get_ipv4_mac_filter_info").o("ipv4_mac_filter_info")?.takeIf { "MACFEnable" in it && "MACFMode" in it } ?: throw RouterException("The router didn't show its block list.", RouterException.Code.UNSUPPORTED)
    private fun Obj.rules() = objs("mac_filter_data")
    private fun Obj.active() = s("Enable") == "1"
    private fun Obj.allDay() = s("TimeStart").orEmpty().trimStart('0') == ":00" && s("TimeStop") == "23:59"

    override fun blocked(): List<Blocked> {
        if (Cap.BLOCKED_LIST !in found) no()
        val f = filter(); if (f.s("MACFEnable") != "1" || f.s("MACFMode") != "black") return emptyList()
        return f.rules().filter { it.active() }.mapNotNull { mac(it.s("MAC")) }.distinct().map { Blocked(it) }
    }

    override fun block(mac: String, name: String?) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        val f = filter(); val rules = f.rules(); val on = f.s("MACFEnable") == "1"; val black = f.s("MACFMode") == "black"
        val mine = rules.firstOrNull { mac(it.s("MAC")) == m }
        if (!black && (on || rules.isNotEmpty())) throw RouterException("The router's filter is set to let only listed devices online. The app doesn't change that, because it could cut off the others.", RouterException.Code.UNSUPPORTED)
        if (!on && rules.any { it.active() && it !== mine }) throw RouterException("The router's filter is off and still holds older entries. Turning it on would block those devices too, so nothing was changed. Clear them on the router's page first.", RouterException.Code.UNSUPPORTED)
        if (mine == null && rules.size >= 128) throw RouterException("The router's block list is full. It holds 128 devices.")
        if (!on || !black) {
            change(SET_FILTER, listOf("action" to "enable", "ipv4_mac_filter_enable" to "1", "ipv4_mac_filter_mode" to "black"))
            confirm { filter().let { it.s("MACFEnable") == "1" && it.s("MACFMode") == "black" } }
        }
        if (mine == null || !mine.active() || !mine.allDay()) {
            val which = if (mine == null) listOf("action" to "add") else listOf("action" to "edit", "ipv4_mac_filter_index" to mine.s("ipv4_mac_filter_index").orEmpty())
            change(SET_FILTER, which + listOf("MAC" to m, "TimeStart" to "00:00", "TimeStop" to "23:59", "Enable" to "1"))
        }
        confirm { m in blocked().map { it.mac } }
    }

    override fun unblock(mac: String) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        val f = filter(); if (f.s("MACFMode") != "black") return
        val mine = f.rules().filter { mac(it.s("MAC")) == m }.mapNotNull { it.s("ipv4_mac_filter_index") }
        if (mine.isEmpty()) return
        change(SET_FILTER, listOf("action" to "delete", "ipv4_mac_filter_index" to mine.joinToString(",")))
        confirm { filter().rules().none { mac(it.s("MAC")) == m } }
    }

    // Wi-Fi

    private inner class Net(val band: String, val index: Int, val row: Obj) {
        val id = "$band-$index"
        val ssid = unseal(row.s("SSID"))
        /** The router runs one name on both bands. Its page for single networks leaves this one out. */
        val steered = row.s("bandsteering_enable") == "1"
        val on = row.s("Enable") == "1"
        val state get() = stateOf(row, on)
    }
    private data class State(val on: Boolean, val ssid: String?, val hidden: Boolean, val security: String?, val password: String?)
    /** The page for one shared name gets that name as it is, and all others hidden. */
    private fun stateOf(r: Obj, on: Boolean, plainName: Boolean = false): State { val s = security(r); return State(on, if (plainName) r.s("SSID") else unseal(r.s("SSID")), r.s("X_FH_SSIDHide") == "0", s, if (s in PROTECTED) unseal(r.s("PreSharedKey"))?.takeIf { it.isNotEmpty() } else null) } // 1 means shown, whatever the name says

    private fun nets(): List<Net> = part { read("get_wifi_status").objs("wifi_status") }.orEmpty().mapIndexed { i, r -> Net("2.4", i + 1, r) } +
        part { read("get_wifi_status_5G").objs("wifi_status5g") }.orEmpty().mapIndexed { i, r -> Net("5", r.l("index")?.toInt() ?: (i + 5), r) }

    private fun security(r: Obj): String? = when (r.s("BeaconType")) {
        "None", "Basic" -> if (r.s("BasicEncryptionModes") == "WEPEncryption" || r.s("BasicAuthenticationMode") in setOf("SharedKey", "Both")) "wep" else "open"
        "WPA" -> "wpa"; "11i" -> "wpa2"; "WPA/WPA2" -> "wpa+wpa2"; "WPA2/WPA3" -> "wpa2+wpa3"; "WPA3" -> "wpa3"; else -> null
    }

    override fun networks(): List<WifiNet> {
        val wps = part { read("get_wps_info") }
        val online = part { hosts() }?.filter { online(it) && !box(it) }?.mapNotNull { it.s("Layer2Interface")?.takeIf { p -> "WLAN" in p }?.split(".")?.getOrNull(4)?.toIntOrNull() }?.groupingBy { it }?.eachCount()
        val list = nets(); if (list.isEmpty()) throw RouterException("The router didn't show its Wi-Fi networks.")
        val first = list.groupBy { it.band }.mapValues { it.value.first() }
        return list.map { n ->
            val s = n.state
            WifiNet(n.id, s.ssid.orEmpty(), n.band, n.on && n.row.s("RadioEnabled") != "0", hidden = if ("X_FH_SSIDHide" in n.row) s.hidden else null, security = s.security, radioId = n.band, clients = online?.let { it[n.index] ?: 0 },
                wps = if (first[n.band] === n) wps?.b(if (n.band == "2.4") "Enable2g" else "Enable5g") else null, password = s.password)
        }
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        if (Cap.WIFI_SWITCH !in found) no()
        change.ssid?.let { if (it.isEmpty() || it.toByteArray().size > 32 || it.any { c -> c < ' ' }) throw RouterException("A Wi-Fi name has 1 to 32 characters, and fewer in Arabic.") }
        change.password?.let { if (it.length !in 8..63 || it.any { c -> c !in ' '..'~' }) throw RouterException("The Wi-Fi password must have 8 to 63 English letters, digits and signs.") }
        change.security?.let { if (it !in SECURITIES) throw RouterException(if (it == "open") "The app doesn't remove the password of a network." else "This router doesn't offer that kind of security to the app.", RouterException.Code.UNSUPPORTED) }
        val n = nets().firstOrNull { it.id == id } ?: throw RouterException("The router no longer has that network.")
        val steer = if (n.steered) read(STEERING).o("bandSteering") ?: throw RouterException("The router didn't show the settings of its shared Wi-Fi name, so nothing was changed.") else null
        val row = steer ?: n.row; val now = stateOf(row, n.on, steer != null); val radioOff = n.row.s("RadioEnabled") == "0"
        if (now.ssid == null || now.security == null || now.security == "wep") throw RouterException("This network is set up in a way that the app can't send back safely. Change it on the router's own page.", RouterException.Code.UNSUPPORTED)
        val want = State(change.enabled ?: now.on, change.ssid ?: now.ssid, change.hidden ?: now.hidden, change.security ?: now.security, change.password ?: now.password)
        if (change.enabled == true && radioOff) {
            change(if (n.band == "2.4") "setWlanBasicCfg" else "setWlanBasicCfg_5G", listOf("mode" to "setWifiEnable") + (if (n.band == "5") listOf("wifiIndex" to "${n.index}") else emptyList()) + ("RadioEnabled" to "1"))
            confirm { nets().firstOrNull { it.id == id }?.row?.s("RadioEnabled") != "0" }
        }
        if (want == now) return
        if (steer != null && want.on != now.on) throw RouterException("The router uses one Wi-Fi name for both bands, so this one can't be turned off by itself. Turn off that option (band steering) on the router's page first.", RouterException.Code.UNSUPPORTED)
        if (want.security !in PROTECTED && change.password != null) throw RouterException("This network has no password, so there is none to change. Choose a kind of security first.")
        if (want.security in PROTECTED && want.password.isNullOrEmpty()) throw RouterException("The app couldn't read the current Wi-Fi password, which this change must send back. Give a password with the change.")
        val tellsHidden = steer == null || profile in HIDE_WHEN_STEERED
        if (want.hidden != now.hidden && !tellsHidden) throw RouterException("The router can't hide this name while it uses one name for both bands.", RouterException.Code.UNSUPPORTED)
        if (want.hidden && !now.hidden && part { read("get_wps_info") }?.let { it.b("Enable2g") == true && (n.band == "2.4" || steer != null) || it.b("Enable5g") == true && (n.band == "5" || steer != null) } == true)
            throw RouterException("The router doesn't hide a name while WPS is on. Turn WPS off on its page first, which is safer anyway.", RouterException.Code.UNSUPPORTED)

        // The whole page goes back, as the router's own page sends it, or the router could reset the rest.
        val beacon = if (want.security == now.security) row.s("BeaconType")!! else SECURITIES.getValue(want.security!!)
        val f = ArrayList<Pair<String, String>>(); val name = "SSID" to seal(want.ssid!!); val hide = "X_FH_SSIDHide" to if (want.hidden) "0" else "1"
        if (steer == null) f += listOf("wifiIndex" to "${n.index}", "Enable" to if (want.on) "1" else "0", name, hide)
        else { f += "action" to "info"; if (!newChip) f += name; if (tellsHidden) f += hide }
        if (want.security == "open") f += listOf("BeaconType" to if (newChip) "None" else "Basic", "BasicAuthenticationMode" to "OpenSystem", "BasicEncryptionModes" to "None")
        else {
            f += listOf("BeaconType" to beacon, "WPAEncryptionModes" to if (want.security == now.security) row.s("WPAEncryptionModes").orNull() ?: cipher(beacon) else cipher(beacon), "PreSharedKey" to seal(want.password!!))
            if (beacon == "11i" || beacon == "WPA/WPA2") row.s("X_FH_WPARekeyInterval").orNull()?.let { f += "X_FH_WPARekeyInterval" to it }
        }
        if (steer != null) {
            for (k in listOf("X_FH_RSSIThreshold_2G", "X_FH_RSSIThreshold_5G")) row.s(k)?.let { f += k to it }
            if (newChip) f += listOf(name, "X_FH_BandSteeringEnable" to "1")
            change(if (newChip) "set_bandSteering_wlan_MTK" else "set_bandSteering_wlan", f)
            confirm { read(STEERING).o("bandSteering")?.let { stateOf(it, n.on, true) } == want }
        } else {
            change(if (n.band == "2.4") "setWlanAdvancedCfg" else "setWlanAdvancedCfg_5G", f)
            confirm { nets().firstOrNull { it.id == id }?.state == want }
        }
    }
    /** The page sends some things in another way on these two models. */
    private val newChip get() = model == "HG6145F3" || model == "HG6145F4"
    private fun cipher(beacon: String) = if (beacon == "WPA/WPA2") "TKIPandAESEncryption" else "AESEncryption"

    /** The page's codes for a width. An automatic one is remembered, so that undo brings back the same. */
    private val autoCode = HashMap<String, String>()
    private fun radio(band: String): Obj? = read(if (band == "2.4") "wlanBasicSettings" else "wlanBasicSettings_5G").o("wifi_status")?.takeIf { "Channel" in it && "X_FH_ChannelWidth" in it }
    private fun channels(band: String): List<Int> {
        val s = part { read(if (band == "2.4") "get_wifi_possible_channels_2g" else "get_wifi_possible_channels_5g").s("channels") }.orEmpty()
        val span = Regex("^\\s*(\\d+)\\s*-\\s*(\\d+)\\s*$").find(s)
        return if (span != null) (span.groupValues[1].toInt()..span.groupValues[2].toInt().coerceAtMost(200)).toList() else s.split(",").mapNotNull { it.trim().toIntOrNull() }
    }
    private fun widths(band: String, r: Obj) = when { r.s("Standard") in setOf("a", "b", "g", "bg") -> listOf(20); band == "2.4" || r.s("Standard") == "an" -> listOf(20, 40); r.s("Standard") == "ax" -> listOf(20, 40, 80, 160); else -> listOf(20, 40, 80) }

    override fun radios(): List<Radio> {
        val nets = part { nets() }.orEmpty()
        return listOf("2.4", "5").mapNotNull { b ->
            val r = part { radio(b) } ?: return@mapNotNull null; val set = r.l("Channel")?.toInt(); val auto = set == 0 || r.s("AutoChannelEnable") == "1"
            val used = nets.filter { it.band == b }.firstNotNullOfOrNull { it.row.l("channelIsInUse")?.toInt()?.takeIf { c -> c > 0 } }
            val code = r.s("X_FH_ChannelWidth"); val wide = code in AUTO_CODES; if (wide) autoCode[b] = code!!
            // Some providers' pages call the code for 160 MHz automatic.
            Radio(b, b, r.s("RadioEnabled") != "0", used ?: set?.takeIf { it > 0 }, auto, WIDTHS[code], if (b == "2.4") wide else if (wide) true else null, channels(b), widths(b, r))
        }
    }

    override fun updateRadio(id: String, change: RadioChange) {
        if (Cap.CHANNEL !in found) no()
        val r = (if (id == "2.4" || id == "5") radio(id) else null) ?: throw RouterException("The router doesn't have that Wi-Fi band.")
        val oldCode = r.s("X_FH_ChannelWidth").orEmpty()
        val code = change.widthMhz?.let { w ->
            if (w == 0) (if (oldCode in AUTO_CODES) oldCode else autoCode[id] ?: "2")
            else { if (w !in widths(id, r)) throw RouterException("This band can't use a width of $w MHz."); CODES.getValue(w) }
        } ?: oldCode
        val old = r.s("Channel").orEmpty(); val ch = change.channel?.toString() ?: old
        if (ch != "0" && ch != old) channels(id).let { if (it.isNotEmpty() && ch.toInt() !in it) throw RouterException("Channel $ch can't be used here. Choose one of ${it.joinToString(", ")}, or automatic.") }
        if (code == oldCode && ch == old) return
        val mesh = part { read("get_multiAP_enable").o("multiAP_enable")?.s("Enable") } == "1"
        val f = ArrayList(listOf("mode" to "setWifiValue")); if (mesh) f += "multiAP_enable" to "1"
        f += listOf("X_FH_ChannelWidth" to code, "Channel" to ch, "AutoChannelEnable" to if (ch == "0") "1" else "0")
        val guard = r.s(if (id == "2.4") "X_FH_SGI" else "X_FH_GuardInterval") ?: throw RouterException("The router didn't show all settings of this band, which must be sent back, so nothing was changed.")
        if (id == "5") f += "X_FH_GuardInterval" to guard
        f += "X_FH_SGI" to guard
        if (id == "5") f += "wifiIndex" to (r.s("index") ?: throw RouterException("The router didn't show all settings of this band, which must be sent back, so nothing was changed."))
        f += listOf("Standard" to r.s("Standard").orEmpty(), "device_type" to model.orEmpty(), "custom" to "")
        change(if (id == "2.4") "setWlanBasicCfg" else "setWlanBasicCfg_5G", f)
        confirm { radio(id)?.let { it.s("Channel") == ch && it.s("X_FH_ChannelWidth") == code } == true }
    }

    override fun reboot() {
        if (Cap.REBOOT !in found) no()
        part { read("get_login_user") } // renews a session that has run out
        try { post("set_onu_reboot", emptyList()) } catch (e: RouterException) { if (!sent(e)) throw e } // it may be gone before it answers
        signedIn = false
    }

    companion object {
        internal const val AJAX = "/cgi-bin/ajax"
        private const val LOGIN = "login_inter"; private const val SET_FILTER = "set_ipv4_mac_filter_info"; private const val STEERING = "get_bandSteering_wlan"
        /** Written into the pages of firmware from before the router sent its own. */
        private val OLD_KEY = "opqrstuvwxyz{|}~".toByteArray()
        private val SECURITIES = mapOf("wpa2" to "11i", "wpa+wpa2" to "WPA/WPA2", "wpa2+wpa3" to "WPA2/WPA3", "wpa3" to "WPA3")
        private val PROTECTED = SECURITIES.keys + "wpa"
        private val HIDE_WHEN_STEERED = setOf("EG_TELECOM", "PLE_PALTEL", "MY_TM")
        private val WIDTHS = mapOf("0" to 20, "1" to 40, "2" to 40, "3" to 80, "4" to 160, "10" to 160, "11" to 160)
        private val AUTO_CODES = setOf("2", "10", "11")
        private val CODES = mapOf(20 to "0", 40 to "1", 80 to "3", 160 to "4")

        /** The router writes a dot as "_point_", and some firmware puts a header line into the text. */
        internal fun parse(text: String): Obj? = try { Json.obj(text.substringAfter("Content-type: application/json").trim().replace("_point_", ".")) } catch (e: JsonException) { null }
    }
}
