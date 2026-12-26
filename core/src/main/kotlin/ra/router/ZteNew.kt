package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.IOException
import java.security.PublicKey

internal typealias Row = Map<String, String>

/** Replies of the newer ZTE pages: objects with instances, each a list of ParaName and ParaValue pairs. */
internal class ZteReply(val objects: Map<String, List<Row>>, val encrypted: Map<String, List<String>>, val texts: Map<String, String>, val rootText: String) {
    operator fun get(name: String): List<Row> = objects[name] ?: emptyList()
    fun find(name: String, id: String?): Row? = this[name].firstOrNull { it["_InstID"] == id }
    val error: String? get() = texts["IF_ERRORSTR"]?.trim()?.takeIf { it.isNotEmpty() && it !in OK }

    companion object {
        private val OK = setOf("SUCC", "SUCCESS", "OK")
        private val TOKEN = Regex("<!\\[CDATA\\[([\\s\\S]*?)\\]\\]>|<!--[\\s\\S]*?-->|<(/?)([A-Za-z_][\\w.:-]*)[^<>]*?(/?)>|([^<]+)")
        private val ENTITY = Regex("&(#[xX][0-9a-fA-F]+|#\\d+|amp|lt|gt|quot|apos);")

        fun unescape(s: String): String = if ('&' !in s) s else ENTITY.replace(s) { m ->
            val e = m.groupValues[1]
            when (e) {
                "amp" -> "&"; "lt" -> "<"; "gt" -> ">"; "quot" -> "\""; "apos" -> "'"
                else -> (if (e[1] == 'x' || e[1] == 'X') e.substring(2).toIntOrNull(16) else e.substring(1).toIntOrNull())
                    ?.takeIf { Character.isValidCodePoint(it) }?.let { String(Character.toChars(it)) } ?: m.value
            }
        }

        /**
         * Null when the text isn't such a reply, for example a sign-in page. Written by hand, because a strict
         * XML reader would drop the whole list when one device has an odd character in its name.
         */
        fun parse(body: String): ZteReply? {
            val s = body.trimStart('\uFEFF', ' ', '\t', '\r', '\n')
            if (!s.startsWith("<") || s.startsWith("<!DOCTYPE", true) || s.startsWith("<html", true) || s.startsWith("<script", true)) return null
            val objects = LinkedHashMap<String, MutableList<Row>>(); val encrypted = LinkedHashMap<String, MutableList<String>>(); val texts = LinkedHashMap<String, String>()
            val path = ArrayList<String>(); val text = StringBuilder(); val root = StringBuilder()
            var row: LinkedHashMap<String, String>? = null; var name = ""; var before = ""; var instances = false
            fun close(tag: String) {
                val value = text.toString(); text.setLength(0)
                when {
                    path.size == 4 && tag == "ParaName" -> name = value.trim()
                    path.size == 4 && tag == "ParaValue" -> row?.put(name, value)
                    path.size == 3 && tag == "Instance" -> { row?.let { objects.getOrPut(path[1]) { ArrayList() }.add(it) }; row = null }
                    path.size == 2 && tag == "encode" -> encrypted.getOrPut(before) { ArrayList() } += value.split(",").map { it.trim() }.filter { it.isNotEmpty() } // it describes the object before it
                    path.size == 2 -> { before = tag; if (instances) objects.getOrPut(tag) { ArrayList() } else { texts[tag] = value; if (value.isBlank()) objects.getOrPut(tag) { ArrayList() } } }
                }
            }
            for (m in TOKEN.findAll(s)) {
                val (cdata, end, tag, self, plain) = m.destructured
                when {
                    tag.isEmpty() -> { val t = if (cdata.isNotEmpty()) cdata else unescape(plain); if (path.size == 1) root.append(t) else text.append(t) }
                    end.isNotEmpty() -> { if (path.lastOrNull() == tag) { close(tag); path.removeAt(path.size - 1) } }
                    else -> {
                        path += tag; text.setLength(0)
                        if (path.size == 2) instances = false
                        if (path.size == 3 && tag == "Instance") { row = LinkedHashMap(); instances = true }
                        if (self.isNotEmpty()) { close(tag); path.removeAt(path.size - 1) }
                    }
                }
            }
            return ZteReply(objects, encrypted, texts, root.toString().trim())
        }
    }
}

internal object ZteCrypto {
    fun pem(page: String): PublicKey? = Regex("-----BEGIN PUBLIC KEY-----[\\s\\S]+?-----END PUBLIC KEY-----").find(page)?.let { try { Crypto.rsaKeyPem(it.value) } catch (e: Exception) { null } }
    private fun aes(encrypt: Boolean, key: String, iv: String, data: ByteArray) = Crypto.aesCbc(encrypt, Crypto.sha256(key), Crypto.sha256(iv).copyOf(16), data, "NoPadding")
    fun encrypt(key: String, iv: String, plain: String): String { val b = plain.toByteArray(); return Crypto.b64(aes(true, key, iv, b.copyOf((b.size + 15) / 16 * 16))) }
    /** Null when it can't be decrypted. */
    fun decrypt(key: String, iv: String, value: String): String? = try {
        val b = Crypto.unb64(value)
        if (b.size % 16 != 0) null else String(aes(false, key, iv, b).dropLastWhile { it == 0.toByte() }.toByteArray(), Charsets.UTF_8)
    } catch (e: Exception) { null }
}

internal fun zteNet(e: IOException) = RouterException("The router didn't answer. Check that the phone is on its Wi-Fi and try again.", RouterException.Code.NETWORK, e)
/** A change to the Wi-Fi or a restart can cut the reply off. The request had left, so reading back decides whether it worked. */
internal fun sent(e: RouterException) = e.code == RouterException.Code.NETWORK && e.cause !is java.net.ConnectException && e.cause !is java.net.NoRouteToHostException
internal const val ZTE_REFUSED = "The router refused the user name or password. The app won't try again by itself, because routers lock after a few wrong tries."
internal fun zteLocked(seconds: Long) = RouterException("The router is locked after too many wrong passwords." + (if (seconds > 0) " Wait $seconds seconds and try again." else " Wait a few minutes and try again."), RouterException.Code.LOCKED)

/**
 * The newer ZTE pages (`_type=menuView` and `_type=menuData`). The full set of settings was described for the F8748Q only,
 * so everything is offered only after this router answered for it.
 */
object ZteNewFamily : Family {
    override val id = "zte-new"
    override val label = "ZTE (newer pages)"
    override val defaultUser = "admin"
    override val reported = listOf("F8748Q", "F8748", "F6640", "F6645P", "F6600P", "F6745Q", "F680", "H168A V2.1", "H169A", "H288A", "H388X", "H2640", "H3600P", "H3640 V10", "H6645P V2", "H6745 V3")
    override val source = "github.com/williamokano/zte_F8748Q_cli v0.3.0 (MIT): sign-in, all settings, Wi-Fi access rules; tried on an F8748Q. " +
        "Facts only, no code, from github.com/juacas/zte_tracker (GPL-3.0): which pages the other models have, the DSL line and restart."
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_USAGE, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK,
        Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.WPS_READ, Cap.REBOOT)

    override fun detect(http: Http): Match? {
        val state = try { Json.obj(http.get("/?_type=loginData&_tag=login_entry").text) } catch (e: Exception) { return null }
        if (state.s("sess_token").isNullOrEmpty() || "lockingTime" !in state) return null
        return Match(90, "Its sign-in page answers like the newer ZTE pages", zteModel(http))
    }
    override fun create(http: Http): RouterAdapter = ZteNew(http)
}

/** Only when the page title names it. */
internal fun zteModel(http: Http): String? = try {
    Regex("<title>([^<]*)</title>", RegexOption.IGNORE_CASE).find(http.get("/").text)?.let { Regex("\\b(?:[HFE]|SR)\\d{3,4}[A-Z]{0,2}\\b").find(ZteReply.unescape(it.groupValues[1]))?.value }
} catch (e: IOException) { null }

class ZteNew(private val http: Http, private val pollMs: Long = 2000) : RouterAdapter {
    override val family = ZteNewFamily
    private val found = java.util.EnumSet.noneOf(Cap::class.java)
    override val caps: Set<Cap> get() = found.toSet()

    private var user = ""; private var password = ""; private var signedIn = false
    private var key: PublicKey? = null
    /** The page that is open now and its token. The router gives data only for the open page. */
    private var view: String? = null; private var token: String? = null
    /** A page that has shown a token, to tell a page that this model lacks from a session that ended. */
    private var goodView: String? = null
    private val answered = HashSet<String>()

    private class Missing(m: String) : RouterException(m, Code.UNSUPPORTED)

    // Requests

    private fun send(params: List<Pair<String, String>>, body: String? = null, headers: Map<String, String> = emptyMap()): Resp = try {
        val path = if (params.isEmpty()) "/" else "/?" + Http.form(params)
        if (body == null) http.get(path) else http.post(path, body, headers = headers)
    } catch (e: IOException) { throw zteNet(e) }

    private fun query(type: String, tag: String, extra: List<Pair<String, String>> = emptyList()) = listOf("_type" to type, "_tag" to tag) + extra + ("_" to System.currentTimeMillis().toString())

    private fun loginState(): Obj = try { Json.obj(send(listOf("_type" to "loginData", "_tag" to "login_entry")).text) } catch (e: JsonException) {
        throw RouterException("The router's sign-in page answered in a way the app doesn't know.", RouterException.Code.UNSUPPORTED)
    }

    override fun login(user: String, password: String) {
        found.clear(); answered.clear(); goodView = null; signedIn = false
        signIn(user, password)
        this.user = user; this.password = password; signedIn = true
        probe()
    }

    /** One try, never more. */
    private fun signIn(user: String, password: String) {
        view = null; token = null
        ZteCrypto.pem(send(emptyList()).text)?.let { key = it } // it differs per firmware
        val state = loginState()
        state.l("lockingTime")?.let { if (it > 0) throw zteLocked(it) }
        val session = state.s("sess_token").orEmpty()
        val challenge = ZteReply.parse(send(query("loginData", "login_token")).text)?.rootText
        if (session.isEmpty() || challenge.isNullOrEmpty()) throw RouterException("The router's sign-in page answered in a way the app doesn't know.", RouterException.Code.UNSUPPORTED)
        val body = Http.form("action" to "login", "Username" to user, "Password" to Crypto.sha256Hex(password + challenge), "_sessionTOKEN" to session)
        val reply = try { Json.obj(send(listOf("_type" to "loginData", "_tag" to "login_entry"), body).text) } catch (e: JsonException) {
            throw RouterException("The router gave no clear answer to the sign-in.", RouterException.Code.OTHER)
        }
        val ok = when (val v = reply["login_need_refresh"]) { null, false, "", "0", "false" -> false; is Number -> v.toDouble() != 0.0; else -> true }
        if (ok) { if (key == null) key = ZteCrypto.pem(send(emptyList()).text); return }
        val wait = reply.l("lockingTime") ?: 0
        if (wait > 0) throw zteLocked(wait)
        throw RouterException(ZTE_REFUSED, RouterException.Code.WRONG_PASSWORD)
    }

    override fun logout() {
        if (!signedIn) return
        signedIn = false; password = ""; view = null; token = null
        try { send(listOf("_type" to "loginData", "_tag" to "logout_entry"), Http.form("IF_LogOff" to "1", "_sessionTOKEN" to loginState().s("sess_token").orEmpty())) } catch (e: RouterException) { }
        http.cookies.clear()
    }

    private fun signInAgain() {
        if (!signedIn) throw ended()
        signedIn = false // a second failure must not lead to a third try
        try { signIn(user, password) } catch (e: RouterException) {
            password = ""
            throw if (e.code == RouterException.Code.LOCKED || e.code == RouterException.Code.NETWORK) e else ended()
        }
        signedIn = true
    }
    private fun ended() = RouterException("The router ended the session, probably because someone else signed in. Sign in again.", RouterException.Code.SESSION)

    private fun fetchView(name: String): Pair<Resp, String?> {
        val r = send(query("menuView", name, listOf("Menu3Location" to "0")))
        val t = if (r.code == 200) TOKEN.find(r.text)?.let { m -> Regex("\\\\x([0-9a-fA-F]{2})").replace(m.groupValues[1]) { it.groupValues[1].toInt(16).toChar().toString() } } else null
        view = name; token = t
        if (t != null && goodView == null) goodView = name
        return r to t
    }

    /** Opens a page, signing in again once if the session has ended. The token is null if this model's pages have none. */
    private fun open(name: String): String? {
        if (!signedIn) throw ended()
        fetchView(name).second?.let { return it }
        val good = goodView ?: return null
        if (name != good && fetchView(good).second != null) { view = name; token = null; return null } // alive, but without this page
        signInAgain()
        fetchView(name).second?.let { return it }
        if (name == good || fetchView(good).second == null) throw ended()
        view = name; token = null
        return null
    }

    private fun fetch(tag: String, extra: List<Pair<String, String>>): ZteReply? {
        val r = send(query("menuData", tag, extra))
        if (r.code != 200) return null
        return ZteReply.parse(r.text)?.takeIf { it.error != "SessionTimeout" }
    }

    /** [fresh] false saves opening the page again when the same page was read just before. */
    private fun read(page: String, tag: String, extra: List<Pair<String, String>> = emptyList(), fresh: Boolean = true): ZteReply {
        var r = if (!fresh && view == page) fetch(tag, extra) else null
        if (r == null) { open(page); r = fetch(tag, extra) }
        if (r == null && goodView == null && tag in answered) { signInAgain(); open(page); r = fetch(tag, extra) ?: throw ended() }
        if (r == null) throw Missing("This router doesn't have the page that the app needs for this.")
        if (r.error != null) throw RouterException("The router answered with an error instead of its settings.", RouterException.Code.OTHER)
        answered += tag
        if (r.encrypted.isEmpty()) return r
        val t = token // without it, an encrypted value stays empty rather than looking like the real one
        return ZteReply(r.objects.mapValues { (name, rows) ->
            val fields = r.encrypted[name] ?: return@mapValues rows
            rows.map { row -> row.mapValues { (k, v) -> if (k in fields && v.isNotEmpty()) t?.let { secret(v, it) }.orEmpty() else v } }
        }, r.encrypted, r.texts, r.rootText)
    }
    private fun secret(v: String, token: String) = ZteCrypto.decrypt(token, token.reversed(), v)

    /** Null when that part is missing or broken, so that one part never hides the rest. */
    private fun <T> part(errors: MutableList<RouterException>? = null, f: () -> T): T? = try { f() } catch (e: RouterException) {
        if (e.code == RouterException.Code.SESSION || e.code == RouterException.Code.LOCKED) throw e
        errors?.add(e); null
    }

    private fun submit(page: String, tag: String, action: String, fields: List<Pair<String, String>>) {
        val t = open(page) ?: loginState().s("sess_token").orNull() ?: throw RouterException("The router didn't give the code that a change needs.", RouterException.Code.OTHER)
        val body = Http.form(listOf("IF_ACTION" to action) + fields + ("_sessionTOKEN" to t))
        val k = key
        val r = try { send(query("menuData", tag), body, if (k == null) emptyMap() else mapOf("Check" to rsa(k, Crypto.sha256Hex(body)))) } catch (e: RouterException) { if (sent(e)) return else throw e } finally { view = null }
        val reply = if (r.code == 200) ZteReply.parse(r.text) else null
        if (reply != null && reply.error == null && "IF_ERRORSTR" in reply.texts) return
        if (reply?.error == "SessionTimeout") throw RouterException("The router ended the session before it made the change. Try again.", RouterException.Code.SESSION)
        if (k == null) throw RouterException("The router refused the change. It wants changes to be signed, and it didn't show the app how. Make this change on the router's own page.", RouterException.Code.UNSUPPORTED)
        throw if (reply != null) RouterException("The router refused the change.", RouterException.Code.OTHER)
        else RouterException("The router gave no clear answer, so the change may or may not have been made. Look at the current settings before you try again.", RouterException.Code.OTHER)
    }
    private fun rsa(k: PublicKey, s: String) = Crypto.b64(Crypto.rsa(k, s.toByteArray()))

    /** The router can accept a change without making it, and it needs a moment for some. */
    private fun confirm(check: () -> Boolean) {
        var last: RouterException? = null
        for (i in 1..5) {
            last = null
            try { if (check()) return } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; last = e }
            if (i < 5) Thread.sleep(pollMs)
        }
        if (last != null) throw RouterException("The change was sent, but the app couldn't check it. If the phone lost the Wi-Fi, connect again and look.", last.code, last)
        throw RouterException("The router accepted the change but didn't make it.", RouterException.Code.NOT_APPLIED)
    }

    // What this router has

    private var stations: String? = null
    private var wanPage: Pair<String, String>? = null
    private var hasDsl = false; private var hasLeases = false; private var hasWps = false

    private fun probe() {
        if (part { read(STATUS, "devmgr_statusmgr_lua.lua") } != null) found += Cap.INFO
        val stat = part { read(LOCALNET, CLIENTS) }
        val old = if (stat == null || CLIENT_OBJECT !in stat.objects) part { read(LOCALNET, OLD_CLIENTS, fresh = false) } else null
        stations = if (old != null) OLD_CLIENTS else if (stat != null) CLIENTS else null
        stat?.get(CLIENT_OBJECT)?.let(::learn)
        val lan = part { read(LOCALNET, LAN_DEVICES, fresh = false) }
        if (stations != null || lan != null) found += Cap.DEVICES
        hasLeases = part { read(DHCP, LEASES) } != null
        if (hasLeases && Cap.DEVICES in found) found += Cap.OFFLINE_DEVICES

        for (p in listOf("ethWanStatus" to "wan_internetstatus_lua.lua", "ethWanStatus" to "wan_internet_lua.lua", "ethSfpWanStatus" to "wan_internet_lua.lua")) {
            val rows = part { read(p.first, p.second, UPLINK)[WAN] }.orEmpty()
            if (rows.isEmpty()) continue
            wanPage = p; found += Cap.WAN
            if (rows.any { num(it, "RxBytes") != null && num(it, "TxBytes") != null }) found += Cap.WAN_TRAFFIC
            break
        }
        hasDsl = part { read("dslWanStatus", "dsl_interface_status_lua.lua")["OBJ_DSLINTERFACE_ID"].isNotEmpty() } == true
        if (hasDsl) found += Cap.WAN

        val wifi = part { read(WIFI, SSIDS) }
        val aps = wifi?.get(AP).orEmpty()
        if (aps.isNotEmpty()) {
            found += Cap.WIFI; found += Cap.WIFI_SWITCH
            // Every other change sends the Wi-Fi password back, encrypted with the router's key.
            if (key != null && aps.any { it["WebSecType"].orNull() != null }) found += listOf(Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE)
            val radio = part { read(WIFI, RADIOS, fresh = false) }
            if (radio != null && radio[BLOCK_FIELDS].isEmpty() && radio[RADIO].any { r -> radioForm(r) != null && radio[CHANNELS].any { it["Band"] == r["Band"] } }) found += listOf(Cap.CHANNEL, Cap.WIDTH)
            hasWps = part { read("wps", "wlan_wps_lua.lua")["OBJ_WPS_ID"].isNotEmpty() } == true
            if (hasWps) found += Cap.WPS_READ
        }
        if (part { modes().isNotEmpty() && read(ACCESS, RULES, fresh = false).let { true } } == true) { found += Cap.BLOCKED_LIST; found += Cap.BLOCK }
        // Only opens the page with the button.
        part { fetchView(RESTART).let { (r, t) -> if (t != null || goodView == null && r.code == 200 && r.text.contains("restart", true)) found += Cap.REBOOT } }
    }

    private fun learn(rows: List<Row>) {
        if (rows.any { num(it, "RXBytes") != null }) found += Cap.DEVICE_USAGE
        if (rows.any { signal(it) != null }) found += Cap.DEVICE_SIGNAL
    }
    private fun num(r: Row, k: String): Long? = r[k]?.trim()?.toLongOrNull()?.takeIf { it >= 0 }
    private fun signal(r: Row): Int? = r["RSSI"]?.trim()?.toIntOrNull()?.takeIf { it < 0 }

    override fun info(): RouterInfo {
        val d = read(STATUS, "devmgr_statusmgr_lua.lua")
        val i = d["OBJ_DEVINFO_ID"].firstOrNull().orEmpty(); val load = d["OBJ_CPUMEMUSAGE_ID"].firstOrNull().orEmpty()
        val cores = (1..4).mapNotNull { num(load, "CpuUsage$it") }
        return RouterInfo("ZTE", i["ModelName"].orNull(), i["SoftwareVer"].orNull(), i["HardwareVer"].orNull(), d["OBJ_POWERONTIME_ID"].firstOrNull()?.let { num(it, "PowerOnTime") },
            if (cores.isEmpty()) null else cores.average().toInt(), num(load, "MemUsage")?.toInt())
    }

    override fun wan(): WanInfo {
        if (Cap.WAN !in found) no()
        val errors = ArrayList<RouterException>()
        val rows = wanPage?.let { p -> part(errors) { read(p.first, p.second, UPLINK)[WAN] } }
        // There can be more connections, such as one for the phone line, so prefer the one that carries the internet.
        val w = rows?.maxByOrNull { r ->
            (if (r["ConnStatus"].equals("Connected", true)) 8 else 0) + (if (r["WANCName"].orEmpty().contains("internet", true)) 4 else 0) +
                (if (r["TransType"].equals("PPPoE", true)) 2 else 0) + (if (r["IPAddress"].orNull() != null) 1 else 0)
        }
        val line = if (hasDsl) part(errors) { read("dslWanStatus", "dsl_interface_status_lua.lua")["OBJ_DSLINTERFACE_ID"].let { l -> l.firstOrNull { (num(it, "Downstream_current_rate") ?: 0) > 0 } ?: l.firstOrNull() } } else null
        if (w == null && line == null) throw errors.firstOrNull() ?: RouterException("The router didn't say anything about the internet connection.")
        return WanInfo(w?.get("ConnStatus").orNull()?.equals("Connected", true), w?.get("TransType").orNull(), w?.get("IPAddress").orNull(), w?.let { num(it, "UpTime") },
            listOf("DNS1", "DNS2", "DNS3").mapNotNull { w?.get(it).orNull() }.distinct(), w?.let { num(it, "RxBytes") }, w?.let { num(it, "TxBytes") },
            lineDownKbps = line?.let { num(it, "Downstream_current_rate") }, lineUpKbps = line?.let { num(it, "Upstream_current_rate") },
            lastError = w?.get("ConnError").orNull()?.takeIf { it != "ERROR_NONE" })
    }

    override fun devices(): List<Device> {
        val errors = ArrayList<RouterException>()
        val status = part { read(LOCALNET, WIFI_STATUS) }
        val list = LinkedHashMap<String, Device>()
        var lists = 0
        stations?.let { tag -> part(errors) { read(LOCALNET, tag, fresh = false) } }?.let { r ->
            lists++
            val rows = r[CLIENT_OBJECT] + OLD_OBJECTS.flatMap { r[it] }
            learn(rows)
            for (s in rows) {
                val m = mac(s["MACAddress"]) ?: continue
                // AliasName is the network's ID. The field called BAND is the channel width.
                val ap = r.find(AP, s["AliasName"]) ?: status?.find(AP, s["AliasName"])
                val radio = ap?.get("WLANViewName")?.let { id -> r.find(RADIO, id) ?: status?.find(RADIO, id) }
                // The source doesn't say whose side RXBytes and TXBytes are on. Statistics of a station on an access point
                // normally count what the access point received from it, so RXBytes is taken as the device's upload.
                // The counters are 32 bits wide and start again from zero, so they are passed on as they are.
                list[m] = Device(m, s["HostName"].orNull(), s["IPAddress"].orNull(), true, false, bandOf(radio?.get("Band")), (s["SSIDName"].orNull() ?: ap?.get("ESSID")).orNull(),
                    signal(s), num(s, "TxRate")?.let { (it / 1000).toInt() }?.takeIf { it > 0 }, num(s, "LinkTime"), num(s, "TXBytes"), num(s, "RXBytes"))
            }
        }
        part(errors) { read(LOCALNET, LAN_DEVICES, fresh = false) }?.let { r ->
            lists++
            for (d in OLD_OBJECTS.flatMap { r[it] }) { val m = mac(d["MACAddress"]) ?: continue; if (m !in list) list[m] = Device(m, d["HostName"].orNull(), d["IPAddress"].orNull(), true, true) }
        }
        if (lists == 0) throw errors.firstOrNull() ?: Missing("This router doesn't show its devices to the app.")
        if (hasLeases) part { read(DHCP, LEASES)["OBJ_DHCPHOSTINFO_ID"] }?.forEach { l ->
            val m = mac(l["MACAddr"]) ?: return@forEach
            val ip = l["IPAddr"].orNull() ?: return@forEach // the router's page hides these: they have expired
            val port = l["PhyPortName"].orEmpty(); val now = list[m]
            if (now != null) list[m] = now.copy(name = now.name ?: l["HostName"].orNull(), ip = now.ip ?: ip)
            else {
                val ap = if (port.startsWith("SSID")) status?.find(AP, PREFIX + "AP" + port.removePrefix("SSID")) else null
                list[m] = Device(m, l["HostName"].orNull(), ip, false, if (port.startsWith("LAN")) true else if (port.startsWith("SSID")) false else null, bandOf(status?.find(RADIO, ap?.get("WLANViewName"))?.get("Band")), ap?.get("ESSID").orNull())
            }
        }
        val blocked = if (Cap.BLOCKED_LIST in found) part { blocked().map { it.mac }.toSet() } else null
        return list.values.map { it.copy(blocked = blocked?.contains(it.mac)) }
    }

    // Blocking: the access rules of each Wi-Fi network

    private class Rule(val row: Row) { val mac = mac(row["MACAddress"]); val wifi = row["Interface"].orEmpty(); val name = row["Name"].orNull() }
    private fun modes(): List<Pair<String, String>> = read(ACCESS, MODES)[AP].map { it["_InstID"].orEmpty() to it["ACLPolicy"].orEmpty() }
    private fun rules(fresh: Boolean = true): List<Rule> = read(ACCESS, RULES, fresh = fresh)["OBJ_ACLCFG_ID"].map(::Rule)

    override fun blocked(): List<Blocked> {
        val on = modes().filter { it.second == "Ban" }.map { it.first }.toSet()
        return rules(false).filter { it.wifi in on && it.mac != null }.groupBy { it.mac!! }.map { (m, r) -> Blocked(m, r.firstNotNullOfOrNull { it.name }) }
    }

    override fun block(mac: String, name: String?) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        val wired = part { read(LOCALNET, LAN_DEVICES).let { r -> OLD_OBJECTS.flatMap { r[it] } }.any { mac(it["MACAddress"]) == m } } == true ||
            hasLeases && part { read(DHCP, LEASES)["OBJ_DHCPHOSTINFO_ID"].any { mac(it["MACAddr"]) == m && it["PhyPortName"].orEmpty().startsWith("LAN") } } == true
        if (wired) throw RouterException("This device is connected by cable. This router can only block devices on Wi-Fi.", RouterException.Code.UNSUPPORTED)

        val enabled = read(WIFI, SSIDS)[AP].filter { it["Enable"] == "1" }.associate { it["_InstID"].orEmpty() to it["ESSID"].orEmpty() }
        val modes = modes(); val rules = rules(false)
        val here = modes.filter { it.first in enabled }
        if (here.isEmpty()) throw RouterException("All Wi-Fi networks are off, so there is nothing to block the device from.", RouterException.Code.UNSUPPORTED)
        here.firstOrNull { it.second !in setOf("Ban", "Disabled", "Allow") }?.let { throw RouterException("The router's block list is in a state that the app doesn't know, so nothing was changed.", RouterException.Code.UNSUPPORTED) }
        for ((ap, _) in here.filter { it.second == "Allow" }) if (rules.any { it.wifi == ap && it.mac == m })
            throw RouterException("The network \"${enabled[ap]}\" only lets listed devices in, and this device is on that list. Remove it from the list on the router's own page. Nothing was changed.", RouterException.Code.UNSUPPORTED)
        val use = here.filter { it.second != "Allow" } // an Allow network without this device already keeps it out
        if (use.isEmpty()) throw RouterException("Your networks only let listed devices in, and this device is not on the list, so it is already kept out.", RouterException.Code.UNSUPPORTED)
        // A list that is switched off can hold older entries, and switching it on would block those devices too.
        val sleeping = use.filter { it.second == "Disabled" }.flatMap { (ap, _) -> rules.filter { it.wifi == ap && it.mac != m } }.map { it.name ?: it.mac ?: "?" }.distinct()
        if (sleeping.isNotEmpty()) throw RouterException("The router has an older block list that is switched off, with: ${sleeping.joinToString(", ")}. Blocking now would block them too. Remove them on the router's own page first. Nothing was changed.", RouterException.Code.UNSUPPORTED)

        val label = ruleName(name, m); val add = use.map { it.first }.filter { ap -> rules.none { it.wifi == ap && it.mac == m } }
        for (ap in add) submit(ACCESS, RULES, "Apply", listOf("_InstID" to "-1", "MACAddress" to m.lowercase(), "Name" to label, "Interface" to ap))
        if (add.isNotEmpty()) confirm { val now = rules(); add.all { ap -> now.any { it.wifi == ap && it.mac == m } } }
        if (use.any { it.second != "Ban" }) {
            val on = use.map { it.first }.toSet(); val want = modes.map { it.first to if (it.first in on) "Ban" else it.second }
            if (want.any { it.first.isEmpty() || it.second.isEmpty() }) throw RouterException("The router didn't show all its block settings, which must be sent back, so blocking could not be switched on.")
            // One form sets all networks. The last field comes from a hidden row of the router's page.
            submit(ACCESS, MODES, "Apply", listOf("_InstNum" to want.size.toString()) + want.flatMapIndexed { i, w -> listOf("_InstID_$i" to w.first, "ACLPolicy_$i" to w.second) } + ("_InstID" to ""))
            confirm { modes() == want }
        }
    }

    override fun unblock(mac: String) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        val allow = modes().filter { it.second == "Allow" }.map { it.first }.toSet() // there, a rule lets the device in
        fun left(fresh: Boolean) = rules(fresh).filter { it.mac == m && it.wifi !in allow }
        val gone = left(false)
        for (r in gone) submit(ACCESS, RULES, "Delete", listOf("_InstID" to r.row["_InstID"].orEmpty(), "MACAddress" to r.row["MACAddress"].orEmpty(), "Name" to r.row["Name"].orEmpty(), "Interface" to r.wifi))
        if (gone.isNotEmpty()) confirm { left(true).isEmpty() }
    }

    /** The router takes 1 to 30 bytes. */
    private fun ruleName(name: String?, m: String): String {
        val b = StringBuilder(); var bytes = 0
        for (cp in name.orEmpty().trim().codePoints().toArray()) {
            if (Character.isISOControl(cp)) continue
            val c = String(Character.toChars(cp)); bytes += c.toByteArray().size
            if (bytes > 30) break
            b.append(c)
        }
        return b.toString().trim().ifEmpty { "Device " + m.takeLast(8).replace(":", "") }
    }

    // Wi-Fi

    override fun networks(): List<WifiNet> {
        val status = part { read(LOCALNET, WIFI_STATUS) }
        val clients = if (stations == CLIENTS) part { read(LOCALNET, CLIENTS, fresh = false)[CLIENT_OBJECT].groupingBy { it["AliasName"] }.eachCount() } else null
        val wps = if (hasWps) part { read("wps", "wlan_wps_lua.lua")["OBJ_WPS_ID"].associate { it["_InstID"].orEmpty().removeSuffix(".WPS") to (it["Enable"] == "1") } } else null
        val r = read(WIFI, SSIDS); val t = token
        val radios = part { read(WIFI, RADIOS, fresh = false) }
        return r[AP].mapNotNull { ap ->
            val id = ap["_InstID"].orNull() ?: return@mapNotNull null; val radio = ap["WLANViewName"].orNull()
            WifiNet(id, ap["ESSID"].orEmpty(), bandOf((radios?.find(RADIO, radio) ?: status?.find(RADIO, radio))?.get("Band")), ap["Enable"] == "1", hidden = flag(ap["ESSIDHideEnable"]), security = security(ap),
                radioId = radio, clients = clients?.let { it[id] ?: 0 }, wps = wps?.get(id), password = if (usesPassword(ap["WebSecType"].orEmpty(), ap)) passwordOf(r, id, t) else null)
        }
    }

    private fun flag(s: String?): Boolean? = when (s) { "1" -> true; "0" -> false; else -> null }
    private fun passwordOf(r: ZteReply, id: String, t: String?): String? {
        val v = r.find(PSK, "$id.PSK1")?.get("KeyPassphrase").orNull() ?: return null
        return if ("KeyPassphrase" in r.encrypted[PSK].orEmpty()) v else t?.let { secret(v, it) }?.takeIf { it.isNotEmpty() } // read() has decrypted a field that the reply names
    }
    private fun usesPassword(type: String, ap: Row = emptyMap()) = if (type.isNotEmpty()) "PSK" in type || "SAE" in type else ap["BeaconType"].orNull().let { it != null && it != "None" && it != "Basic" }

    private fun security(ap: Row): String? = when (val t = ap["WebSecType"].orNull()) {
        "WPA2_PSK_AES" -> "wpa2"; "WPA_WPA2_PSK_AES" -> "wpa+wpa2"; "WPA2_PSK_WPA3_SAE_AES" -> "wpa2+wpa3"; "WPA3_SAE_AES" -> "wpa3"; "None" -> "open"
        null -> when (ap["BeaconType"]) { "None" -> "open"; "Basic" -> "wep"; "WPA" -> "wpa"; "WPAand11i" -> "wpa+wpa2"; "11i" -> "wpa2"; "11iandWPA3" -> "wpa2+wpa3"; else -> null }
        else -> if (t.startsWith("WEP", true)) "wep" else if (t.startsWith("WPA_WPA2")) "wpa+wpa2" else if (t.startsWith("WPA_")) "wpa" else if (t.startsWith("WPA2_") && "WPA3" !in t) "wpa2" else null
    }

    private data class NetState(val enabled: Boolean, val ssid: String, val hidden: Boolean, val type: String, val password: String?)
    private fun stateOf(r: ZteReply, id: String, t: String?): Pair<NetState, Row> {
        val ap = r.find(AP, id) ?: throw RouterException("The router no longer has that network.")
        return NetState(ap["Enable"] == "1", ap["ESSID"].orEmpty(), ap["ESSIDHideEnable"] == "1", ap["WebSecType"].orEmpty(), passwordOf(r, id, t)) to ap
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        if (Cap.WIFI_SWITCH !in found) no()
        change.ssid?.let { if (it.isEmpty() || it.toByteArray().size > 32 || it.any { c -> c < ' ' }) throw RouterException("A Wi-Fi name has 1 to 32 characters, and fewer in Arabic.") }
        change.password?.let { if (it.length !in 8..63 || !plain(it)) throw RouterException("The Wi-Fi password must have 8 to 63 English letters, digits and signs.") }
        val type = change.security?.let { s -> SECURITIES[s] ?: throw RouterException(if (s == "open") "The app doesn't remove the password of a network." else "This router doesn't offer that kind of security to the app.", RouterException.Code.UNSUPPORTED) }
        val r = read(WIFI, SSIDS); val (now, ap) = stateOf(r, id, token)
        lockedBy(r, id)?.let { throw RouterException(it, RouterException.Code.UNSUPPORTED) }
        val want = NetState(change.enabled ?: now.enabled, change.ssid ?: now.ssid, change.hidden ?: now.hidden, type ?: now.type, change.password ?: now.password)
        if (want == now) return
        val form = ArrayList(listOf("Enable" to onOff(want.enabled), "_InstID" to id))
        if (want != now.copy(enabled = want.enabled)) { // otherwise that is all that the page's own switch sends
            if (Cap.WIFI_NAME !in found) no()
            val psk = usesPassword(want.type)
            if (change.password != null && !psk) throw RouterException("This network has no password, so there is none to change. Choose a kind of security first.")
            if (psk && want.password.isNullOrEmpty()) throw RouterException("The app couldn't read the current Wi-Fi password, which this change must send back. Give a password with the change.")
            if (type != null && type != "WPA3_SAE_AES" && read(WIFI, RADIOS, fresh = false).find(RADIO, ap["WLANViewName"])?.get("Band")?.startsWith("6") == true) throw RouterException("6 GHz networks only work with WPA3.")
            val send = ap + mapOf("WebSecType" to want.type, "ESSIDHideEnable" to onOff(want.hidden))
            form += "_WEPCONIG" to "N"
            form += "_PSKCONIG" to if (psk) "Y" else "N"
            if (psk) form += "_InstID_PSK" to "$id.PSK1"
            // Everything goes back as the router's page sends it, or the router could reset it.
            for (n in SSID_FIELDS) send[n]?.let { form += n to it }
            form += "ESSID" to want.ssid
            if (psk) {
                val k = Crypto.digits(16); val iv = Crypto.digits(16)
                form += "KeyPassphrase" to ZteCrypto.encrypt(k, iv, want.password!!)
                form += "encode" to rsa(key!!, "$k+$iv")
            }
        }
        submit(WIFI, SSIDS, "Apply", form)
        confirm { val c = read(WIFI, SSIDS); stateOf(c, id, token).first == want }
    }
    private fun onOff(b: Boolean) = if (b) "1" else "0"
    private fun plain(s: String) = s.all { it in ' '..'~' }

    private fun lockedBy(r: ZteReply, id: String): String? {
        val slot = id.removePrefix(PREFIX)
        if (r["OBJ_MAP_MASTER_ID"].any { it["EnBandSteer"] == "1" } && (slot == "AP5" || slot == "AP9")) return "This network copies its name and password from the main one, because the router joins its bands. Change the main network instead."
        if (r["OBJ_WLANMLO_ID"].any { it["MloEnable"] == "1" && slot in MLO[it["MLOSSID"]].orEmpty() }) return "This network can't be changed on its own while the router uses several bands at once (MLO)."
        return null
    }

    override fun radios(): List<Radio> {
        val status = part { read(LOCALNET, WIFI_STATUS) }
        val r = read(WIFI, RADIOS)
        return r[RADIO].mapNotNull { x ->
            val id = x["_InstID"].orNull() ?: return@mapNotNull null; val auto = flag(x["AutoChannelEnabled"])
            // Only networks report the channel in use, and only while they are on.
            val use = status?.get(AP)?.filter { it["WLANViewName"] == id }?.firstNotNullOfOrNull { ap -> status.find("OBJ_WLANCONFIGDRV_ID", ap["_InstID"])?.takeIf { it["RealRF"] == "1" } }
            Radio(id, bandOf(x["Band"]) ?: return@mapNotNull null, x["RadioStatus"] == "1", (use?.let { num(it, "ChannelInUsed") } ?: num(x, "Channel").takeIf { auto == false })?.toInt()?.takeIf { it > 0 }, auto,
                mhz(use?.get("BandWidthInUsed")) ?: mhz(x["BandWidth"]), x["BandWidth"].orNull()?.equals("Auto", true), allowed(x, r[CHANNELS]).mapNotNull { it.toIntOrNull() }, widths(x).mapNotNull(::mhz))
        }
    }
    private fun mhz(s: String?): Int? = s?.let { Regex("^(\\d+)\\s*MHz$", RegexOption.IGNORE_CASE).find(it.trim())?.groupValues?.get(1)?.toInt() }
    private fun allowed(r: Row, lists: List<Row>): List<String> = lists.firstOrNull { it["CountryCode"] == r["CountryCode"] && it["Band"] == r["Band"] && it["BandWidth"] == r["BandWidth"] }?.get("ChannelList")?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
    private fun widths(r: Row): List<String> {
        val std = r["Standard"].orEmpty().split(",").map { it.trim() }.toSet(); val band = bandOf(r["Band"])
        if (std.none { it in setOf("n", "ac", "ax") }) return listOf("20MHz")
        return listOf("Auto", "20MHz", "40MHz") + (if (band != "2.4" && ("ac" in std || "ax" in std)) listOf("80MHz", "160MHz") else emptyList()) + (if (band == "6" && "be" in std) listOf("320MHz") else emptyList())
    }
    private fun usesSide(r: Row) = r["Band"] == "2.4GHz" && r["AutoChannelEnabled"] != "1" && r["BandWidth"] in setOf("40MHz", "Auto")

    /** What the router's page sends, in its order. Null if the router didn't return a field that must be sent back. */
    private fun radioForm(r: Row): List<Pair<String, String>>? {
        val form = ArrayList<Pair<String, String>>()
        for (n in RADIO_FIELDS) {
            if (n == "SideBand" && !usesSide(r)) continue
            val v = if (n == "Channel" && r["AutoChannelEnabled"] == "1") "NULL" else r[n] ?: if (n in ABSENT) "" else return null
            form += n to v
        }
        return form
    }

    override fun updateRadio(id: String, change: RadioChange) {
        if (Cap.CHANNEL !in found) no()
        val data = read(WIFI, RADIOS)
        val now = data.find(RADIO, id) ?: throw RouterException("The router doesn't have that Wi-Fi band.")
        if (data[BLOCK_FIELDS].isNotEmpty()) no()
        val want = LinkedHashMap(now)
        change.widthMhz?.let { w ->
            want["BandWidth"] = if (w == 0) "Auto" else "${w}MHz"
            if (want["BandWidth"] !in widths(now)) throw RouterException("This band can't use a width of $w MHz.")
        }
        change.channel?.let { c -> want["AutoChannelEnabled"] = onOff(c == 0); if (c > 0) want["Channel"] = c.toString() }
        if (want == now) return
        if (want["AutoChannelEnabled"] != "1") {
            val ok = allowed(want, data[CHANNELS]); val c = want["Channel"].orEmpty()
            if (c !in ok) throw RouterException("Channel $c can't be used with this width." + if (ok.isEmpty()) " Choose the automatic channel or another width." else " Choose one of ${ok.joinToString(", ")}, or automatic.")
            if (usesSide(want)) {
                // On which side of the channel the second half of a wide one fits.
                val n = c.toInt(); val sides = listOfNotNull("BelowControlChannel".takeIf { n >= 5 }, "AboveControlChannel".takeIf { n <= ok.last().toInt() - 4 })
                if (sides.isNotEmpty() && want["SideBand"] !in sides) want["SideBand"] = sides[0]
            }
        }
        submit(WIFI, RADIOS, "Apply", radioForm(want) ?: throw RouterException("The router didn't show all settings of this band, which must be sent back, so nothing was changed."))
        confirm {
            val got = read(WIFI, RADIOS).find(RADIO, id).orEmpty()
            got["AutoChannelEnabled"] == want["AutoChannelEnabled"] && got["BandWidth"] == want["BandWidth"] && (want["AutoChannelEnabled"] == "1" || got["Channel"] == want["Channel"])
        }
    }

    override fun reboot() {
        if (Cap.REBOOT !in found) no()
        submit(RESTART, "devmgr_restartmgr_lua.lua", "Restart", listOf("Btn_restart" to ""))
        signedIn = false; view = null
    }

    private companion object {
        val TOKEN = Regex("_sessionTmpToken\\s*=\\s*[\"']([^\"']+)[\"']")
        const val PREFIX = "DEV.WIFI."
        const val STATUS = "statusMgr"; const val LOCALNET = "localNetStatus"; const val DHCP = "lanMgrIpv4"; const val WIFI = "wlanBasic"; const val ACCESS = "wlanAdvanced"; const val RESTART = "rebootAndReset"
        const val CLIENTS = "wlan_client_stat_lua.lua"; const val OLD_CLIENTS = "accessdev_ssiddev_lua.lua"; const val LAN_DEVICES = "accessdev_landevs_lua.lua"
        const val LEASES = "Localnet_LanMgrIpv4_DHCPHostInfo_lua.lua"; const val WIFI_STATUS = "wlan_wlanstatus_lua.lua"
        const val SSIDS = "wlan_wlansssidconf_lua.lua"; const val RADIOS = "wlan_wlanbasicadconf_lua.lua"
        const val MODES = "wlan_macfilteraclpolicy_lua.lua"; const val RULES = "wlan_macfilterrule_lua.lua"
        const val CLIENT_OBJECT = "OBJ_WLAN_AD_ID"; val OLD_OBJECTS = listOf("OBJ_ACCESSDEV_ID", "OBJ_LOCALNETWORK_STATUS_ACCESSDEV_ID")
        const val AP = "OBJ_WLANAP_ID"; const val PSK = "OBJ_WLANPSK_ID"; const val RADIO = "OBJ_WLANSETTING_ID"; const val CHANNELS = "OBJ_CHANNEL_ID"; const val BLOCK_FIELDS = "OBJ_WIFI_BLOCK_ID"
        const val WAN = "ID_WAN_COMFIG" // the router's spelling
        val UPLINK = listOf("TypeUplink" to "2", "pageType" to "1")
        val SECURITIES = mapOf("wpa2" to "WPA2_PSK_AES", "wpa+wpa2" to "WPA_WPA2_PSK_AES", "wpa2+wpa3" to "WPA2_PSK_WPA3_SAE_AES", "wpa3" to "WPA3_SAE_AES")
        val SSID_FIELDS = listOf("WebSecType", "BeaconType", "WEPAuthMode", "WPAAuthMode", "11iAuthMode", "WPAEncryptType", "11iEncryptType", "WPA3AuthMode", "WPA3EncryptType", "ESSIDHideEnable", "WEPKeyIndex", "VapIsolationEnable", "MaxUserNum")
        val ABSENT = setOf("_InstID_WIFIBLOCK", "Wifi1Block", "Wifi2Block", "Wifi3Block", "MUMIMOEnable") // the page sends these empty when the router has no value
        val RADIO_FIELDS = listOf("_InstID", "_InstID_WIFIBLOCK", "Wifi1Block", "Wifi2Block", "Wifi3Block", "BasicDataRates", "OpDataRates", "11nMode", "GreenField", "MUMIMOEnable", "AutoChannelEnabled", "Band", "Channel", "SideBand",
            "Standard", "BandWidth", "UPLinkOFDMA", "CountryCode", "SGIEnabled", "BeaconInterval", "TxPower", "PowerEnhance", "PreambleType")
        val MLO = mapOf("1" to listOf("AP5", "AP9"), "2" to listOf("AP6", "AP10"), "3" to listOf("AP5", "AP9", "AP6", "AP10"), "4" to listOf("AP7", "AP11"), "5" to listOf("AP5", "AP9", "AP7", "AP11"))
    }
}
