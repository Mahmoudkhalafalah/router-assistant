package ra.router

import org.w3c.dom.Element
import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import javax.xml.parsers.DocumentBuilderFactory

/** Huawei 4G and 5G home routers and pocket routers, which answer in XML under /api. */
object HuaweiMobileFamily : Family {
    override val id = "huawei-mobile"
    override val label = "Huawei 4G or 5G router"
    override val defaultUser = "admin"
    override val reported = listOf("B310s-22", "B311-221", "B315s-22", "B525s-23a", "B525s-65a", "B715s-23c", "B528s", "B535-232", "B628-265", "B612-233", "B818-263",
        "E5180s-22", "E5186s-22a", "E5576-320", "E5577Cs-321", "E5573s-320", "SoyeaLink B535-333", "H122-373", "H112-372", "H153-381", "H165-383", "H173-381")
    override val source = "PyPI huawei-lte-api 3.5.0 (LGPL-3.0, protocol facts only); Home Assistant huawei_lte (Apache-2.0, fields and units); " +
        "npm @p4d/huawei-router (ISC, session cookie); blog.hqcodeshop.fi E5186 notes (Wi-Fi fields)"
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.BLOCKED_LIST, Cap.BLOCK,
        Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.GUEST, Cap.REBOOT)

    override fun detect(http: Http): Match? = try {
        http.get("/") // some models hand out the session cookie only here
        var state = HuaweiXml.read(http.get("/api/user/state-login", follow = false))
        if (state?.name == "error" && HuaweiXml.sessionFrom(http, HuaweiXml.read(http.get("/api/webserver/SesTokInfo", follow = false)))) state = HuaweiXml.read(http.get("/api/user/state-login", follow = false))
        val info = HuaweiXml.read(http.get("/api/device/basic_information", follow = false))
        val model = info?.takeIf { it.name == "response" }?.s("devicename")
        when {
            state?.name == "response" && state.s("State") != null -> Match(95, "The router has the sign-in service of Huawei 4G and 5G routers", model)
            info?.name == "response" && info.s("classify") != null -> Match(85, "The router has the information page of Huawei 4G and 5G routers", model)
            state?.name == "error" && (state.l("code") ?: 0) in 100001..125003 -> Match(70, "The router answers with the error numbers that Huawei 4G and 5G routers use")
            else -> null
        }
    } catch (e: IOException) { null }

    override fun create(http: Http): RouterAdapter = HuaweiMobile(http)
}

/** One XML element. Text is kept as it is, because a Wi-Fi name may start or end with a space. */
internal class HuaweiXml(val name: String, private val text: String, val kids: List<HuaweiXml>) {
    operator fun get(k: String): HuaweiXml? = kids.firstOrNull { it.name == k }
    fun raw(k: String): String? = get(k)?.text
    fun s(k: String): String? = raw(k)?.trim()?.ifEmpty { null }
    fun l(k: String): Long? = s(k)?.toLongOrNull()
    fun ok() = name == "response" && text.trim() == "OK"

    companion object {
        /** Null when it isn't XML. Models without a page often send their home page instead. */
        fun read(r: Resp): HuaweiXml? {
            if (r.code != 200) return null
            val b = plainUtf8(r.bytes)
            val t = String(b, Charsets.UTF_8).trimStart('\uFEFF', ' ', '\r', '\n', '\t').filter { it >= ' ' || it == '\n' || it == '\r' || it == '\t' }
            if (!t.startsWith("<") || t.contains("<!DOCTYPE", true) || t.contains("<!ENTITY", true)) return null
            return try {
                val builder = DocumentBuilderFactory.newInstance().newDocumentBuilder().apply { setErrorHandler(null) }
                of(builder.parse(ByteArrayInputStream(t.toByteArray())).documentElement)
            } catch (e: Exception) { if (e is RuntimeException || e is org.xml.sax.SAXException || e is IOException) null else throw e }
        }

        private fun of(e: Element): HuaweiXml {
            val kids = ArrayList<HuaweiXml>(); val text = StringBuilder()
            var n = e.firstChild
            while (n != null) { if (n is Element) kids += of(n) else text.append(n.nodeValue ?: ""); n = n.nextSibling }
            return HuaweiXml(e.nodeName, text.toString(), kids)
        }

        /** Some models send the session cookie only inside this answer. */
        fun sessionFrom(http: Http, r: HuaweiXml?): Boolean {
            val c = r?.s("SesInfo")?.split('=', limit = 2)?.takeIf { it.size == 2 && it[0] !in http.cookies } ?: return false
            http.cookies[c[0]] = c[1]; return true
        }

        fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        fun tag(name: String, value: Any?) = "<$name>${esc(value?.toString() ?: "")}</$name>"
        fun tags(f: List<Pair<String, Any?>>) = f.joinToString("") { tag(it.first, it.second) }

        // These routers write an emoji as two halves of three bytes each, which normal UTF-8 readers refuse.
        fun encode(s: String): ByteArray {
            val o = ByteArrayOutputStream()
            for (c in s) if (c.isSurrogate()) { val v = c.code; o.write(0xE0 or (v shr 12)); o.write(0x80 or ((v shr 6) and 63)); o.write(0x80 or (v and 63)) } else o.write(c.toString().toByteArray())
            return o.toByteArray()
        }

        private fun plainUtf8(b: ByteArray): ByteArray {
            fun at(i: Int) = if (i < b.size) b[i].toInt() and 255 else 0
            fun half(i: Int) = ((at(i + 1) and 0x3F) shl 6) or (at(i + 2) and 0x3F) or 0xD000
            val o = ByteArrayOutputStream(b.size); var i = 0
            while (i < b.size) {
                if (at(i) == 0xED && at(i + 1) in 0xA0..0xAF && at(i + 3) == 0xED && at(i + 4) in 0xB0..0xBF) { o.write(String(charArrayOf(half(i).toChar(), half(i + 3).toChar())).toByteArray()); i += 6 } else o.write(at(i++))
            }
            return o.toByteArray()
        }
    }
}

/** What the SIM card used, in bytes. [WanInfo] has room for one pair only, the current connection. */
data class MobileUsage(
    val connectionDown: Long?, val connectionUp: Long?, val connectionSec: Long?,
    val totalDown: Long?, val totalUp: Long?, val totalSec: Long?,
    val monthDown: Long?, val monthUp: Long?, val monthSec: Long?, val today: Long?
)

class HuaweiMobile(private val http: Http) : RouterAdapter {
    override val family: Family = HuaweiMobileFamily
    override var caps: Set<Cap> = emptySet(); private set
    /** How long to wait for the Wi-Fi to come back before a change is read back. Tests make it short. */
    internal var settleMs = 3000L

    private val tokens = ArrayList<String>()
    private var details: Pair<String, String>? = null
    private val missing = HashSet<String>()

    private class ApiError(val number: Int) : Exception()

    // --- sign-in

    @Synchronized override fun login(user: String, password: String) {
        details = null; missing.clear()
        val u = user.ifBlank { family.defaultUser }
        signIn(u, password)
        details = u to password
        caps = probe()
    }

    private fun signIn(user: String, password: String) = net {
        http.cookies.clear(); loadTokens()
        val state = try { fetch(STATE) } catch (e: ApiError) { if (e.number == NO_SUPPORT) return@net; throw plain(e) } // such a model has no sign-in at all
        val type = state.l("password_type") ?: 0
        // The B310 offers the newer sign-in although its own page uses the older one, so its own hint comes first.
        val newer = state.s("extern_password_type")?.let { it == "1" } ?: (type == 4L)
        if (newer && signInNewer(user, password)) return@net
        if (tokens.isEmpty()) loadTokens()
        val secret = if (type == 4L) Crypto.b64(Crypto.sha256Hex(user + Crypto.b64(Crypto.sha256Hex(password).toByteArray()) + (tokens.firstOrNull() ?: "")).toByteArray()) else Crypto.b64(password.toByteArray())
        val r = try { post("user/login", HuaweiXml.tags(listOf("Username" to user, "Password" to secret, "password_type" to type)), newTokens = true) } catch (e: ApiError) { refused(e) }
        if (!r.ok()) throw RouterException("The router didn't confirm the sign-in", RouterException.Code.OTHER)
    }

    /** False when this model has only the older sign-in. The first step holds no password, so nothing was tried yet. */
    private fun signInNewer(user: String, password: String): Boolean {
        val first = HuaweiScram.nonce()
        val c = try { post("user/challenge_login", HuaweiXml.tags(listOf("username" to user, "firstnonce" to first, "mode" to 1)), newTokens = true) }
            catch (e: ApiError) { if (e.number == NO_SUPPORT || e.number == NO_RIGHTS) return false; refused(e) }
        val nonce = c.s("servernonce"); val salt = c.s("salt"); val n = c.l("iterations")
        if (nonce == null || salt == null || n == null) return false
        val proof = HuaweiScram.proof(password, salt, n.toInt(), first, nonce)
        val r = try { post("user/authentication_login", HuaweiXml.tags(listOf("clientproof" to proof.client, "finalnonce" to nonce)), newTokens = true) } catch (e: ApiError) { refused(e) }
        if (r.s("serversignature") != proof.server) throw RouterException("The router couldn't prove that it knows the password, so the app stopped", RouterException.Code.OTHER)
        return true
    }

    private fun refused(e: ApiError): Nothing = throw when (e.number) {
        108001, 108002, 108006 -> RouterException("The router didn't accept the user name or password. It locks after a few wrong tries, so check the password first.", RouterException.Code.WRONG_PASSWORD)
        108003 -> RouterException("Someone else is signed in to the router. Sign out there, then try again.", RouterException.Code.BUSY)
        108007 -> RouterException("The router has locked sign-in for now after too many wrong tries. Wait a few minutes, then try again.", RouterException.Code.LOCKED)
        115002 -> RouterException("The router wants a new password first. Open its own page in a browser and change it there.", RouterException.Code.OTHER)
        else -> plain(e)
    }

    private fun loadTokens() {
        tokens.clear()
        val home = http.get("/")
        Regex("name=\"csrf_token\"\\s+content=\"(\\S+)\"").findAll(home.text).forEach { tokens += it.groupValues[1] }
        if (tokens.isNotEmpty()) return
        for ((path, field) in listOf("webserver/token" to "token", "webserver/SesTokInfo" to "TokInfo")) {
            val r = HuaweiXml.read(http.get("/api/$path", follow = false)) ?: continue
            if (r.name == "error") continue
            r.s(field)?.let { tokens += it }
            HuaweiXml.sessionFrom(http, r)
            return
        }
    }

    private fun probe(): Set<Cap> = buildSet {
        fun has(path: String, ok: (HuaweiXml) -> Boolean = { it.kids.isNotEmpty() }): HuaweiXml? {
            val v = try { fetch(path) } catch (e: ApiError) { null } catch (e: IOException) { null }
            return v?.takeIf(ok) ?: run { missing += path; null }
        }
        if (listOf(has(INFO), has(BASIC_INFO)).any { it != null }) add(Cap.INFO)
        if (has(STATUS) != null) add(Cap.WAN)
        if (has(TRAFFIC) != null) add(Cap.WAN_TRAFFIC)
        has(MONTH)
        if (has(LAN_HOSTS) { it["Hosts"] != null } != null) { add(Cap.DEVICES); add(Cap.OFFLINE_DEVICES) } else if (has(WIFI_HOSTS) { it["Hosts"] != null } != null) add(Cap.DEVICES)
        if (has(FILTER) { ssids(it).isNotEmpty() } != null) { add(Cap.BLOCKED_LIST); add(Cap.BLOCK) }
        else if (has(FILTER_NEWER) { it.s("wifimacfilterstatus") != null } != null) add(Cap.BLOCKED_LIST) // public sources only read this one
        val basic = has(BASIC) { it.raw("WifiSsid") != null }
        val multi = has(NETWORKS) { ssids(it).isNotEmpty() }
        if (multi != null) {
            add(Cap.WIFI); add(Cap.WIFI_SWITCH); add(Cap.WIFI_NAME); add(Cap.WIFI_SECURITY)
            if (ssids(multi).any { it.s("wifiisguestnetwork") == "1" }) add(Cap.GUEST)
        } else if (basic != null) {
            add(Cap.WIFI); add(Cap.WIFI_NAME); add(Cap.WIFI_HIDE)
            if (has(SECURITY) { it.s("WifiAuthmode") != null } != null) { add(Cap.WIFI_PASSWORD); add(Cap.WIFI_SECURITY) }
        }
        add(Cap.REBOOT)
    }

    @Synchronized override fun logout() {
        val live = details != null
        details = null
        if (live) try { post("user/logout", HuaweiXml.tag("Logout", 1)) } catch (e: Exception) { /* the session ends by itself */ }
        http.cookies.clear(); tokens.clear()
    }

    // --- reading

    override fun info(): RouterInfo {
        val d = maybe(INFO); val b = if (d?.s("DeviceName") == null) maybe(BASIC_INFO) else null
        if (d == null && b == null) no()
        return RouterInfo("Huawei", d?.s("DeviceName") ?: b?.s("devicename"), d?.s("SoftwareVersion") ?: b?.s("SoftwareVersion"), d?.s("HardwareVersion"), d?.l("uptime")?.takeIf { it > 0 })
    }

    override fun wan(): WanInfo {
        val s = read(STATUS); val t = maybe(TRAFFIC); val i = maybe(INFO)
        val code = s.l("ConnectionStatus"); val connected = code?.let { it == 901L }
        fun kbps(k: String) = t?.l(k)?.let { it * 8 / 1000 } // the router counts bytes a second
        return WanInfo(
            connected = connected, type = i?.s("workmode"), ip = s.s("WanIPAddress").orNull() ?: i?.s("WanIPAddress").orNull(),
            uptimeSec = if (connected == true) t?.l("CurrentConnectTime") else null, dns = listOfNotNull(s.s("PrimaryDns").orNull(), s.s("SecondaryDns").orNull()),
            rxBytes = t?.l("CurrentDownload"), txBytes = t?.l("CurrentUpload"), downKbps = kbps("CurrentDownloadRate"), upKbps = kbps("CurrentUploadRate")
        )
    }

    fun usage(): MobileUsage {
        val t = maybe(TRAFFIC); val m = maybe(MONTH)
        if (t == null && m == null) no()
        return MobileUsage(t?.l("CurrentDownload"), t?.l("CurrentUpload"), t?.l("CurrentConnectTime"), t?.l("TotalDownload"), t?.l("TotalUpload"), t?.l("TotalConnectTime"),
            m?.l("CurrentMonthDownload"), m?.l("CurrentMonthUpload"), m?.l("MonthDuration"), m?.l("CurrentDayUsed"))
    }

    override fun devices(): List<Device> {
        val lan = LAN_HOSTS !in missing
        val hosts = read(if (lan) LAN_HOSTS else WIFI_HOSTS)["Hosts"]?.kids?.filter { it.name == "Host" } ?: emptyList()
        val stopped = if (Cap.BLOCKED_LIST in caps) try { blocked().map { it.mac }.toSet() } catch (e: RouterException) { null } else null
        return hosts.mapNotNull { h ->
            val mac = mac(h.s("MacAddress")) ?: return@mapNotNull null
            Device(
                mac = mac, name = h.s("HostName").orNull(), ip = h.s("IpAddress")?.split(';')?.firstNotNullOfOrNull { it.orNull() },
                online = h.s("Active") != "0", // the Wi-Fi list has only devices that are connected
                wired = if (!lan) false else when (h.s("InterfaceType")?.lowercase()) { null -> null; "ethernet" -> true; "wireless" -> false; else -> null },
                ssid = h.s("AssociatedSsid")?.takeIf { !Regex("SSID-?\\d+", RegexOption.IGNORE_CASE).matches(it) }, blocked = stopped?.contains(mac)
            )
        }.groupBy { it.mac }.map { (_, same) -> same.firstOrNull { it.online } ?: same.first() }
    }

    // --- blocking: one list of devices for each Wi-Fi network. It works on Wi-Fi only.

    private class Entry(val mac: String, val name: String)
    private class Filter(val index: String, val mode: Long?, val slots: Int, val entries: List<Entry>)

    private fun filters(): List<Filter> = ssids(read(FILTER)).map { row ->
        val n = row.kids.mapNotNull { k -> Regex("WifiMacFilterMac(\\d+)").matchEntire(k.name)?.groupValues?.get(1)?.toInt() }.sorted()
        Filter(row.s("Index") ?: "0", row.l("WifiMacFilterStatus"), (n.maxOrNull() ?: -1) + 1, entries(row, n))
    }
    private fun entries(row: HuaweiXml, n: List<Int>) = n.mapNotNull { i -> row.s("WifiMacFilterMac$i")?.let { Entry(it, row.raw("wifihostname$i") ?: "") } }

    override fun blocked(): List<Blocked> {
        val entries = if (FILTER !in missing) filters().filter { it.mode == BLOCKING }.flatMap { it.entries } else {
            val all = read(FILTER_NEWER)
            if (all.s("enable") != "1" || all.l("wifimacfilterstatus") != BLOCKING) emptyList()
            else ssids(all).mapNotNull { it["wifimacblacklist"] }.flatMap { entries(it, (0 until it.kids.size).toList()) }
        }
        return entries.mapNotNull { e -> mac(e.mac)?.let { Blocked(it, e.name.trim().ifEmpty { null }) } }.groupBy { it.mac }.map { (_, same) -> same.firstOrNull { it.name != null } ?: same.first() }
    }

    @Synchronized override fun block(mac: String, name: String?) {
        if (Cap.BLOCK !in caps) no()
        val m = mac(mac) ?: throw RouterException("That isn't a device address")
        val known = try { devices().firstOrNull { it.mac == m } } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; null }
        if (known?.wired == true) throw RouterException("This router can block devices on Wi-Fi only, and this one is connected by cable", RouterException.Code.UNSUPPORTED)
        val before = filters()
        if (before.any { it.mode == ALLOWING }) throw RouterException("This router lets in only the devices on its own list. Remove the device from that list on the router's page, or turn the list off there first.", RouterException.Code.UNSUPPORTED)
        // Turning a switched-off list on would also block every device that someone left on it.
        if (before.any { f -> f.mode != BLOCKING && f.entries.any { mac(it.mac) != m } }) throw RouterException("The router has a switched-off list with other devices on it, and blocking would turn it on for them too. Empty that list on the router's page first.", RouterException.Code.UNSUPPORTED)
        if (before.all { f -> f.mode == BLOCKING && f.entries.any { mac(it.mac) == m } }) return
        val entry = Entry(m, name ?: known?.name ?: "")
        send(before.map { f ->
            val list = if (f.entries.any { mac(it.mac) == m }) f.entries else f.entries + entry
            if (f.slots in 1 until list.size) throw RouterException("The router's blocked list is full. It has room for ${f.slots} devices.", RouterException.Code.OTHER)
            Filter(f.index, BLOCKING, maxOf(f.slots, list.size), list)
        })
        if (filters().any { f -> f.mode != BLOCKING || f.entries.none { mac(it.mac) == m } }) notApplied()
    }

    @Synchronized override fun unblock(mac: String) {
        if (Cap.BLOCK !in caps) no()
        val m = mac(mac) ?: throw RouterException("That isn't a device address")
        val before = filters()
        fun listed(l: List<Filter>) = l.any { f -> f.mode == BLOCKING && f.entries.any { mac(it.mac) == m } }
        if (!listed(before)) return
        send(before.map { f -> if (f.mode != BLOCKING) f else Filter(f.index, f.mode, f.slots, f.entries.filter { mac(it.mac) != m }) })
        if (listed(filters())) notApplied()
    }

    /** Every place in the list is sent, also the empty ones, because the router keeps a place that isn't. */
    private fun send(all: List<Filter>) = write("wlan/multi-macfilter-settings", "<Ssids>" + all.joinToString("") { f ->
        "<Ssid>" + HuaweiXml.tags(listOf("Index" to f.index, "WifiMacFilterStatus" to (f.mode ?: 0))) +
            (0 until f.slots).joinToString("") { i -> HuaweiXml.tags(listOf("WifiMacFilterMac$i" to f.entries.getOrNull(i)?.mac, "wifihostname$i" to f.entries.getOrNull(i)?.name)) } + "</Ssid>"
    } + "</Ssids>")

    // --- Wi-Fi

    override fun networks(): List<WifiNet> {
        if (NETWORKS !in missing) return ssids(read(NETWORKS)).map { n ->
            // WifiBroadcast isn't shown as "hidden", because the sources don't make clear which value means what.
            WifiNet(id = n.s("Index") ?: "0", ssid = n.raw("WifiSsid") ?: "", band = null, enabled = n.s("WifiEnable") == "1", guest = n.s("wifiisguestnetwork") == "1",
                security = security(n.s("WifiAuthmode")), password = readable(n.raw("WifiWpapsk")))
        }
        val b = read(BASIC); val sec = maybe(SECURITY)
        return listOf(WifiNet(id = "0", ssid = b.raw("WifiSsid") ?: "", band = band(b), enabled = b.s("WifiEnable") != "0", hidden = b.s("WifiHide")?.let { it == "1" },
            security = security(sec?.s("WifiAuthmode")), radioId = "0", password = readable(sec?.raw("WifiWpapsk"))))
    }

    @Synchronized override fun updateNetwork(id: String, change: WifiChange) {
        if (change.ssid != null && change.ssid.toByteArray().size !in 1..32) throw RouterException("A Wi-Fi name must have 1 to 32 characters. Arabic letters and emoji count as more than one.")
        if (change.password != null && change.password.length !in 8..63) throw RouterException("A Wi-Fi password must have 8 to 63 characters")
        val mode = change.security?.let { MODES[it] ?: throw RouterException("This router doesn't offer that kind of protection to the app", RouterException.Code.UNSUPPORTED) }
        if (NETWORKS !in missing) updateOneOfMany(id, change, mode) else updateSingle(change, mode)
    }

    private fun updateOneOfMany(id: String, change: WifiChange, mode: String?) {
        if (change.password != null || change.hidden != null) no()
        val rows = ssids(read(NETWORKS))
        val row = rows.firstOrNull { (it.s("Index") ?: "0") == id } ?: throw RouterException("The router no longer has that Wi-Fi network")
        if (mode != null && (mode == "OPEN" || security(row.s("WifiAuthmode")).let { it == null || it == "open" || it == "wep" })) throw RouterException("Changing between open and protected needs the router's own page", RouterException.Code.UNSUPPORTED)
        // Exactly the fields that the source sends. Some models refuse the whole change over one that they don't expect.
        writeWifi("wlan/multi-basic-settings", "<Ssids>" + rows.joinToString("") { r ->
            val mine = r === row
            fun on(k: String) = if (r.s(k) == "1") "1" else "0"
            "<Ssid>" + HuaweiXml.tags(listOf(
                "Index" to (r.s("Index") ?: "0"), "WifiEnable" to (change.enabled?.takeIf { mine }?.let { if (it) "1" else "0" } ?: on("WifiEnable")), "WifiSsid" to (change.ssid?.takeIf { mine } ?: r.raw("WifiSsid")),
                "WifiMac" to r.s("WifiMac"), "WifiBroadcast" to on("WifiBroadcast"), "WifiAuthmode" to (mode?.takeIf { mine } ?: r.s("WifiAuthmode")), "WifiWpaencryptionmodes" to r.s("WifiWpaencryptionmodes"),
                "WifiWepKeyIndex" to (r.s("WifiWepKeyIndex") ?: "0"), "wifiguestofftime" to (r.s("wifiguestofftime") ?: "0"))) + "</Ssid>"
        } + "</Ssids>" + HuaweiXml.tag("WifiRestart", 1))
        val now = settled { ssids(read(NETWORKS)).firstOrNull { (it.s("Index") ?: "0") == id } } ?: notApplied()
        if (change.enabled != null && (now.s("WifiEnable") == "1") != change.enabled || change.ssid != null && now.raw("WifiSsid") != change.ssid || mode != null && now.s("WifiAuthmode") != mode) notApplied()
    }

    private fun updateSingle(change: WifiChange, mode: String?) {
        if (change.enabled != null) no()
        val wantsSecurity = change.password != null || mode != null
        if (wantsSecurity && SECURITY in missing) no()
        val basic = change.ssid != null || change.hidden != null
        if (basic) {
            val b = read(BASIC)
            writeWifi("wlan/basic-settings", HuaweiXml.tags(listOf("WifiSsid" to (change.ssid ?: b.raw("WifiSsid")), "WifiHide" to (change.hidden?.let { if (it) "1" else "0" } ?: b.s("WifiHide") ?: "0"),
                "WifiRestart" to if (wantsSecurity) 0 else 1))) // one restart for both changes
            if (!wantsSecurity) checkBasic(change)
        }
        if (wantsSecurity) {
            val s = read(SECURITY)
            val psk = change.password ?: readable(s.raw("WifiWpapsk"))
            if (psk == null && mode != "OPEN") throw RouterException("The router doesn't show its Wi-Fi password, so give a password together with this change")
            if (mode == null && security(s.s("WifiAuthmode")).let { it == "open" || it == "wep" }) throw RouterException("This Wi-Fi has no WPA protection, so choose the protection together with the password")
            writeWifi("wlan/security-settings", HuaweiXml.tags(listOf("WifiAuthmode" to (mode ?: s.s("WifiAuthmode")), "WifiWepKey1" to s.raw("WifiWepKey1"), "WifiWpaencryptionmodes" to (s.s("WifiWpaencryptionmodes") ?: "MIX"),
                "WifiBasicencryptionmodes" to (s.s("WifiBasicencryptionmodes") ?: "WEP128"), "WifiWpapsk" to psk, "WifiRestart" to 1)))
            val now = settled { read(SECURITY) }
            val shown = readable(now.raw("WifiWpapsk")) // some models hide it, and then only the router's OK is left as proof
            if (mode != null && now.s("WifiAuthmode") != mode || change.password != null && shown != null && shown != change.password) notApplied()
            if (basic) checkBasic(change)
        }
    }

    private fun checkBasic(change: WifiChange) {
        val now = settled { read(BASIC) }
        if (change.ssid != null && now.raw("WifiSsid") != change.ssid || change.hidden != null && (now.s("WifiHide") == "1") != change.hidden) notApplied()
    }

    /** Shows the channel. [Cap.CHANNEL] isn't listed, because no public source changes it. */
    override fun radios(): List<Radio> {
        val b = read(BASIC)
        val ch = b.l("WifiChannel")?.toInt()
        return listOf(Radio(id = "0", band = band(b) ?: no(), enabled = b.s("WifiEnable") != "0", channel = ch?.takeIf { it > 0 }, autoChannel = ch?.let { it <= 0 }, widthMhz = null))
    }

    @Synchronized override fun reboot() {
        try { write("device/control", HuaweiXml.tag("Control", 1)) } catch (e: RouterException) { if (e.cause !is IOException) throw e } // it may restart before it answers
        http.cookies.clear(); tokens.clear()
    }

    private fun ssids(x: HuaweiXml) = x["Ssids"]?.kids?.filter { it.name == "Ssid" } ?: emptyList()
    private fun security(mode: String?): String? = when (mode?.uppercase()) { "OPEN" -> "open"; "SHARE" -> "wep"; "WPA-PSK" -> "wpa"; "WPA2-PSK" -> "wpa2"; "WPA/WPA2-PSK" -> "wpa+wpa2"; else -> null }
    private fun readable(p: String?): String? = p?.takeIf { it.length >= 8 && it.any { c -> c != '*' } }
    private fun band(b: HuaweiXml): String? = b.s("WifiMode")?.lowercase()?.split('/', ',', ' ')?.let { m -> if (m.any { it == "b" || it == "g" || it == "bg" || it == "bgn" }) "2.4" else if (m.any { it == "a" || it == "ac" || it == "an" }) "5" else null }
    private fun notApplied(): Nothing = throw RouterException("The router said yes but didn't make the change", RouterException.Code.NOT_APPLIED)

    /** The Wi-Fi restarts after a change, so the phone loses the router for a while. */
    private fun <T> settled(read: () -> T): T {
        repeat(6) { try { return read() } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e; Thread.sleep(settleMs) } }
        throw RouterException("The router took the change and is restarting its Wi-Fi, so the app couldn't check it yet. Join the Wi-Fi again and look at it there.", RouterException.Code.NETWORK)
    }

    // --- requests

    private fun maybe(path: String): HuaweiXml? = if (path in missing) null else try { read(path) } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION || e.code == RouterException.Code.WRONG_PASSWORD) throw e; null }

    private fun read(path: String): HuaweiXml { if (path in missing) no(); return inSession { fetch(path) } }

    private fun write(path: String, body: String) {
        val r = inSession { post(path, body) }
        if (!r.ok()) throw RouterException("The router didn't confirm the change", RouterException.Code.NOT_APPLIED)
    }

    /** The answer can get lost when the Wi-Fi restarts, so then only reading the change back tells the truth. */
    private fun writeWifi(path: String, body: String) = try { write(path, body) } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e else Unit }

    @Synchronized private fun <T> inSession(f: () -> T): T = net {
        val (user, password) = details ?: throw RouterException("Sign in to the router first", RouterException.Code.SESSION)
        try { return@net f() } catch (e: ApiError) { if (e.number !in ENDED) throw plain(e) }
        // The session has ended. If this one sign-in fails, the app must not try the same password again later.
        details = null
        try { signIn(user, password) } catch (e: RouterException) { if (e.code == RouterException.Code.NETWORK) details = user to password; throw e }
        details = user to password
        try { f() } catch (e: ApiError) { throw if (e.number in ENDED) RouterException("The router keeps ending the app's session. Someone else may be signed in to it.", RouterException.Code.SESSION) else plain(e) }
    }

    private fun fetch(path: String): HuaweiXml {
        fun once(): HuaweiXml = answer(http.get("/api/$path", if (tokens.size == 1) mapOf(TOKEN to tokens[0]) else emptyMap(), follow = false))
        return try { once() } catch (e: ApiError) { if (e.number != OLD_TOKEN) throw e; loadTokens(); once() }
    }

    /** The router gives one or two tokens at sign-in, and after that a new one with each change. */
    private fun post(path: String, body: String, newTokens: Boolean = false, retried: Boolean = false): HuaweiXml {
        val token = if (tokens.size > 1) tokens.removeAt(0) else tokens.firstOrNull()
        val r = http.send("POST", "/api/$path", HuaweiXml.encode("<?xml version=\"1.0\" encoding=\"UTF-8\"?><request>$body</request>"), "application/xml", if (token == null) emptyMap() else mapOf(TOKEN to token), false)
        if (newTokens) tokens.clear()
        val one = r.header(TOKEN + "one")
        if (one != null) { tokens += one; r.header(TOKEN + "two")?.let { tokens += it } }
        else r.header(TOKEN)?.let { if (tokens.size == 1 && tokens[0] == token) tokens.clear(); tokens += it }
        return try { answer(r) } catch (e: ApiError) {
            if (e.number != OLD_TOKEN || newTokens || retried) throw e // never at sign-in, where it would be a second try
            loadTokens(); post(path, body, retried = true)
        }
    }

    private fun answer(r: Resp): HuaweiXml {
        val x = HuaweiXml.read(r) ?: throw ApiError(NO_SUPPORT)
        if (x.name == "error") throw ApiError(x.l("code")?.toInt() ?: 100001)
        if (x.name != "response") throw ApiError(NO_SUPPORT)
        return x
    }

    private fun plain(e: ApiError): RouterException = when (e.number) {
        NO_SUPPORT -> RouterException("This router doesn't offer that to the app", RouterException.Code.UNSUPPORTED)
        in ENDED -> RouterException("The router ended the app's session. Sign in again.", RouterException.Code.SESSION)
        100004 -> RouterException("The router is busy. Try again in a moment.", RouterException.Code.BUSY)
        else -> RouterException("The router refused with error number ${e.number}", RouterException.Code.OTHER)
    }

    private fun <T> net(f: () -> T): T = try { f() } catch (e: IOException) { throw RouterException("The router didn't answer. Check that the phone is on its Wi-Fi.", RouterException.Code.NETWORK, e) }

    private companion object {
        const val TOKEN = "__RequestVerificationToken"
        const val STATE = "user/state-login"
        const val INFO = "device/information"; const val BASIC_INFO = "device/basic_information"
        const val STATUS = "monitoring/status"; const val TRAFFIC = "monitoring/traffic-statistics"; const val MONTH = "monitoring/month_statistics"
        const val LAN_HOSTS = "lan/HostInfo"; const val WIFI_HOSTS = "wlan/host-list"
        const val FILTER = "wlan/multi-macfilter-settings"; const val FILTER_NEWER = "wlan/multi-macfilter-settings-ex"
        const val BASIC = "wlan/basic-settings"; const val NETWORKS = "wlan/multi-basic-settings"; const val SECURITY = "wlan/security-settings"
        const val NO_SUPPORT = 100002; const val NO_RIGHTS = 100003; const val OLD_TOKEN = 125002
        const val ALLOWING = 1L; const val BLOCKING = 2L
        val ENDED = setOf(NO_RIGHTS, OLD_TOKEN, 125003)
        val MODES = mapOf("open" to "OPEN", "wpa" to "WPA-PSK", "wpa2" to "WPA2-PSK", "wpa+wpa2" to "WPA/WPA2-PSK")
    }
}
