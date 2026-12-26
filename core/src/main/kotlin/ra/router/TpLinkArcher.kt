package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.IOException
import javax.crypto.Cipher

/** TP-Link Archer and Mercusys routers whose page talks to /cgi-bin/luci/;stok=… */
object TpLinkArcherFamily : Family {
    override val id = "tplink-archer"
    override val label = "TP-Link Archer / Mercusys"
    override val defaultUser = "admin"
    override val asksUser = false
    // The source has several clients but doesn't say which model uses which. Models that it ties to another client are left out.
    override val reported = listOf(
        "Archer A6 (2.0, 4.0)", "Archer A7 V5", "Archer A9 V6", "Archer A10 v1", "Archer A20 v1.0",
        "Archer AX10 v1.0", "Archer AX12 v1.0", "Archer AX17 v1.0", "Archer AX20 (v1.0, v3.0)", "Archer AX21 (v1.20, v3.0, v4.6)", "Archer AX23 (v1.0, v1.2)",
        "Archer AX50 v1.0", "Archer AX53 (v1.0, v2)", "Archer AX55 (v1.0, v1.60, v4.0)", "Archer AX55 Pro v1.0", "Archer AX58 v1.0", "Archer AX73 (V1, V2.0)", "Archer AX75 V1",
        "Archer AX90 V1.20", "Archer AX95 v1.0", "Archer AX1800 v1.20", "Archer AX3000 V1", "Archer AX6000 V1", "Archer AX11000 V1", "Archer AXE75 V1", "Archer AXE5400 v1.0", "Archer AXE16000",
        "Archer BE220 v1.0", "Archer BE230 (v1.0, v2.0)", "Archer BE400 v1.0", "Archer BE450 v1.0", "Archer BE550 (v1.0, V2)", "Archer BE800 v1.0", "Archer BE805 (v1.0, v1.20)", "Archer BE3600 (v1.0, v1.2, v1.6)", "Archer BE9300",
        "Archer C6 (v2.0, v3.0, v3.20, 4.0, 6.0)", "Archer C6U v1.0", "Archer C7 (v4.0, v5.0)", "Archer C2300 (v1.0, v2.0)", "Archer GE800 v1.0", "Archer GX90 v1.0", "Mercusys MR47BE v1.0", "Mercusys MR50G 1.0", "Mercusys MR60X 2.0", "Mercusys MR80X v2.0"
    )
    override val source = "Protocol facts from tplinkrouterc6u 5.48.0 by Alex Erohin (GPL-3.0-or-later); no code taken"
    override val possible = setOf(
        Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_RATE, Cap.DEVICE_USAGE, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK,
        Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.GUEST, Cap.REBOOT
    )

    override fun detect(http: Http): Match? {
        val door = try { LuciDoor.look(http) } catch (e: IOException) { null } ?: return null
        return when (door.kind) {
            Luci.SG -> Match(95, "TP-Link sign-in page with the newer security certificate label")
            Luci.RSA_ONLY -> Match(85, "TP-Link sign-in page with a long password key")
            Luci.CLASSIC -> Match(85, "TP-Link sign-in page with the usual password key")
            Luci.UNCLEAR -> Match(60, "TP-Link sign-in page, but of a kind that the app can't sign in to yet")
        }
    }

    override fun create(http: Http): RouterAdapter = TpLinkArcher(http)
}

/** How the router wants to be spoken to after its sign-in page. UNCLEAR: two different schemes use the same key size, and a wrong try costs a sign-in. */
internal enum class Luci { CLASSIC, RSA_ONLY, SG, UNCLEAR }

internal class RsaPub(val n: String, val e: String) {
    val size = n.length / 2
    fun pkcs1(data: ByteArray): String = Crypto.hex(Crypto.rsa(Crypto.rsaKey(n, e), data)).padStart(n.length, '0')
    /** OAEP with SHA-1, which leaves room for [size] - 42 bytes. */
    fun oaep(data: ByteArray): String =
        Crypto.hex(Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding").run { init(Cipher.ENCRYPT_MODE, Crypto.rsaKey(n, e)); doFinal(data) }).padStart(n.length, '0')
    /** The block is filled with zeros at its end. */
    fun raw(data: ByteArray): String = Crypto.hex(Crypto.rsaRaw(java.math.BigInteger(n, 16), java.math.BigInteger(e, 16), data.copyOf(size)))
    fun inPieces(text: String, step: Int, one: (ByteArray) -> String): String = text.chunked(step).joinToString("") { one(it.toByteArray()) }

    companion object {
        private val hex = Regex("[0-9a-fA-F]+")
        fun of(n: String?, e: String?): RsaPub? = if (n != null && e != null && n.length % 2 == 0 && hex.matches(n) && hex.matches(e)) RsaPub(n, e) else null
        fun of(pair: List<Any?>?): RsaPub? = if (pair?.size == 2) of(pair[0] as? String, pair[1] as? String) else null
    }
}

/** Small routers sometimes drop a connection. A read is then asked once more; a sign-in or a change never is. */
internal fun again(f: () -> Resp): Resp = try { f() } catch (e: java.net.SocketTimeoutException) { throw e } catch (e: java.net.ConnectException) { throw e } catch (e: java.net.SocketException) { f() }

/** What the sign-in page tells everyone. Reading it needs no password and changes nothing. */
internal class LuciDoor(val kind: Luci, val passwordKey: RsaPub, val signKey: RsaPub?, val seq: Long) {
    companion object {
        private val certified = setOf("SG CLS L1 STAGE2", "EU CE RED")

        fun look(http: Http): LuciDoor? {
            val config = try { read(http, "device_config?form=config", "operation=read") } catch (e: IOException) { null }
            val auth = read(http, "login?form=auth&operation=read")
            val pw = RsaPub.of(read(http, "login?form=keys&operation=read")?.a("password")) ?: return null
            val sign = RsaPub.of(auth?.a("key")); val seq = auth?.l("seq")
            val kind = when {
                config?.a("certification")?.any { it in certified } == true -> Luci.SG
                sign?.n?.length == 128 -> Luci.UNCLEAR
                pw.n.length >= 512 -> Luci.RSA_ONLY
                pw.n.length == 256 -> Luci.CLASSIC
                else -> return null
            }
            if ((kind == Luci.SG || kind == Luci.CLASSIC) && (sign == null || seq == null)) return null
            return LuciDoor(kind, pw, sign, seq ?: 0)
        }

        private fun read(http: Http, form: String, body: String? = null): Obj? {
            val r = again { http.send("POST", "/cgi-bin/luci/;stok=/$form", body?.toByteArray(), FORM, mapOf("Referer" to referer(http)), false) }
            return try { Json.obj(r.text).o("data") } catch (e: JsonException) { null }
        }
        fun referer(http: Http) = http.base.trimEnd('/') + "/webpages/index.html"
        const val FORM = "application/x-www-form-urlencoded"
    }
}

class TpLinkArcher(private val http: Http) : RouterAdapter {
    override val family: Family get() = TpLinkArcherFamily
    override var caps: Set<Cap> = emptySet(); private set

    /** Wait before a change is read back. Wi-Fi needs a moment to restart. */
    var settleMs = 2000L

    private class Session(val kind: Luci, val stok: String, val key: String, val iv: String, val seq: Long, val sign: RsaPub?, val hash: String)
    private class Ended : Exception()
    private class Answer(val data: Any?, val others: Obj?) {
        @Suppress("UNCHECKED_CAST") val obj: Obj get() = data as? Obj ?: emptyMap()
        /** Tables come as a plain list, as {"list": […]}, or as {} when they are empty. */
        @Suppress("UNCHECKED_CAST") val rows: List<Any?> get() = when {
            data is List<*> -> data
            data is Map<*, *> && data.isEmpty() -> emptyList()
            data is Map<*, *> && data["list"] is List<*> -> data["list"] as List<Any?>
            else -> throw RouterException("The router sent a list that the app doesn't understand")
        }
        @Suppress("UNCHECKED_CAST") val objs: List<Obj> get() = rows.mapNotNull { it as? Obj }
    }

    private var user = "admin"
    private var password = ""
    private var session: Session? = null
    /** Forms that answered at least once, and forms that this router turned out not to have. Asking again for missing ones can freeze some models. */
    private val works = HashSet<String>()
    private val missing = HashSet<String>()

    // ---- Sign-in

    override fun login(user: String, password: String) {
        this.user = user.trim().ifEmpty { "admin" }; this.password = password
        works.clear(); missing.clear(); caps = emptySet(); session = null
        signIn()
        caps = look()
    }

    private fun signIn() {
        val door = net { LuciDoor.look(http) } ?: throw RouterException("This router doesn't answer the way the app expects from a TP-Link Archer", RouterException.Code.UNSUPPORTED)
        if (door.kind == Luci.UNCLEAR) throw RouterException("The app recognises this TP-Link router, but can't sign in to this version yet. Your password was not sent.", RouterException.Code.UNSUPPORTED)
        if (password.isEmpty()) throw RouterException("Type the router password first", RouterException.Code.WRONG_PASSWORD)
        if (password.toByteArray().size > door.passwordKey.size - 11) throw RouterException("That password is longer than this router accepts", RouterException.Code.WRONG_PASSWORD)
        http.cookies.remove("sysauth") // left over from an earlier session

        val secret = door.passwordKey.pkcs1(password.toByteArray())
        val key = Crypto.digits(16); val iv = Crypto.digits(16)
        val draft = Session(door.kind, "", key, iv, door.seq, door.signKey, if (door.kind == Luci.SG) Crypto.sha256Hex(user + password) else Crypto.md5Hex(user + password))
        val body = if (door.kind == Luci.RSA_ONLY) "operation=login&password=$secret" else {
            val data = aes(draft, "operation=login&password=$secret&confirm=true")
            val text = "k=$key&i=$iv&h=${draft.hash}&s=${door.seq + data.length}"; val rsa = door.signKey!!
            val sign = if (door.kind == Luci.SG) rsa.inPieces(text, minOf(PIECE, rsa.size - 42), rsa::oaep) else rsa.inPieces(text, PIECE, rsa::pkcs1)
            "sign=$sign&data=${Http.enc(data)}"
        }
        val r = net { http.post("/cgi-bin/luci/;stok=/login?form=login", body, LuciDoor.FORM, mapOf("Referer" to LuciDoor.referer(http))) }
        val stok = accepted(draft, r)
        session = Session(draft.kind, stok, key, iv, draft.seq, draft.sign, draft.hash)
    }

    /** Returns the session token, or says in plain words why the router refused. */
    private fun accepted(s: Session, r: Resp): String {
        val outer = try { Json.obj(r.text) } catch (e: JsonException) { null }
        // The signature holds a mix of user name and password, so a wrong password can also show up as a refused signature.
        if (r.code == 403 || r.code == 401) throw RouterException("The router refused the sign-in. Most often this means that the password is wrong.", RouterException.Code.WRONG_PASSWORD)
        if (r.code >= 500) throw RouterException("The router is busy right now. Wait a minute and try again.", RouterException.Code.BUSY)
        val a = (if (s.kind == Luci.RSA_ONLY) outer else outer?.let { open(s, it) }) ?: outer ?: throw RouterException("The router's answer to the sign-in made no sense to the app")
        val d = a.o("data")
        if (a.b("success") == true) return d?.s("stok").orNull() ?: throw RouterException("The router accepted the password but didn't open a session")
        val why = (a.s("errorcode") ?: d?.s("errorcode") ?: "").lowercase()
        val tries = d?.l("failureCount")?.let { " The router has counted $it wrong ${if (it == 1L) "try" else "tries"}." } ?: ""
        throw when {
            why == "no such callback" -> RouterException(
                if (http.secure) "This router wants another kind of sign-in over a secure (https) address. Use its address with http:// instead." else "This router doesn't accept the app's kind of sign-in", RouterException.Code.UNSUPPORTED)
            "conflict" in why -> RouterException("Someone else is signed in to the router's page. Close that page and try again.", RouterException.Code.BUSY)
            d?.l("attemptsAllowed") == 0L -> RouterException("The router has locked sign-in for a while after too many wrong tries. Wait before you try again.$tries", RouterException.Code.LOCKED)
            "password" in why || "login failed" in why || tries.isNotEmpty() -> RouterException("The router says that the password is wrong.$tries", RouterException.Code.WRONG_PASSWORD)
            else -> RouterException("The router didn't accept the sign-in")
        }
    }

    override fun logout() {
        val s = session ?: return
        session = null
        try { send(s, "system?form=logout", listOf("operation" to "write"), false) } catch (e: IOException) { /* the session ends by itself */ }
    }

    // ---- Requests

    private fun aes(s: Session, text: String) = Crypto.b64(Crypto.aesCbc(true, s.key.toByteArray(), s.iv.toByteArray(), text.toByteArray()))

    private fun open(s: Session, outer: Obj): Obj? = try {
        outer.s("data")?.takeIf { it.isNotEmpty() }?.let { Json.obj(String(Crypto.aesCbc(false, s.key.toByteArray(), s.iv.toByteArray(), Crypto.unb64(it)), Charsets.UTF_8)) }
    } catch (e: Exception) { null }

    /**
     * Classic and RSA_ONLY routers read the fields from the address and also want them as JSON in the body.
     * SG routers refuse a field that is in both, so there it is in the body unless [opInUrl].
     */
    private fun send(s: Session, form: String, fields: List<Pair<String, String>>, opInUrl: Boolean): Resp {
        val head = mapOf("Referer" to LuciDoor.referer(http), "Origin" to http.base.trimEnd('/'))
        val url = "/cgi-bin/luci/;stok=${s.stok}/admin/$form"
        if (s.kind == Luci.SG) {
            val (up, down) = fields.partition { opInUrl && it.first == "operation" }
            val data = aes(s, Http.form(down))
            val hash = Crypto.sha256Hex(data); val key = "k=${s.key}&i=${s.iv}".toByteArray()
            val sign = "h=$hash&s=${s.seq + data.length}".chunked(PIECE).joinToString("") { Crypto.hex(Crypto.hmacSha256(key, it.toByteArray())) }
            return http.post(url + up.joinToString("") { "&" + Http.form(it) }, "sign=$sign&data=${Http.enc(data)}", LuciDoor.FORM, head)
        }
        val json = ascii(Json.str(fields.toMap()))
        val body = if (s.kind == Luci.RSA_ONLY) json else {
            val data = aes(s, json); val rsa = s.sign!!
            "sign=${rsa.inPieces("h=${s.hash}&s=${s.seq + data.length}", PIECE, rsa::pkcs1)}&data=${Http.enc(data)}"
        }
        return http.post(url + fields.joinToString("") { "&" + Http.form(it) }, body, "application/json", head)
    }

    private fun once(s: Session, form: String, fields: List<Pair<String, String>>, opInUrl: Boolean, repeat: Boolean = true): Answer {
        val r = net { if (repeat) again { send(s, form, fields, opInUrl) } else send(s, form, fields, opInUrl) }
        // A refusal of a form that worked before in this app run means that the session is gone.
        if ((r.code == 403 || r.code == 401) && form in works) throw Ended()
        val outer = try { Json.obj(r.text) } catch (e: JsonException) { null } ?: throw refused(r)
        val a = if (s.kind == Luci.RSA_ONLY) outer else open(s, outer)
        if (a?.b("success") == true) { works += form; return Answer(a["data"], a.o("others")) }
        if (expired(outer) || expired(a)) throw Ended()
        throw refused(r)
    }

    private fun refused(r: Resp) = RouterException(if (r.code >= 500) "The router is busy right now. Wait a minute and try again." else "The router didn't accept that request", if (r.code >= 500) RouterException.Code.BUSY else RouterException.Code.OTHER)

    private fun expired(a: Obj?) = a != null && a.b("success") != true && (if (a["errorcode"] != null) a.s("errorcode") else a.o("data")?.s("errorcode")) == "timeout"

    private fun read(form: String, op: String = "read", opInUrl: Boolean = false): Answer {
        val fields = listOf("operation" to op)
        try { return once(session ?: throw gone(), form, fields, opInUrl) } catch (e: Ended) { session = null }
        signIn() // once, with the details that already worked; if it fails, later reads don't try again
        try { return once(session!!, form, fields, opInUrl) } catch (e: Ended) { session = null; throw gone() }
    }

    /** A change is never repeated after a new sign-in, because the list it was based on may have moved. */
    private fun write(form: String, op: String, vararg fields: Pair<String, String>): Answer =
        try { once(session ?: throw gone(), form, listOf("operation" to op) + fields, false, repeat = false) } catch (e: Ended) { session = null; throw gone() }

    private fun gone() = RouterException("The router ended the app's session, for example because someone opened the router's own page. Sign in again.", RouterException.Code.SESSION)

    /** An extra that some models don't have. It is asked for once, and never breaks the rest. */
    private fun maybe(form: String, op: String = "read", opInUrl: Boolean = false): Answer? {
        if (form in missing) return null
        return try { read(form, op, opInUrl) } catch (e: RouterException) {
            if (session == null) throw e
            if (e.code == RouterException.Code.OTHER && form !in works) missing += form
            null
        }
    }

    private fun <T> net(f: () -> T): T = try { f() } catch (e: IOException) { throw RouterException("The router didn't answer. Check that the phone is on its Wi-Fi.", RouterException.Code.NETWORK, e) }

    // ---- Reading

    private fun status() = read("status?form=all", "read", true).obj
    private fun live() = maybe("smart_network?form=game_accelerator", "loadDevice", true)

    private fun look(): Set<Cap> {
        val c = linkedSetOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.REBOOT)
        val rows = try { live()?.objs } catch (e: RouterException) { if (session == null) throw e; null }
        if (rows != null) {
            c += Cap.OFFLINE_DEVICES
            if (rows.any { it.first("downloadSpeed", "downSpeed") != null }) c += Cap.DEVICE_RATE
            if (rows.any { it.first("trafficUsage", "trafficUsed") != null }) c += Cap.DEVICE_USAGE
            if (rows.any { it["signal"] != null }) c += Cap.DEVICE_SIGNAL
        }
        val wifi = wifiForms()
        if (wifi.isNotEmpty()) { c += Cap.WIFI; c += Cap.WIFI_SWITCH }
        if (wifi.any { it.guest }) c += Cap.GUEST
        if (wifi.any { it.v("ssid") != null }) c += Cap.WIFI_NAME
        if (wifi.any { it.v("hidden") != null }) c += Cap.WIFI_HIDE
        if (wifi.any { it.v("psk_key") != null } && passwordStaysPrivate()) c += Cap.WIFI_PASSWORD
        if (wifi.any { !it.guest && it.v("channel") != null }) c += Cap.CHANNEL
        if (wifi.any { !it.guest && it.v("htmode") != null }) c += Cap.WIDTH
        if (access() != null) { c += Cap.BLOCKED_LIST; c += Cap.BLOCK }
        return c
    }

    override fun info(): RouterInfo {
        val f = maybe("firmware?form=upgrade", "read", true)?.obj ?: emptyMap()
        val st = status()
        val perf = if (st["cpu_usage"] == null || st["mem_usage"] == null) maybe("status?form=perf", "read", true)?.obj else null
        val model = f.s("model").orNull()
        val brand = if (model != null && Regex("^(MERCUSYS|MR\\d+(X|G|BE)|AC\\d+|ME\\d+|Halo)", RegexOption.IGNORE_CASE).containsMatchIn(model)) "Mercusys" else "TP-Link"
        fun pct(k: String) = (st.d(k) ?: perf?.d(k))?.takeIf { it in 0.0..1.0 }?.let { Math.round(it * 100).toInt() }
        return RouterInfo(brand, model, f.s("firmware_version").orNull(), f.s("hardware_version").orNull(), null, pct("cpu_usage"), pct("mem_usage"))
    }

    override fun wan(): WanInfo {
        val st = status(); val net = maybe("status?form=internet")?.obj?.s("internet_status")?.lowercase()
        val ip = st.s("wan_ipv4_ipaddr").orNull(); val up = st.l("wan_ipv4_uptime")
        val connected = when {
            net == "connected" || net == "poor_connected" -> true
            net == "disconnected" || net == "unplugged" -> false
            up != null && up > 0 && ip != null -> true
            "wan_ipv4_ipaddr" in st && ip == null -> false
            else -> null
        }
        return WanInfo(connected, st.s("wan_ipv4_conntype").orNull(), ip, up, listOfNotNull(st.s("wan_ipv4_pridns").orNull(), st.s("wan_ipv4_snddns").orNull()))
    }

    private class Link(val wired: Boolean?, val band: String?, val net: String?)
    private fun link(type: String?, guest: Boolean): Link {
        val t = type?.lowercase() ?: return Link(null, null, null)
        val iot = t.startsWith("iot_"); val b = when (t.removePrefix("iot_").firstOrNull()) { '2' -> "2.4"; '5' -> "5"; '6' -> "6"; else -> null }
        return when {
            t == "wired" -> Link(true, null, null)
            t == "mlo" -> Link(false, null, null) // one connection over several bands
            b == null -> Link(null, null, null)
            else -> Link(false, b, (if (iot) "iot_" else if (guest) "guest_" else "wireless_") + b.take(1) + "g")
        }
    }

    private fun Obj.first(vararg keys: String): Any? = keys.firstNotNullOfOrNull { this[it] }
    private fun Obj.num(vararg keys: String): Double? = keys.firstNotNullOfOrNull { d(it) }

    override fun devices(): List<Device> {
        val st = status(); val all = LinkedHashMap<String, Device>()
        fun ssid(l: Link) = l.net?.let { st.s(it + "_ssid").orNull() }
        for ((list, guest) in listOf("access_devices_wired" to false, "access_devices_wireless_host" to false, "access_devices_wireless_guest" to true)) for (d in st.objs(list)) {
            val m = mac(d.s("macaddr")) ?: continue; val l = link(d.s("wire_type"), guest)
            all[m] = Device(m, d.s("hostname").orNull(), d.s("ipaddr").orNull(), true, l.wired, l.band, ssid(l))
        }

        val rows = try { live()?.objs } catch (e: RouterException) { if (session == null) throw e; null } ?: emptyList()
        val mbps = linkUnit(rows)
        for (d in rows) {
            val m = mac(d.s("mac")) ?: continue
            val old = all[m]; val l = link(d.s("deviceTag"), d.b("isGuest") == true)
            val time = d.num("onlineTime", "online_time")
            // Assumed to be bytes per second, like the traffic total: the source gives the unit only for a sister model.
            fun rate(vararg k: String) = d.num(*k)?.let { (it * 8 / 1000).toLong() }
            all[m] = Device(
                m, old?.name ?: d.s("deviceName").orNull(), old?.ip ?: d.s("ip").orNull(),
                online = time != 0.0, // devices that left stay in the list with a time of 0
                wired = old?.wired ?: l.wired, band = old?.band ?: l.band, ssid = old?.ssid ?: ssid(l),
                signalDbm = d.l("signal")?.toInt()?.takeIf { it < 0 }, linkMbps = mbps(d.num("txrate", "txRate") ?: d.num("rxrate", "rxRate")),
                connectedSec = time?.toLong()?.takeIf { it > 0 }, downKbps = rate("downloadSpeed", "downSpeed"), upKbps = rate("uploadSpeed", "upSpeed"),
                totalBytes = d.num("trafficUsage", "trafficUsed")?.toLong() // the router gives only the sum of down and up
            )
        }

        // Wi-Fi devices that the two lists above forgot. A made-up MAC with no known band is only a second radio link of a device that is already listed.
        val stations = try { maybe("wireless?form=statistics", "load")?.objs } catch (e: RouterException) { if (session == null) throw e; null }
        for (d in stations ?: emptyList()) {
            val m = mac(d.s("mac")) ?: continue; val l = link(d.s("type"), false)
            if (m !in all && (l.band != null || !privateMac(m))) all[m] = Device(m, wired = false, band = l.band)
        }

        val a = access()
        return all.values.map { it.copy(blocked = if (a == null || a.on && a.white) null else a.on && a.has(it.mac)) }
    }

    /** Some firmware gives link speeds in Mbit/s and some in kbit/s. No Wi-Fi link is as fast as 50,000 Mbit/s or slower than 1000 kbit/s, so one clear value tells the unit. */
    private fun linkUnit(rows: List<Obj>): (Double?) -> Int? {
        val seen = rows.flatMap { listOfNotNull(it.num("txrate", "txRate"), it.num("rxrate", "rxRate")) }.filter { it > 0 }
        val div = when { seen.any { it >= 50000 } -> 1000; seen.any { it < 1000 } -> 1; else -> return { null } }
        return { v -> v?.takeIf { it > 0 }?.let { (it / div).toInt() } }
    }

    // ---- Blocking

    private class Access(val on: Boolean, val white: Boolean, val rows: List<Any?>, val max: Long?) {
        @Suppress("UNCHECKED_CAST") fun macAt(i: Int) = mac((rows[i] as? Obj)?.s("mac"))?.takeIf { it != "00:00:00:00:00:00" }
        val macs get() = rows.indices.mapNotNull(::macAt)
        fun has(m: String) = m in macs
    }

    private fun readAccess(): Access {
        val on = read(AC_ON).obj.b("enable"); val mode = read(AC_MODE).obj.s("access_mode")?.lowercase()
        if (on == null || mode != "black" && mode != "white") throw RouterException("The router didn't say how its blocked list is set")
        val list = read(AC_LIST, "load")
        return Access(on, mode == "white", list.rows, list.others?.l("max_rules"))
    }
    private fun access(): Access? = if (AC_ON in missing) null else try { readAccess() } catch (e: RouterException) {
        if (session == null) throw e
        if (e.code == RouterException.Code.OTHER && AC_LIST !in works) missing += AC_ON
        null
    }

    /** The router keeps this list even while blocking is off; Device.blocked says whether a device is really cut off now. */
    override fun blocked(): List<Blocked> {
        val a = readAccess()
        return a.rows.indices.mapNotNull { i -> a.macAt(i)?.let { m -> @Suppress("UNCHECKED_CAST") Blocked(m, (a.rows[i] as Obj).s("name").orNull()?.takeIf { mac(it) != m }) } }
    }

    override fun block(mac: String, name: String?) {
        val m = mac(mac) ?: throw RouterException("That is not a valid device address"); val a = readAccess()
        if (a.white) throw RouterException("This router is set to let in only the devices on its allowed list, so the app can't block one device. Nothing was changed. On the router's own page, open Access Control and choose the blocked list (blacklist) first.")
        val others = a.macs.filter { it != m }
        if (!a.on) {
            // Switching it on would also cut off whoever is left on the old list.
            if (others.isNotEmpty()) throw RouterException("Blocking is switched off on this router, but its old blocked list still holds ${others.size} other ${if (others.size == 1) "device" else "devices"}. Switching it on would cut off those too, so nothing was changed. Unblock them first, then try again.")
            write(AC_ON, "write", "enable" to "on")
        }
        if (!a.has(m)) {
            if (a.max != null && a.rows.size >= a.max) throw RouterException("The router's blocked list is full (${a.max} devices). Unblock one first.")
            val dashed = m.replace(':', '-')
            write(AC_LIST, "insert", "new" to ascii(Json.str(mapOf("name" to (name.orNull() ?: dashed).take(64), "mac" to dashed))), "index" to "0")
        }
        val now = readAccess()
        if (!now.on || now.white || !now.has(m)) throw notApplied("The router accepted the request but didn't block the device")
    }

    override fun unblock(mac: String) {
        val m = mac(mac) ?: throw RouterException("That is not a valid device address"); val a = readAccess()
        val at = a.rows.indices.filter { a.macAt(it) == m }
        if (at.isEmpty()) return
        if (at.size > 1) throw RouterException("This device is on the router's blocked list twice. Remove it on the router's own page.")
        @Suppress("UNCHECKED_CAST") write(AC_LIST, "remove", "key" to ((a.rows[at[0]] as Obj).s("mac") ?: m), "index" to at[0].toString())
        val now = readAccess()
        if (now.has(m)) throw notApplied("The router accepted the request but kept the device blocked")
        // The router removes by position, so check that no other device was removed.
        if (now.macs.toSet() != a.macs.filter { it != m }.toSet()) throw RouterException("The device was unblocked, but the blocked list also changed in another way. Check the list.")
    }

    private fun notApplied(m: String) = RouterException(m, RouterException.Code.NOT_APPLIED)

    // ---- Wi-Fi

    /** One network's settings. Its fields come with the network's name in front (wireless_2g_ssid) or without (ssid). */
    private class Net(val form: String, val own: Obj, val status: Obj) {
        val guest = form.startsWith("guest_")
        val band = when (form.substringAfter('_').first()) { '2' -> "2.4"; '5' -> "5"; else -> "6" }
        fun v(k: String): String? = own.s("${form}_$k") ?: own.s(k) ?: status.s("${form}_$k")
        fun on(k: String): Boolean? = v(k)?.let { mapOf(k to it).b(k) }
    }

    /** Only networks that the status page names are asked for. */
    private fun wifiForms(only: String? = null): List<Net> {
        val st = status()
        return FORMS.filter { (only == null || it == only) && st["${it}_enable"] != null }.map { Net(it, maybe("wireless?form=$it")?.obj ?: emptyMap(), st) }
    }
    private fun one(id: String) = wifiForms(id).firstOrNull() ?: throw RouterException("The router doesn't have that Wi-Fi network", RouterException.Code.UNSUPPORTED)

    override fun networks(): List<WifiNet> = wifiForms().map { n ->
        WifiNet(n.form, n.v("ssid") ?: "", n.band, n.on("enable") == true, n.guest, n.on("hidden"), security(n), n.form.takeIf { !n.guest }, null, null, n.v("psk_key").orNull())
    }

    private fun security(n: Net) = when (n.v("encryption")) {
        "none" -> "open"; "wep" -> "wep"
        "psk" -> when (n.v("psk_version")) { "rsn" -> "wpa2"; "wpa" -> "wpa"; else -> null }
        else -> null
    }

    /** Classic and RSA_ONLY routers want every field in the address, which is not encrypted. A new Wi-Fi password must not travel like that. */
    private fun passwordStaysPrivate() = session?.kind == Luci.SG

    override fun updateNetwork(id: String, change: WifiChange) {
        if (change.security != null || change.password != null && !passwordStaysPrivate()) no()
        val old = one(id); val want = LinkedHashMap<String, String>()
        change.enabled?.let { want["enable"] = if (it) "on" else "off" }
        change.ssid?.let {
            if (it.toByteArray().size !in 1..32) throw RouterException("A Wi-Fi name must have 1 to 32 characters. Arabic letters count as two.")
            want["ssid"] = it
        }
        change.hidden?.let { want["hidden"] = if (it) "on" else "off" }
        change.password?.let {
            if (it.length !in 8..63) throw RouterException("A Wi-Fi password must have 8 to 63 characters")
            if (security(old) == "open") throw RouterException("This network has no password now. Switch on its security on the router's own page first.")
            want["psk_key"] = it
        }
        save(old, want)
    }

    override fun radios(): List<Radio> = wifiForms().filter { !it.guest }.map { n ->
        val set = n.v("channel"); val width = n.v("htmode"); val auto = set?.equals("auto", true)
        Radio(n.form, n.band, n.on("enable") == true, (if (auto == true) null else set?.toIntOrNull()) ?: n.v("current_channel")?.toIntOrNull()?.takeIf { it > 0 }, auto, number(width), width?.equals("auto", true))
    }

    private fun number(width: String?) = width?.let { Regex("(\\d+)$").find(it)?.value?.toIntOrNull() }

    override fun updateRadio(id: String, change: RadioChange) {
        val old = one(id); val want = LinkedHashMap<String, String>()
        if (old.guest) no()
        change.channel?.let {
            if (old.v("channel") == null) no()
            if (it != 0 && it !in when (old.band) { "2.4" -> 1..14; "5" -> 36..177; else -> 1..233 }) throw RouterException("Channel $it doesn't exist on ${old.band} GHz")
            want["channel"] = if (it == 0) "auto" else it.toString()
        }
        change.widthMhz?.let {
            val now = old.v("htmode") ?: no()
            // Keep the router's own way to write it, such as 80 or HE80.
            want["htmode"] = if (it == 0) "auto" else if (now.equals("auto", true)) it.toString() else now.trimEnd { c -> c.isDigit() } + it
        }
        save(old, want)
    }

    private fun save(old: Net, want: Map<String, String>) {
        if (want.isEmpty()) return
        // The source sends a lone on/off without the prefix, and everything else with it.
        val fields = if (want.keys == setOf("enable")) want.toList() else want.map { "${old.form}_${it.key}" to it.value }
        var lost: RouterException? = null
        try { write("wireless?form=${old.form}", "write", *fields.toTypedArray()) } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e; lost = e } // Wi-Fi may restart before the answer comes
        var now: Net? = null
        for (i in 1..3) {
            Thread.sleep(settleMs)
            now = try { one(old.form) } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e; null } ?: continue
            if (want.all { (k, v) -> now.v(k) == v || k in FLAGS && now.on(k) == (v == "on") }) {
                val moved = listOf("ssid", "psk_key", "encryption", "enable").filter { it !in want && now.v(it) != old.v(it) }
                if (moved.isNotEmpty()) throw RouterException("The change was made, but the router also changed other settings of this network. Check its name, password and security.")
                return
            }
        }
        if (now == null) throw RouterException("The change was sent, but the phone lost the router, so the app can't tell whether it worked. Join the Wi-Fi again and look.", RouterException.Code.NETWORK)
        throw lost ?: notApplied("The router accepted the change but didn't apply it")
    }

    override fun reboot() {
        val s = session ?: throw gone()
        val r = try { send(s, "system?form=reboot", listOf("operation" to "write"), false) } catch (e: java.net.ConnectException) { net { throw e } } catch (e: IOException) { return } // it can go down before it answers
        if (r.code == 403 || r.code == 401) { session = null; throw gone() }
        val outer = try { Json.obj(r.text) } catch (e: JsonException) { return }
        val a = if (s.kind == Luci.RSA_ONLY) outer else open(s, outer) ?: outer
        if (expired(outer) || expired(a)) { session = null; throw gone() }
        if (a.b("success") == false) throw RouterException("The router refused to restart")
    }

    private companion object {
        const val PIECE = 53
        const val AC_ON = "access_control?form=enable"
        const val AC_MODE = "access_control?form=mode"
        const val AC_LIST = "access_control?form=black_list"
        val FLAGS = setOf("enable", "hidden")
        val FORMS = listOf("wireless_2g", "wireless_5g", "wireless_5g_2", "wireless_6g", "guest_2g", "guest_5g", "guest_5g_2", "guest_6g")
        /** Same text with only plain characters, as the router's page writes it. */
        fun ascii(json: String) = buildString { for (c in json) if (c.code < 127) append(c) else append(String.format("\\u%04x", c.code)) }
    }
}
