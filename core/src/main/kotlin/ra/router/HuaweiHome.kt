package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.IOException
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.experimental.xor

/**
 * The newer Huawei sign-in, used by both families. It looks like SCRAM, but the router's own page swaps
 * key and message in three of the HMACs, so a textbook SCRAM is refused.
 */
internal object HuaweiScram {
    class Proof(val client: String, val server: String)

    fun proof(password: String, saltHex: String, iterations: Int, firstNonce: String, serverNonce: String): Proof {
        if (iterations !in 1..200_000 || saltHex.length % 2 != 0) throw RouterException("The router asked for a sign-in that the app doesn't know", RouterException.Code.UNSUPPORTED)
        val auth = "$firstNonce,$serverNonce,$serverNonce".toByteArray()
        val salted = pbkdf2(password.toByteArray(), Crypto.unhex(saltHex), iterations)
        val clientKey = Crypto.hmacSha256("Client Key".toByteArray(), salted)
        val signature = Crypto.hmacSha256(auth, Crypto.hash("SHA-256", clientKey))
        val serverKey = Crypto.hmacSha256("Server Key".toByteArray(), salted)
        return Proof(Crypto.hex(ByteArray(32) { clientKey[it] xor signature[it] }), Crypto.hex(Crypto.hmacSha256(auth, serverKey)))
    }

    fun nonce(): String = Crypto.hex(ByteArray(32).also { Crypto.random.nextBytes(it) })

    /** One block is enough, because the key is as long as one SHA-256. */
    private fun pbkdf2(password: ByteArray, salt: ByteArray, iterations: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(if (password.isEmpty()) ByteArray(1) else password, "HmacSHA256")) }
        var u = mac.doFinal(salt + byteArrayOf(0, 0, 0, 1))
        val out = u.copyOf()
        repeat(iterations - 1) { u = mac.doFinal(u); for (i in out.indices) out[i] = out[i] xor u[i] }
        return out
    }
}

/** Huawei routers for home internet lines, which answer in JSON under /api/system and /api/ntwk. */
object HuaweiHomeFamily : Family {
    override val id = "huawei-home"
    override val label = "Huawei home router (HG and DG series)"
    override val defaultUser = "admin"
    override val reported = listOf("HG659", "HG633", "HG630 V2")
    override val source = "github.com/axatol/go-huawei-hg659 (Apache-2.0); github.com/jixunmoe/talktalk-reboot-go (BSD, HG633); PyPI huawei-hg659 (MIT); " +
        "npm home-router-mcp (MIT, newer sign-in, experimental there); gist.github.com/vijirams (HG633 line speed); github.com/Khaymah/internet-monitor PR 17 (HG630 V2, facts only)"
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_SIGNAL, Cap.WIFI, Cap.REBOOT)

    override fun detect(http: Http): Match? = try {
        val page = HuaweiHome.PAGES.firstNotNullOfOrNull { p -> http.get(p).takeIf { HuaweiHome.csrf(it.text) != null } }
        if (page == null) null else {
            val d = HuaweiHome.json(http.get("/api/system/deviceinfo", follow = false)) as? Map<*, *>
            @Suppress("UNCHECKED_CAST") val model = (d as Obj?)?.let(HuaweiHome::model)
            if (d != null && (d.containsKey("DeviceName") || d.containsKey("ManufacturerOUI") || d.containsKey("EmuiVersion") || d.containsKey("SoftwareVersion")))
                Match(95, "The router's page and its information page are the ones Huawei home routers have", model)
            else Match(75, "The router's sign-in page is built like the one on Huawei home routers")
        }
    } catch (e: IOException) { null }

    override fun create(http: Http): RouterAdapter = HuaweiHome(http)
}

/**
 * Blocking, Wi-Fi changes and the channel are left out, because no public source gives both the address and
 * the fields. The router counts traffic per port and per Wi-Fi network only, never per device.
 */
class HuaweiHome(private val http: Http) : RouterAdapter {
    override val family: Family = HuaweiHomeFamily
    override var caps: Set<Cap> = emptySet(); private set

    private class Csrf(val param: String, val token: String) { fun obj() = mapOf("csrf_param" to param, "csrf_token" to token) }
    private var pair: Csrf? = null
    private var details: Pair<String, String>? = null
    private var newer = false
    /** Pages that this model doesn't have. Without this list, each of them would look like an ended session. */
    private val missing = HashSet<String>()

    @Synchronized override fun login(user: String, password: String) {
        details = null; missing.clear()
        signIn(user.ifBlank { family.defaultUser }, password)
        details = user.ifBlank { family.defaultUser } to password
        caps = probe()
    }

    private fun signIn(user: String, password: String) = net {
        http.cookies.clear(); pair = null
        val page = PAGES.firstNotNullOfOrNull { p -> csrf(http.get(p).text) } ?: throw RouterException("This doesn't look like the page of a Huawei home router", RouterException.Code.UNSUPPORTED)
        pair = Csrf(page.first, page.second)
        // Only the newer firmware has this field, and both kinds show it before sign-in, so the app never has to try one sign-in and then the other.
        newer = (json(http.get("/api/system/deviceinfo", follow = false)) as? Map<*, *>)?.containsKey("EmuiVersion") == true
        if (newer) signInNewer(user, password) else signInClassic(user, password)
    }

    private fun signInClassic(user: String, password: String) {
        val c = pair!!
        val r = post("/api/system/user_login", mapOf("UserName" to user, "Password" to passwordHash(user, password, c.param, c.token)), repeatOnToken = false)
        val category = r.s("errorCategory")
        if (category != "ok") refused(category)
    }

    private fun signInNewer(user: String, password: String) {
        val first = HuaweiScram.nonce()
        // This step holds no password, so it may be repeated when the router only wants a newer page token.
        val a = post("/api/system/user_login_nonce", mapOf("username" to user, "firstnonce" to first))
        if (failed(a)) refused(a.s("errorCategory"), a.l("count"))
        val nonce = a.s("servernonce"); val salt = a.s("salt"); val n = a.l("iterations")
        if (nonce == null || salt == null || n == null) throw RouterException("This Huawei router asks for a sign-in that the app doesn't know", RouterException.Code.UNSUPPORTED)
        val b = post("/api/system/user_login_proof", mapOf("clientproof" to HuaweiScram.proof(password, salt, n.toInt(), first, nonce).client, "finalnonce" to nonce), repeatOnToken = false)
        if (failed(b)) refused(b.s("errorCategory"), b.l("count"))
    }

    /** The sources don't list the router's own reasons, so only clear words in them change the message. */
    private fun refused(reason: String?, left: Long? = null): Nothing {
        val r = reason ?: ""
        fun has(vararg w: String) = w.any { r.contains(it, true) }
        throw when {
            has("csrf") -> RouterException("The router's page had expired before the sign-in was complete. Try again.", RouterException.Code.OTHER)
            has("lock", "three", "wait", "_time") || left == 0L -> RouterException("The router has locked sign-in for now after too many wrong tries. Wait a few minutes, then try again.", RouterException.Code.LOCKED)
            has("duplicate", "already", "busy") -> RouterException("Someone else is signed in to the router. Sign out there, then try again.", RouterException.Code.BUSY)
            else -> RouterException("The router didn't accept the user name or password." + (left?.let { " It allows $it more tries." } ?: " It locks after a few wrong tries, so check the password first."), RouterException.Code.WRONG_PASSWORD)
        }
    }

    private fun probe(): Set<Cap> = buildSet {
        fun has(path: String, ok: (Any?) -> Boolean): Any? {
            val v = try { fetch(path) } catch (e: IOException) { null }
            if (v == null || !ok(v)) { missing += path; return null }
            return v
        }
        if (has(INFO) { it is Map<*, *> } != null) add(Cap.INFO)
        has(HOSTS) { it is List<*> }?.let { list ->
            add(Cap.DEVICES); add(Cap.OFFLINE_DEVICES)
            if (rows(list).any { (it.l("rssi") ?: 0) < 0 }) add(Cap.DEVICE_SIGNAL)
        }
        if (has(if (newer) WAN_NEWER else WAN) { it is Map<*, *> } != null) add(Cap.WAN)
        if (!newer) {
            has(DSL) { it is Map<*, *> }
            if (has(WIFI) { it is List<*> } != null) add(Cap.WIFI)
            add(Cap.REBOOT)
        }
    }

    @Synchronized override fun logout() {
        val live = details != null
        details = null
        if (live) try { post("/api/system/user_logout", null) } catch (e: Exception) { /* the session ends by itself */ }
        http.cookies.clear(); pair = null
    }

    override fun info(): RouterInfo {
        val d = page(INFO)
        return RouterInfo("Huawei", model(d), clean(d.s("SoftwareVersion")), clean(d.s("HardwareVersion")), d.l("UpTime")?.takeIf { it > 0 })
    }

    override fun wan(): WanInfo {
        val d = page(if (newer) WAN_NEWER else WAN)
        val status = clean(d.s("ConnectionStatus")) ?: clean(d.s("Status"))
        val dsl = if (newer || DSL in missing) null else try { page(DSL) } catch (e: RouterException) { null }
        val ethernet = d.s("WANAccessType").equals("Ethernet", true)
        fun line(dslKey: String, key: String): Long? =
            dsl?.l(dslKey)?.takeIf { it > 0 } ?: if (ethernet) d.l(key)?.takeIf { it > 0 }?.let { it * 1000 } else null // an Ethernet port gives megabits, a phone line gives kilobits
        return WanInfo(
            connected = status?.equals("Connected", true), type = clean(d.s("WANAccessType")), ip = clean(d.s("ExternalIPAddress")), uptimeSec = d.l("Uptime")?.takeIf { it > 0 },
            dns = (d.s("DNSServers") ?: "").split(',', ';', ' ').mapNotNull { clean(it) },
            lineDownKbps = line("DownCurrRate", "DownMaxBitRate"), lineUpKbps = line("UpCurrRate", "UpMaxBitRate"),
            lastError = clean(d.s("ErrReason"))?.takeIf { !it.equals("Success", true) }
        )
    }

    override fun devices(): List<Device> = rows(read(HOSTS)).filterNot { it.b("HiLinkDevice") == true && it.s("VendorClassID") == "router" }
        .mapNotNull { h -> try { device(h) } catch (e: RuntimeException) { null } }
        .groupBy { it.mac }.map { (_, same) -> same.firstOrNull { it.online } ?: same.first() }

    private fun device(h: Obj): Device? {
        val mac = mac(h.s("MACAddress")) ?: return null
        val port = h.s("InterfaceType") ?: h.s("Layer2Interface") ?: ""
        val wired = when { port.startsWith("LAN", true) || port.startsWith("Eth", true) -> true; port.startsWith("SSID", true) || bandOf(port) != null || h.s("domain")?.contains("WLANConfiguration") == true -> false; else -> null }
        return Device(
            mac = mac, name = clean(h.s("ActualName")) ?: clean(h.s("HostName")?.removeSuffix("_Wireless")?.removeSuffix("_Ethernet")), // the router adds these endings itself
            ip = clean(h.s("IPAddress")), online = h.b("Active") == true, wired = wired, band = if (wired == false) bandOf(h.s("InterfaceType")) else null,
            signalDbm = h.l("rssi")?.toInt()?.takeIf { it < 0 }
        )
    }

    /** Read only. */
    override fun networks(): List<WifiNet> = if (newer) no() else rows(read(WIFI)).mapIndexedNotNull { i, n ->
        val f = n.d("WifiFrequency")
        n.s("WifiSsid")?.let { WifiNet(id = "$i", ssid = it, band = if (f == null) null else if (f >= 5 && f < 6) "5" else if (f >= 2 && f < 3) "2.4" else null, enabled = n.b("WifiEnable") == true) }
    }

    @Synchronized override fun reboot() {
        if (newer) no()
        read(HOSTS) // makes sure that the session is alive
        net { csrf(http.get("/html/advance.html").text)?.let { pair = Csrf(it.first, it.second) } } // the router wants the newest page token
        val r = try { post("/api/service/reboot.cgi", null) } catch (e: IOException) { null } // it may restart before it answers
        if (r != null && r.l("errcode") != 0L) throw RouterException("The router refused to restart", RouterException.Code.NOT_APPLIED)
        http.cookies.clear()
    }

    // --- requests

    private fun page(path: String): Obj { @Suppress("UNCHECKED_CAST") return read(path) as Obj }

    @Synchronized private fun read(path: String): Any = net {
        val (user, password) = details ?: throw RouterException("Sign in to the router first", RouterException.Code.SESSION)
        if (path in missing) no()
        fetch(path) ?: run {
            // The session has ended. If this one sign-in fails, the app must not try the same password again later.
            details = null
            try { signIn(user, password) } catch (e: RouterException) { if (e.code == RouterException.Code.NETWORK) details = user to password; throw e }
            details = user to password
            fetch(path) ?: throw RouterException("The router keeps ending the app's session. Someone else may be signed in to it.", RouterException.Code.SESSION)
        }
    }

    /** Null when the router doesn't answer this page, which is also how it shows that the session has ended. */
    private fun fetch(path: String): Any? {
        val v = json(http.get(path, follow = false)) ?: return null
        if (path == HOSTS) return v as? List<*>
        if (v is Map<*, *>) {
            @Suppress("UNCHECKED_CAST") keepPair(v as Obj)
            if (newer && (path == INFO && v.s("EmuiVersion") == "-" || path == WAN_NEWER && v.s("ExternalIPAddress") == "-")) return null
        }
        return v
    }

    private fun post(path: String, data: Obj?, repeatOnToken: Boolean = true): Obj {
        val body = LinkedHashMap<String, Any?>(); pair?.let { body["csrf"] = it.obj() }; if (data != null) body["data"] = data
        val r = http.post(path, Json.str(body), "application/json;charset=UTF-8", mapOf("X-Requested-With" to "XMLHttpRequest"))
        @Suppress("UNCHECKED_CAST") val v = json(r) as? Obj ?: if (r.code == 200 && data == null) emptyMap() else throw RouterException("The router gave an answer that the app doesn't understand", RouterException.Code.OTHER)
        val fresh = keepPair(v)
        return if (repeatOnToken && fresh && v.s("errorCategory")?.contains("csrf_err") == true) post(path, data, false) else v
    }

    private fun keepPair(v: Obj): Boolean {
        val p = v.s("csrf_param"); val t = v.s("csrf_token")
        if (p.isNullOrEmpty() || t.isNullOrEmpty()) return false
        pair = Csrf(p, t); return true
    }

    private fun <T> net(f: () -> T): T = try { f() } catch (e: IOException) { throw RouterException("The router didn't answer. Check that the phone is on its Wi-Fi.", RouterException.Code.NETWORK, e) }

    companion object {
        internal val PAGES = listOf("/html/index.html", "/")
        private const val INFO = "/api/system/deviceinfo"
        private const val HOSTS = "/api/system/HostInfo"
        private const val WAN = "/api/system/diagnose_internet"
        private const val WAN_NEWER = "/api/ntwk/wandetect"
        private const val DSL = "/api/ntwk/dslinfo"
        private const val WIFI = "/api/system/wizard_wifi"

        internal fun passwordHash(user: String, password: String, param: String, token: String): String =
            Crypto.sha256Hex(user + Crypto.b64(Crypto.sha256Hex(password).toByteArray()) + param + token)

        internal fun csrf(html: String): Pair<String, String>? {
            fun meta(name: String): String? = Regex("<meta\\b[^>]*>", RegexOption.IGNORE_CASE).findAll(html).map { it.value }
                .firstOrNull { Regex("name\\s*=\\s*[\"']$name[\"']", RegexOption.IGNORE_CASE).containsMatchIn(it) }
                ?.let { Regex("content\\s*=\\s*[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE).find(it)?.groupValues?.get(1) }
            return (meta("csrf_param") ?: return null) to (meta("csrf_token") ?: return null)
        }

        /** Replies come inside a script comment after an endless loop, so that no other web page can use them. */
        internal fun json(r: Resp): Any? {
            if (r.code != 200) return null
            var t = r.text.trim().trimStart('\uFEFF')
            if (t.startsWith("while")) t = t.substringAfter("/*", "").substringBeforeLast("*/")
            return try { Json.parse(t) } catch (e: JsonException) { null }
        }

        internal fun model(d: Obj): String? = clean(d.o("custinfo")?.s("CustDeviceName")) ?: clean(d.s("DeviceName")) ?: clean(d.s("FriendlyName"))
        private fun clean(s: String?): String? = s.orNull()?.takeIf { it != "-" }
        private fun failed(r: Obj): Boolean = ((r["err"] ?: r["errcode"])?.toString() ?: "0") != "0"
        @Suppress("UNCHECKED_CAST") private fun rows(v: Any?): List<Obj> = (v as? List<Any?>)?.mapNotNull { it as? Obj } ?: emptyList()
    }
}
