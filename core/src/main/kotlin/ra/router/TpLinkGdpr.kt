package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.IOException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** TP-Link VDSL, 4G/5G and provider routers whose page sends sealed requests to /cgi_gdpr. */
object TpLinkGdprFamily : Family {
    override val id = "tplink-gdpr"
    override val label = "TP-Link VDSL, 4G/5G and provider routers"
    /** Empty: the adapter then uses "admin", or "user" on the newer models, whose page asks only for a password. */
    override val defaultUser = ""
    // Models that the source names and doesn't tie to another of its clients. For most it doesn't say which client was used.
    override val reported = listOf(
        "Archer MR200 (v5, v5.3)", "Archer MR400 V4.3", "Archer MR550 v1", "Archer MR600 v5.0", "TL-MR100 (v2.0, v3.0)", "TL-MR105", "TL-MR110 v3.0", "TL-MR150 v2", "TL-MR6400 (v5, v5.3)", "TL-MR6500v", "TD-W9960 (v1, v1.20)",
        "Archer VR400 v3", "Archer VR600 v3", "Archer VR900v", "Archer VR1200v (v1, v2)", "Archer VR1600v v1", "Archer VR2100v v1", "Archer VR2800 v1",
        "Archer NX200 (v1.0, v2.0)", "Archer NX500 (v1.0, v2.0)", "Archer VX231v v1.0", "Archer VX1800v v1.0", "EX220-G2u v1", "EX511 v2.0", "EX920 v1.0", "HB810 v2.6", "HX510 (v1.0, v2.0)", "M8550 v1", "NE200-Outdoor v1.0", "NE211-Outdoor v1.0",
        "NX510v v1.0", "NX600 v2.0", "VX420-G2h v1.1", "VX800v v1", "XGB834v v1.1"
    )
    override val source = "Protocol facts from tplinkrouterc6u 5.48.0 by Alex Erohin (GPL-3.0-or-later); no code taken"
    override val possible = setOf(
        Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_USAGE, Cap.DEVICE_RATE, Cap.DEVICE_SIGNAL, Cap.WIFI, Cap.WIFI_SWITCH, Cap.GUEST, Cap.REBOOT
    )

    override fun detect(http: Http): Match? {
        val d = try { GdprDoor.look(http) } catch (e: IOException) { null } ?: return null
        return when (d.kind) {
            GdprKind.MR -> Match(80, "TP-Link 4G/VDSL sign-in key", d.model)
            GdprKind.VR -> Match(90, "TP-Link Archer VR page and sign-in key", d.model)
            GdprKind.EX -> Match(85, "TP-Link sign-in key of the newer 4G/5G and provider models", d.model)
            GdprKind.OTHER -> Match(60, "TP-Link sign-in page, but of a kind that the app can't sign in to yet", d.model)
        }
    }

    override fun create(http: Http): RouterAdapter = TpLinkGdpr(http)
}

/** MR and VR take the same text requests but sign in differently. EX takes JSON. OTHER is recognised only. */
internal enum class GdprKind { MR, VR, EX, OTHER }
internal enum class Seal { CBC, GCM, GCM_OAEP }

/** What the router tells everyone before sign-in. */
internal class GdprDoor(val kind: GdprKind, val seal: Seal, val key: RsaPub?, val seq: Long, val model: String?) {
    companion object {
        private val names = Regex("(Archer (?:VR|MR|NX|C)\\d+\\w*|TL-(?:MR|WR)\\d+\\w*|TD-W\\d+\\w*)")
        fun head(http: Http) = mapOf("Referer" to http.base.trimEnd('/') + "/") // without it the router answers 403

        fun look(http: Http): GdprDoor? {
            fun get(path: String) = again { http.get(path, head(http)) }.let { if (it.code == 200) it.text else "" }
            fun parm(path: String) = again { http.send("POST", path, null, "text/plain", head(http), false) }.let { if (it.code == 200) it.text else "" }
            val newer = parm("/cgi/getGDPRParm"); val key = rsa(newer)
            val older = if (key == null) parm("/cgi/getParm") else ""
            if (key == null && !Regex("\\bnn\\b|eccPubKey").containsMatchIn(older)) return null

            val page = get("/"); val model = names.find(page)?.value
            // The router's own script says how it seals its requests.
            val script = get("/js/tpEncrypt.js")
            val seal = when { "encryptOAEP" in script -> Seal.GCM_OAEP; Regex("gcm", RegexOption.IGNORE_CASE).containsMatchIn(script) -> Seal.GCM; else -> Seal.CBC }
            if (key != null) {
                val vr = "Archer VR" in page && ("getGDPRParm" in page || "getGDPRParm" in get("/js/lib.js"))
                return GdprDoor(if (!vr) GdprKind.EX else if (seal == Seal.CBC) GdprKind.VR else GdprKind.OTHER, seal, key, seq(newer)!!, model)
            }
            val k = rsa(older)
            // Archer C50 and TL-WR841N hand out the same key but take another sign-in; the second kind of RSA padding marks them too.
            val c50 = model != null && (model.startsWith("Archer C") || model.startsWith("TL-WR")) || Regex("512\\s*,\\s*1\\s*\\)").containsMatchIn(script)
            return GdprDoor(if (k == null || c50 || seal != Seal.CBC) GdprKind.OTHER else GdprKind.MR, seal, k, seq(older) ?: 0, model)
        }

        private fun field(t: String, n: String) = Regex("var\\s+$n\\s*=\\s*\"([^\"]*)\"").find(t)?.groupValues?.get(1) ?: Regex("\"$n\"\\s*:\\s*\"?([0-9A-Fa-f]+)").find(t)?.groupValues?.get(1)
        private fun seq(t: String) = field(t, "seq")?.toLongOrNull()
        private fun rsa(t: String): RsaPub? = if (ret(t) == 0L && seq(t) != null && field(t, "nn")?.length == 128) RsaPub.of(field(t, "nn"), field(t, "ee")) else null
        fun ret(t: String): Long? = Regex("\\$\\.ret=(\\d+);|\"ret\"\\s*:\\s*\"?(\\d+)").find(t)?.let { (it.groupValues[1] + it.groupValues[2]).toLongOrNull() }
    }
}

class TpLinkGdpr(private val http: Http) : RouterAdapter {
    override val family: Family get() = TpLinkGdprFamily
    override var caps: Set<Cap> = emptySet(); private set
    /** Wait before a change is read back. Wi-Fi needs a moment to restart. */
    var settleMs = 2000L

    private enum class Op(val text: Int, val json: String) { GET(1, "go"), SET(2, "so"), GL(5, "gl"), GS(6, "gs"), DO(7, "op"), CGI(8, "cgi") }
    private class Ended : Exception()

    private inner class Session(val kind: GdprKind, val seal: Seal, val rsa: RsaPub, val seq: Long, var hash: String) {
        val key = Crypto.digits(16); val iv = Crypto.digits(if (seal == Seal.CBC) 16 else 12)
        var token: String? = null

        /** The sealed text, its signature, and with GCM a tag. The first signature also carries the session's key. */
        fun shut(text: String, login: Boolean): Triple<String, String, String?> {
            val b = text.toByteArray(); var tag: String? = null
            val data = if (seal == Seal.CBC) Crypto.b64(Crypto.aesCbc(true, key.toByteArray(), iv.toByteArray(), b)) else gcm(true, b).let { tag = Crypto.b64(it.copyOfRange(it.size - 16, it.size)); Crypto.b64(it.copyOf(it.size - 16)) }
            fun k(s: String) = if (seal == Seal.CBC) s else Crypto.b64(s.toByteArray())
            val sign = (if (login) "key=${k(key)}&iv=${k(iv)}&" else "") + "h=$hash&s=${seq + data.length}"
            return Triple(data, if (seal == Seal.GCM_OAEP) rsa.inPieces(sign, rsa.size - 42, rsa::oaep) else rsa.inPieces(sign, rsa.size, rsa::raw), tag)
        }
        /** Null when the answer isn't sealed with this session's key. */
        fun open(text: String): String? = try {
            val t = text.trim()
            String(if (seal == Seal.CBC) Crypto.aesCbc(false, key.toByteArray(), iv.toByteArray(), Crypto.unb64(t)) else gcm(false, Crypto.unb64(t.dropLast(24)) + Crypto.unb64(t.takeLast(24))), Charsets.UTF_8)
        } catch (e: Exception) { null }
        private fun gcm(enc: Boolean, b: ByteArray): ByteArray = Cipher.getInstance("AES/GCM/NoPadding").run { init(if (enc) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE, SecretKeySpec(key.toByteArray(), "AES"), GCMParameterSpec(128, this@Session.iv.toByteArray())); doFinal(b) }

        fun post(text: String, login: Boolean = false): Resp {
            val (data, sign, tag) = shut(text, login)
            return http.post(if (kind == GdprKind.EX) "/cgi_gdpr?9" else "/cgi_gdpr?_=${System.currentTimeMillis()}", "sign=$sign\r\ndata=$data\r\n" + (tag?.let { "tag=$it\r\n" } ?: ""), "text/plain", GdprDoor.head(http) + (token?.let { mapOf("TokenID" to it) } ?: emptyMap()))
        }
    }

    private var user = ""
    private var password = ""
    private var session: Session? = null
    private val works = HashSet<String>()
    private val missing = HashSet<String>()

    // ---- Sign-in

    override fun login(user: String, password: String) {
        this.user = user.trim(); this.password = password
        works.clear(); missing.clear(); caps = emptySet(); session = null
        signIn()
        caps = look()
    }

    private fun signIn() {
        val door = net { GdprDoor.look(http) } ?: throw RouterException("This router doesn't answer the way the app expects from this TP-Link family", RouterException.Code.UNSUPPORTED)
        if (door.kind == GdprKind.OTHER || door.key == null) throw RouterException("The app recognises this TP-Link router, but can't sign in to this version yet. Your password was not sent.", RouterException.Code.UNSUPPORTED)
        if (password.isEmpty()) throw RouterException("Type the router password first", RouterException.Code.WRONG_PASSWORD)
        http.cookies.clear() // the router refuses a new session next to an old cookie
        val name = user.ifEmpty { if (door.kind == GdprKind.EX) "user" else "admin" }
        val s = Session(door.kind, door.seal, door.key, door.seq, Crypto.md5Hex(name + password))
        fun b64(t: String) = Crypto.b64(t.toByteArray())

        val r = net {
            when (door.kind) {
                GdprKind.MR -> { // the only one that signs in through the address, though sealed
                    val (data, sign) = s.shut("$name\n$password", true)
                    http.send("POST", "/cgi/login?data=${Http.enc(data)}&sign=$sign&Action=1&LoginStatus=0&isMobile=0&_=${System.currentTimeMillis()}", null, "text/plain", GdprDoor.head(http), false)
                }
                GdprKind.VR -> s.post(act(s, Op.CGI, "/cgi/login", ZERO, listOf("UserName" to name, "Passwd" to b64(password))), true)
                else -> s.post(act(s, Op.CGI, "/cgi/login", ZERO, listOf("UserName" to b64(name), "Passwd" to b64(password), "Action" to "1")), true)
            }
        }
        if (r.code >= 500) throw RouterException("The router is busy right now. Wait a minute and try again.", RouterException.Code.BUSY)
        val plain = GdprDoor.ret(r.text) != null
        val answer = if (plain) r.text else s.open(r.text)
        val waits = answer?.let { Regex("currForbidTime\\s*=\\s*\"?(\\d+)").find(it) }?.groupValues?.get(1)?.toLong() ?: 0
        when (answer?.let { GdprDoor.ret(it) }) {
            0L -> {}
            71233L -> {
                val n = Regex("currAuthTimes\\s*=\\s*\"?(\\d+)").find(answer)?.groupValues?.get(1)?.toInt()
                if (waits > 0) throw RouterException("The router has locked sign-in for a while after too many wrong tries. Wait before you try again.", RouterException.Code.LOCKED)
                throw RouterException("The router says that the password${if (s.kind == GdprKind.MR) "" else " or user name"} is wrong.${n?.let { " It has counted $it of 5 wrong tries." } ?: ""}" +
                    if (user.isEmpty() && s.kind == GdprKind.EX) " If the router's own page also asks for a user name, type that too." else "", RouterException.Code.WRONG_PASSWORD)
            }
            else -> throw RouterException("The router didn't accept the sign-in")
        }

        val page = net { again { http.get("/", GdprDoor.head(http)) } }.text
        s.token = Regex("var token\\s*=\\s*\"([^\"]+)\"").find(page)?.groupValues?.get(1) ?: throw RouterException("The router accepted the password but didn't open a session. If its own page is open somewhere, close it and try again.", RouterException.Code.BUSY)
        // VR1200v answers its sign-in unsealed, and from then on signs with the token in place of the password.
        if (s.kind == GdprKind.EX && plain) s.hash = Crypto.md5Hex(name + s.token)
        session = s
    }

    override fun logout() {
        val s = session ?: return
        session = null
        try { s.post(act(s, Op.CGI, "/cgi/logout", ZERO, emptyList())) } catch (e: IOException) { /* the session ends by itself */ }
        http.cookies.clear()
    }

    // ---- Requests

    /** One request. A field without a value is one that we ask for. */
    private fun act(s: Session, op: Op, oid: String, stack: String, fields: List<Pair<String, String?>>): String =
        if (s.kind == GdprKind.EX) Json.str(mapOf("data" to linkedMapOf<String, Any?>("stack" to stack, "pstack" to ZERO).also { m -> fields.forEach { m[it.first] = it.second ?: "" } }, "operation" to op.json, "oid" to oid))
        else "${op.text}\r\n[$oid#$stack#$ZERO]0,${fields.size}\r\n${fields.joinToString("\r\n") { (k, v) -> if (v == null) k else "$k=$v" }}\r\n"

    /** The rows of the answer, each with its place under "stack". Null when the router has nothing to say about [oid]. */
    private fun once(s: Session, op: Op, oid: String, stack: String, fields: List<Pair<String, String?>>, repeat: Boolean): List<Obj>? {
        val text = act(s, op, oid, stack, fields)
        var r = net { if (repeat) again { s.post(text) } else s.post(text) }
        // These routers answer 500 or 406 now and then for no reason.
        for (i in 1..2) if (repeat && (r.code == 500 || r.code == 406)) { Thread.sleep(100); r = net { s.post(text) } }
        if (r.code >= 500) throw RouterException("The router is busy right now. Wait a minute and try again.", RouterException.Code.BUSY)
        val a = if (r.code != 200) null else if (r.text.isBlank()) "" else s.open(r.text)
        if (a == null) { if (oid in works) throw Ended() else throw refused() } // a page or refusal in place of a sealed answer: the session is gone
        val rows = if (s.kind == GdprKind.EX) jsonRows(a) else textRows(a)
        if (rows != null) works += oid
        return rows
    }
    private fun refused() = RouterException("The router didn't accept that request")

    @Suppress("UNCHECKED_CAST")
    private fun jsonRows(a: String): List<Obj>? {
        if (a.isBlank()) return null
        val o = try { Json.obj(a) } catch (e: JsonException) { throw RouterException("The router's answer made no sense to the app") }
        if (o.b("success") == false) throw refused()
        return when (val d = o["data"]) { is List<*> -> d.mapNotNull { it as? Obj }; is Map<*, *> -> listOf(d as Obj); else -> null }
    }

    private fun textRows(a: String): List<Obj>? {
        val rows = ArrayList<LinkedHashMap<String, Any?>>(); var error: String? = null
        for (line in a.split('\n').map { it.trimEnd('\r') }) {
            val m = Regex("\\[([\\d,]+)\\](\\d+)").matchEntire(line)
            if (m != null) rows += linkedMapOf<String, Any?>("stack" to m.groupValues[1])
            else if (line.startsWith("[error]")) error = line.substring(7).trim()
            else if ('=' in line && rows.isNotEmpty()) rows.last()[line.substringBefore('=')] = line.substringAfter('=')
        }
        if (error != null && error != "0") throw refused()
        return if (rows.isEmpty() && error == null) null else rows
    }

    /** Some models fill a table only after its page was opened, so [page] is opened once when a table is missing. */
    private fun read(op: Op, oid: String, vararg fields: String, page: String? = null): List<Obj>? {
        fun go(): List<Obj>? = once(session ?: throw gone(), op, oid, ZERO, fields.map { it to null }, true)
        val a = try { go() } catch (e: Ended) {
            session = null
            signIn() // once, with the details that already worked; if it fails, later reads don't try again
            try { go() } catch (e: Ended) { session = null; throw gone() }
        }
        if (a != null || page == null || session!!.kind != GdprKind.EX || "$oid $page" in missing) return a
        net { again { http.get("/$page", GdprDoor.head(http) + ("TokenID" to session!!.token!!)) } }
        return try { go() } catch (e: Ended) { session = null; throw gone() }.also { if (it == null && oid !in works) missing += "$oid $page" }
    }

    private fun maybe(op: Op, oid: String, vararg fields: String, page: String? = null): List<Obj>? {
        if (oid in missing) return null
        return try { read(op, oid, *fields, page = page).also { if (it == null && oid !in works && page == null) missing += oid } } catch (e: RouterException) {
            if (session == null || e.code == RouterException.Code.NETWORK) throw e
            if (e.code == RouterException.Code.OTHER && oid !in works) missing += oid
            null
        }
    }

    private fun write(op: Op, oid: String, stack: String, vararg fields: Pair<String, String?>) {
        val s = session ?: throw gone()
        // Every change follows a read, so an unsealed answer here means that the session is gone.
        works += oid
        try { once(s, op, oid, stack, fields.toList(), false) } catch (e: Ended) { session = null; throw gone() }
    }

    private fun gone() = RouterException("The router ended the app's session, for example because someone opened the router's own page. Sign in again.", RouterException.Code.SESSION)
    private fun <T> net(f: () -> T): T = try { f() } catch (e: IOException) { throw RouterException("The router didn't answer. Check that the phone is on its Wi-Fi.", RouterException.Code.NETWORK, e) }
    private val ex get() = (session ?: throw gone()).kind == GdprKind.EX

    // ---- Reading

    private fun look(): Set<Cap> {
        val c = linkedSetOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.REBOOT)
        if (!hosts().isNullOrEmpty()) c += Cap.OFFLINE_DEVICES
        if (ex) { if (!maybe(Op.GL, WIFI_CLIENT).isNullOrEmpty()) c += Cap.DEVICE_SIGNAL }
        else maybe(Op.GL, STATS)?.let { rows ->
            if (rows.any { it["totalBytesRx"] != null }) c += Cap.DEVICE_USAGE
            if (rows.any { it["currBytesRx"] != null }) c += Cap.DEVICE_RATE
        }
        val n = networks()
        if (n.isNotEmpty()) { c += Cap.WIFI; c += Cap.WIFI_SWITCH }
        if (n.any { it.guest }) c += Cap.GUEST
        return c
    }

    override fun info(): RouterInfo {
        val e = ex
        val d = maybe(Op.GET, if (e) "DEV2_DEV_INFO" else "IGD_DEV_INFO", "hardwareVersion", "modelName", "softwareVersion")?.firstOrNull() ?: emptyMap()
        val cpu = maybe(Op.GET, if (e) "DEV2_PROC_STATUS" else "DAILY_PROC_STAT", "CPUUsage", page = STATUS)?.firstOrNull()?.s("CPUUsage")?.substringBefore(',')?.trim()?.toIntOrNull() // one value per core
        val m = maybe(Op.GET, if (e) "DEV2_MEM_STATUS" else "DAILY_MEM_STAT", "total", "free", page = STATUS)?.firstOrNull()
        val total = m?.l("total"); val free = m?.l("free")
        return RouterInfo("TP-Link", d.s("modelName").orNull(), d.s("softwareVersion").orNull(), d.s("hardwareVersion").orNull(), null, cpu?.takeIf { it in 0..100 }, if (total != null && free != null && total > 0) ((total - free) * 100 / total).toInt() else null)
    }

    override fun wan(): WanInfo {
        fun type(name: String?) = name.orNull()?.substringBefore('_')
        fun dns(s: String?) = (s ?: "").split(',').mapNotNull { it.orNull() }
        if (ex) {
            val rows = maybe(Op.GL, "DEV2_ADT_WAN", "enable", "connIPv4Address", "name", "connIPv4DnsServer", "serviceType", "connStatusV4", "X_TP_Uptime", page = MAP)?.filter { it.b("enable") != false } ?: emptyList()
            fun net(r: Obj) = "Internet" in (r.s("serviceType") ?: "")
            fun up(r: Obj) = r.s("connStatusV4") == "Connected"
            // TV and phone lines stand in the same table.
            val w = rows.firstOrNull { net(it) && up(it) } ?: rows.firstOrNull(::net) ?: rows.firstOrNull { up(it) && "IPTV" !in (it.s("serviceType") ?: "") } ?: rows.lastOrNull() ?: return WanInfo(null)
            return WanInfo(w.s("connStatusV4").orNull()?.let { it == "Connected" }, type(w.s("name")), w.s("connIPv4Address").orNull(), w.l("X_TP_Uptime")?.takeIf { it > 0 }, dns(w.s("connIPv4DnsServer")))
        }
        val rows = maybe(Op.GS, "WAN_IP_CONN", "enable", "externalIPAddress", "name", "connectionStatus", "DNSServers")?.filter { it.b("enable") != false } ?: emptyList()
        fun up(r: Obj) = r.s("connectionStatus").equals("Connected", true)
        val w = rows.firstOrNull(::up) ?: rows.firstOrNull { it.s("externalIPAddress").orNull() != null } ?: rows.firstOrNull()
        val line = maybe(Op.GL, "WAN_DSL_INTF_CFG", "status", "upstreamCurrRate", "downstreamCurrRate")?.firstOrNull { it.s("status") == "Up" }
        return WanInfo(w?.s("connectionStatus").orNull()?.let { it.equals("Connected", true) }, type(w?.s("name")), w?.s("externalIPAddress").orNull(), null, dns(w?.s("DNSServers")),
            lineDownKbps = line?.l("downstreamCurrRate")?.takeIf { it > 0 }, lineUpKbps = line?.l("upstreamCurrRate")?.takeIf { it > 0 })
    }

    /** Once this table has worked, a failure is told: an empty list would look as if every device had left. */
    private fun hosts(): List<Obj>? {
        val oid = if (ex) "DEV2_HOST_ENTRY" else "LAN_HOST_ENTRY"
        val f = if (ex) arrayOf("active", "X_TP_LanConnType", "physAddress", "IPAddress", "hostName") else arrayOf("IPAddress", "MACAddress", "hostName", "X_TP_ConnType", "active")
        return if (oid in works) read(Op.GL, oid, *f, page = MAP) else maybe(Op.GL, oid, *f, page = MAP)
    }

    override fun devices(): List<Device> {
        val all = LinkedHashMap<String, Device>(); val e = ex
        for (h in hosts() ?: emptyList()) {
            val m = mac(h.s(if (e) "physAddress" else "MACAddress")) ?: continue; val t = h.l(if (e) "X_TP_LanConnType" else "X_TP_ConnType")?.toInt()
            // 7 is unknown to the source; 10 is one connection over several bands.
            val band = when (t) { 1, 2, 8 -> "2.4"; 3, 4, 9 -> "5"; 5, 6 -> "6"; else -> null }
            val d = Device(m, h.s("hostName").orNull(), h.s("IPAddress").orNull(), h.b("active") != false, when (t) { 0 -> true; in 1..6, 8, 9, 10 -> false; else -> null }, band)
            if (all[m]?.online != true) all[m] = d // a device can stand there twice, once for an old address
        }
        if (e) fillEx(all) else fillText(all)
        return all.values.toList()
    }

    private fun fillText(all: MutableMap<String, Device>) {
        // Wi-Fi devices that the table above forgot. The band in this list was seen to be wrong, so it stays open.
        for (a in maybe(Op.GS, "LAN_WLAN_ASSOC_DEV", "associatedDeviceMACAddress") ?: emptyList()) mac(a.s("associatedDeviceMACAddress"))?.let { m -> if (all[m]?.online != true) all[m] = (all[m] ?: Device(m)).copy(online = true, wired = false) }
        for (s in maybe(Op.GL, STATS) ?: emptyList()) {
            val m = mac(s.s("macAddress")) ?: continue; val d = all[m] ?: continue
            fun kbps(k: String) = s.l(k)?.let { it * 8 / 1000 }
            // Here Rx is what the device received.
            all[m] = d.copy(rxBytes = s.l("totalBytesRx"), txBytes = s.l("totalBytesTx"), downKbps = kbps("currBytesRx"), upKbps = kbps("currBytesTx"))
        }
    }

    private fun fillEx(all: MutableMap<String, Device>) {
        fun rows(oid: String) = (maybe(Op.GL, oid) ?: emptyList()).filter { it.b("active") != false }.mapNotNull { r -> mac(r.s("MACAddress"))?.let { it to r } }
        val air = rows("DEV2_WIFI_APDEV_ASSOCDEV"); val cable = rows("DEV2_WIFI_APDEV_ETHASSOCDEV")
        if (all.isEmpty()) { // some mesh models list their devices only here
            for ((m, r) in air) {
                val place = (r.s("stack") ?: "").split(',') // second number: radio; third: network, of which only the first is known to be the home one
                all[m] = Device(m, r.s("X_TP_HostName").orNull(), r.s("X_TP_IPAddress").orNull(), true, false, if (place.getOrNull(2) == "1") when (place[1]) { "1" -> "2.4"; "2" -> "5"; "3" -> "6"; else -> null } else null)
            }
            for ((m, r) in cable) all[m] = Device(m, r.s("X_TP_HostName").orNull(), r.s("IPAddress").orNull(), true, true)
        }
        for ((m, r) in rows(WIFI_CLIENT)) all[m]?.let { d -> all[m] = d.copy(signalDbm = r.l("signalStrength")?.toInt()?.takeIf { it < 0 }) }
        for ((m, r) in air) all[m]?.let { d -> r.l("lastDataDownlinkRate")?.takeIf { it > 0 }?.let { all[m] = d.copy(linkMbps = maxOf((it / 1000).toInt(), d.linkMbps ?: 0)) } }
        for ((m, r) in cable) all[m]?.let { d -> all[m] = d.copy(connectedSec = since(r.s("associationTime"))) }
    }

    private fun since(iso: String?): Long? = try { iso?.let { java.time.Duration.between(java.time.OffsetDateTime.parse(it.trim()), java.time.OffsetDateTime.now()).seconds.takeIf { s -> s >= 0 } } } catch (e: java.time.DateTimeException) { null }

    // ---- Wi-Fi: on and off only, because the source shows no other change

    /** [oid], [stack] and [field] say what to write; the network's id is made of them. */
    private class Net(val info: WifiNet, val oid: String, val stack: String, val field: String, val row: Obj)

    private fun nets(): List<Net> {
        val out = ArrayList<Net>()
        fun add(row: Obj, guest: Boolean, oid: String, stack: String, field: String, key: String, band: String?, ssid: String?, hidden: Boolean? = null, security: String? = null, password: String? = null) {
            val on = row.b(key) ?: return
            out += Net(WifiNet((if (guest) "guest " else "home ") + stack, ssid ?: "", band, on, guest, hidden, security, null, null, null, password), oid, stack, field, row)
        }
        if (ex) {
            for (r in maybe(Op.GL, "DEV2_ADT_WIFI_COMMON", page = MAP) ?: emptyList()) {
                val at = r.s("stack") ?: continue; val band = bandOf(r.s("band")) ?: when (at.substringBefore(',')) { "1" -> "2.4"; "2" -> "5"; "3" -> "6"; else -> null }
                add(r, false, "DEV2_ADT_WIFI_COMMON", at, "primaryEnable", "primaryEnable", band, r.s("primarySSID"), r.b("primarySSIDAdvertise")?.not(), mode(r.s("primaryModeEnabled")), r.s("primaryPSK").orNull())
                add(r, true, "DEV2_ADT_WIFI_COMMON", at, "guestEnable", "guestEnable", band, null)
            }
            return out
        }
        for (r in maybe(Op.GL, "LAN_WLAN") ?: emptyList()) r.s("stack")?.let { add(r, false, "LAN_WLAN", it, "enable", "enable", bandOf(r.s("X_TP_Band")), r.s("SSID")) }
        for (r in maybe(Op.GL, "LAN_WLAN_GUESTNET") ?: emptyList()) {
            val at = r.s("stack")?.split(',') ?: continue // read in one table, changed in another
            if (at.size == 6) add(r, true, "LAN_WLAN_MSSIDENTRY", "${at[0]},${at[1]},1,0,0,0", "enable", "enable", when (at[1]) { "1" -> "2.4"; "2" -> "5"; else -> null }, r.s("SSID"))
        }
        return out
    }

    private fun mode(m: String?): String? = m.orNull()?.uppercase()?.let { val w3 = "WPA3" in it; val w2 = "WPA2" in it; val w1 = Regex("WPA(-|$)").containsMatchIn(it); when { w3 && (w2 || "TRANSITION" in it) -> "wpa2+wpa3"; w3 -> "wpa3"; w2 && !w1 -> "wpa2"; w1 && !w2 -> "wpa"; it == "NONE" -> "open"; else -> null } }

    override fun networks(): List<WifiNet> = nets().map { it.info }

    override fun radios(): List<Radio> = nets().filter { !it.info.guest && it.info.band != null && it.row["channel"] != null }.map { n ->
        val auto = n.row.b("autoChannel"); val now = n.row.s("currentBandwidth")?.let { Regex("\\d+").find(it)?.value?.toIntOrNull() }
        Radio(n.info.id, n.info.band!!, n.info.enabled, n.row.l("channel")?.toInt()?.takeIf { it > 0 }, auto, now, n.row.s("bandwidth").orNull()?.equals("Auto", true))
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        if (change.ssid != null || change.password != null || change.hidden != null || change.security != null) no()
        val on = change.enabled ?: return
        val old = nets().firstOrNull { it.info.id == id } ?: throw RouterException("The router doesn't have that Wi-Fi network", RouterException.Code.UNSUPPORTED)
        var lost: RouterException? = null
        try { write(Op.SET, old.oid, old.stack, old.field to if (on) "1" else "0") } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e; lost = e } // Wi-Fi may restart before the answer comes
        var answered = false
        for (i in 1..3) {
            Thread.sleep(settleMs)
            val now = try { nets().firstOrNull { it.info.id == id } } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e; null } ?: continue // nothing to read while the radio restarts
            answered = true
            if (now.info.enabled == on) return
        }
        if (!answered) throw RouterException("The change was sent, but the phone lost the router, so the app can't tell whether it worked. Join the Wi-Fi again and look.", RouterException.Code.NETWORK)
        throw lost ?: RouterException("The router accepted the change but didn't apply it", RouterException.Code.NOT_APPLIED)
    }

    override fun reboot() {
        try { write(Op.DO, "ACT_REBOOT", ZERO) } catch (e: RouterException) {
            if (e.code != RouterException.Code.NETWORK || e.cause is java.net.ConnectException) throw e // it can go down before it answers
        }
    }

    private companion object {
        const val ZERO = "0,0,0,0,0,0"
        const val STATS = "STAT_ENTRY"
        const val WIFI_CLIENT = "DEV2_ADT_WIFI_CLIENT"
        const val MAP = "main/networkMap.htm"
        const val STATUS = "main/status.htm"
    }
}
