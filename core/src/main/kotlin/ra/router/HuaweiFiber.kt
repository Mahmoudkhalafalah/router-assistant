package ra.router

import ra.net.Http
import java.io.IOException
import java.util.Base64

/**
 * Huawei fibre modems with a router in them (EchoLife HG8145V5 and its relatives). Their pages are .asp files that hold the data
 * as `new Thing("a", "b")`, and every change goes to a .cgi address with the setting's place in the router and a number that works once.
 */
object HuaweiFiberFamily : Family {
    override val id = "huawei-fiber"
    override val label = "Huawei fibre routers (EchoLife HG8145V5 and similar)"
    /** Left empty: the name on the label differs by provider, and some of these routers have a second account that belongs to the provider. */
    override val defaultUser = ""
    override val reported = listOf("HG8145V5", "DN8245V-56", "HG8145X7")
    override val source = "Facts only, no code. People who run these on a real HG8145V5: github.com/mtgofa/onu-app (TE Data, Egypt), github.com/0xmch/hg8145-cli (MIT), github.com/Hafiz0ff/LanEye, github.com/hg/Huawei-HG8145V5-reboot; " +
        "on a real DN8245V-56: github.com/Vette1123/bawaba (MIT). Field names of the line: github.com/Wo0dst0ck/HG8145V5_UI."
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK, Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD,
        Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.CHANNEL, Cap.WIDTH, Cap.WPS_READ, Cap.REBOOT)

    override fun detect(http: Http): Match? {
        val t = try { http.get("/").text } catch (e: IOException) { return null }
        if (!HuaweiFiber.signInPage(t)) return null
        val model = HwPage(t).word("ProductName").orNull()?.takeIf { Regex("[A-Za-z0-9 _.-]{2,30}").matches(it) }
        return Match(if (model != null) 96 else 88, "Its sign-in page is the one of Huawei fibre routers", model)
    }
    override fun create(http: Http): RouterAdapter = HuaweiFiber(http)
}

/** One page of the router, read as text. Nothing in it is ever run. [names] can come from another page that explains the same things. */
class HwPage(text: String, more: String = "") {
    private val t = text.removePrefix("\uFEFF")
    private val names = Regex("function\\s+(\\w+)\\s*\\(([^)]*)\\)").findAll(more + "\n" + t).associate { m -> m.groupValues[1] to m.groupValues[2].split(",").map { it.trim() }.filter { it.isNotEmpty() } }
    val text get() = t

    class Row(private val names: List<String>, val all: List<String>) {
        fun at(i: Int): String? = all.getOrNull(i)
        /** By the page's own name for it, and only where the page gives none by its usual place. */
        fun s(name: String, place: Int = -1): String? = names.indexOfFirst { it.equals(name, true) }.let { i -> if (i >= 0) at(i) else if (names.isEmpty() && place >= 0) at(place) else null }
        val fields get() = names
    }

    fun word(name: String): String? = Regex("\\b$name\\s*=\\s*(?:'((?:[^'\\\\\\n]|\\\\.)*)'|\"((?:[^\"\\\\\\n]|\\\\.)*)\"|(-?\\d+))").findAll(t).map { m -> m.groupValues.drop(1).firstOrNull { it.isNotEmpty() }?.let(::plain) ?: "" }.let { l -> l.firstOrNull { it.isNotEmpty() } ?: l.firstOrNull() }

    fun rows(thing: String, usual: List<String> = emptyList()): List<Row> = Regex("new\\s+$thing\\s*\\(").findAll(t).mapNotNull { m -> args(m.range.last + 1) }.filter { a -> a.any { it.isNotEmpty() } }.map { a -> Row(said(thing, usual), a) }.toList()
    /** The page's own names, unless it calls most things something else than this family does. */
    private fun said(thing: String, usual: List<String>): List<String> { val own = names[thing].orEmpty(); return if (own.isEmpty() || usual.isNotEmpty() && usual.count { u -> own.any { it.equals(u, true) } } < 5) usual else own }

    private fun args(from: Int): List<String>? {
        val out = ArrayList<String>(); var i = from
        while (i < t.length) {
            val c = t[i]
            if (c == ')') return out
            if (c.isWhitespace() || c == ',') { i++; continue }
            var j: Int
            if (c == '"' || c == '\'') { j = i + 1; while (j < t.length && t[j] != c) j += if (t[j] == '\\') 2 else 1; if (j > t.length) return null; out += plain(t.substring(i + 1, minOf(j, t.length))); j++ }
            else { j = i; while (j < t.length && t[j] != ',' && t[j] != ')') j++; out += t.substring(i, j).trim() }
            i = j
        }
        return null
    }

    companion object {
        /** The router writes signs as \x2e, and Arabic as one \xNN for each byte. */
        fun plain(s: String): String {
            if ('\\' !in s) return s
            val b = StringBuilder(); var i = 0
            while (i < s.length) {
                if (s[i] != '\\' || i + 1 >= s.length) { b.append(s[i++]); continue }
                val n = if (s[i + 1] == 'x') 2 else if (s[i + 1] == 'u') 4 else 0
                val code = if (n > 0 && i + 2 + n <= s.length) s.substring(i + 2, i + 2 + n).toIntOrNull(16) else null
                if (code != null) { b.append(code.toChar()); i += 2 + n } else { b.append(when (s[i + 1]) { 'n' -> '\n'; 't' -> '\t'; 'r' -> '\r'; else -> s[i + 1] }); i += 2 }
            }
            val r = b.toString()
            if (r.none { it in '\u0080'..'\u00ff' } || r.any { it > '\u00ff' }) return r
            return String(r.toByteArray(Charsets.ISO_8859_1), Charsets.UTF_8).takeIf { '\uFFFD' !in it } ?: r
        }
    }
}

class HuaweiFiber(private val http: Http, private val pollMs: Long = 2500, private val restMs: Long = 1500) : RouterAdapter {
    override val family = HuaweiFiberFamily
    private val found = java.util.EnumSet.noneOf(Cap::class.java)
    override val caps: Set<Cap> get() = found.toSet()
    private var user = ""; private var password = ""; private var signedIn = false; private var since = 0L
    private var model: String? = null
    /** Pages that this account doesn't get. The router answers the same for these as for a session that ended. */
    private val closed = LinkedHashSet<String>(); private val absent = LinkedHashSet<String>()
    private var facts: List<String> = emptyList()

    // Requests

    private fun raw(path: String, form: List<Pair<String, String>>?): ra.net.Resp = try {
        val h = mapOf("Referer" to http.base + "/index.asp", "X-Requested-With" to "XMLHttpRequest")
        if (form == null) http.get("/$path", h, follow = false) else http.post("/$path", Http.form(form), "application/x-www-form-urlencoded", h)
    } catch (e: IOException) { throw zteNet(e) }

    /** The router sends its sign-in page, or a short page that leads there, when it has no session. */
    private fun out(r: ra.net.Resp) = r.code == 403 || r.code in 300..399 || r.text.take(8000).let { signInPage(it) || "Waiting" in it && Regex("pageName\\s*=\\s*['\"]/['\"]|login\\.asp").containsMatchIn(it) }
    private fun alive() = !out(raw(DEVICES, emptyList()))
    private fun ended() = RouterException("The router ended the session, probably because someone else signed in. Sign in again.", RouterException.Code.SESSION)
    private fun closed(): Nothing = throw RouterException("The router doesn't open the page for this to your account.", RouterException.Code.UNSUPPORTED)

    private fun page(path: String, form: List<Pair<String, String>>? = null): String {
        val name = path.substringBefore('?')
        if (!signedIn) throw ended()
        if (name in closed || name in absent) closed()
        var r = raw(path, form)
        if (out(r)) {
            Thread.sleep(restMs) // some of these answer like this when they are asked too quickly
            if (alive()) { r = raw(path, form); if (out(r)) { closed += name; closed() } }
            else { again(); r = raw(path, form); if (out(r)) { if (alive()) { closed += name; closed() }; signedIn = false; throw ended() } }
        }
        if (r.code >= 500) throw RouterException("The router couldn't show that just now. Try again in a moment.")
        if (r.code >= 400) { absent += name; closed() }
        return r.text
    }

    /** One new sign-in with the password that worked before, and only when a refusal can't lock the router. */
    private fun again() {
        signedIn = false
        if (System.currentTimeMillis() - since < 20_000) throw ended()
        val gate = gate(); if (gate.locked || gate.left < 2) throw ended()
        try { signIn(user, password, gate) } catch (e: RouterException) { password = ""; throw if (e.code == RouterException.Code.WRONG_PASSWORD) ended() else e }
    }

    private class Gate(val locked: Boolean, val seconds: Long, val left: Int, val counts: Boolean, val bad: Int)
    private fun gate(): Gate {
        val keep = LinkedHashMap(http.cookies); http.cookies.clear()
        val p = try { HwPage(http.get("/").text) } catch (e: IOException) { throw zteNet(e) } finally { http.cookies.clear(); http.cookies.putAll(keep) }
        if (!signInPage(p.text)) throw RouterException("The router's sign-in page answered in a way the app doesn't know.", RouterException.Code.UNSUPPORTED)
        fun n(k: String) = p.word(k)?.toIntOrNull()
        val bad = maxOf(n("LoginTimes") ?: 0, n("ModeCheckTimes") ?: 0); val most = n("errloginlockNum")?.takeIf { it > 0 } ?: 3; val wait = n("LockLeftTime") ?: 0
        return Gate(p.word("FailStat") == "1" || bad >= most && wait > 0, wait.toLong(), maxOf(0, most - bad), n("LoginTimes") != null, bad)
    }

    override fun login(user: String, password: String) {
        found.clear(); closed.clear(); absent.clear(); signedIn = false
        if (user.isBlank()) throw RouterException("Type the user name too. It is on the label of the router, next to the password of its page.")
        val g = gate(); if (g.locked) throw zteLocked(g.seconds)
        signIn(user.trim(), password, g)
        this.user = user.trim(); this.password = password
        probe()
    }

    /** One try, never more: the router locks after a few wrong ones. */
    private fun signIn(user: String, password: String, before: Gate) {
        http.cookies.clear(); http.cookies["Cookie"] = "body:Language:english:id=-1"
        val once = raw("asp/GetRandCount.asp", emptyList()).text.removePrefix("\uFEFF").trim()
        if (!Regex("[0-9A-Za-z]{8,128}").matches(once)) throw RouterException("The router didn't give the code that a sign-in needs. Try again in a minute.", RouterException.Code.UNSUPPORTED)
        val r = raw("login.cgi", listOf("UserName" to user, "PassWord" to Base64.getEncoder().encodeToString(password.toByteArray()), "Language" to "english", "x.X_HW_Token" to once))
        // Most of them send a session. A few go by the phone's address and only lead on to the first page.
        val opened = http.cookies.values.any { "sid=" in it } || Regex("replace\\(\\s*['\"]/?index\\.asp|pageName\\s*=\\s*['\"]/?index\\.asp").containsMatchIn(r.text)
        if (opened) { if (!alive()) { Thread.sleep(restMs); if (!alive()) { http.cookies.clear(); throw busy() } }; signedIn = true; since = System.currentTimeMillis(); return }
        http.cookies.clear()
        val g = try { gate() } catch (e: RouterException) { null }
        if (g?.locked == true) throw zteLocked(g.seconds)
        // Refused without counting a wrong password: someone else has the one session that this router keeps.
        if (g != null && g.counts && before.counts && g.bad <= before.bad && before.bad < 2) throw busy()
        throw RouterException(ZTE_REFUSED + (g?.takeIf { it.counts && it.left > 0 }?.let { " It takes ${it.left} more before it locks for a while." } ?: ""), RouterException.Code.WRONG_PASSWORD)
    }
    private fun busy() = RouterException("The router didn't open a session. Someone else may be signed in to it. Close the router's page on other phones and computers, wait a minute and try again.", RouterException.Code.BUSY)

    override fun logout() {
        if (!signedIn) return
        signedIn = false; password = ""
        try { raw("logout.cgi?RequestFile=html/logout.html", listOf("x.X_HW_Token" to raw(ONCE, emptyList()).text.removePrefix("\uFEFF").trim())) } catch (e: RouterException) { }
        http.cookies.clear()
    }

    /** A failed part of a page must not hide the rest, except when the session is gone. */
    private fun <T> part(f: () -> T): T? = try { f() } catch (e: RouterException) { if (e.code in setOf(RouterException.Code.SESSION, RouterException.Code.BUSY, RouterException.Code.LOCKED, RouterException.Code.NETWORK)) throw e; null }

    /** [verb] is set, add or del. [at] are places in the router's settings. The router's own page for it is [page], which also gives the number that works once. */
    private fun write(verb: String, page: String, at: List<Pair<String, String>>, fields: List<Pair<String, String>>) {
        val file = page.substringBefore('?')
        val t = page(page); val once = Regex("<input[^>]*\\b(?:hwonttoken|onttoken)\\b[^>]*>", RegexOption.IGNORE_CASE).find(t)?.let { Regex("value\\s*=\\s*[\"']([0-9A-Za-z]+)", RegexOption.IGNORE_CASE).find(it.value)?.groupValues?.get(1) }
            ?: page(ONCE, emptyList()).removePrefix("\uFEFF").trim()
        if (!Regex("[0-9A-Za-z]{8,128}").matches(once)) throw RouterException("The router didn't give the code that a change needs, so nothing was changed.")
        val q = (at + ("RequestFile" to file)).joinToString("&") { "${it.first}=${it.second}" }
        val r = try { http.post("/${file.substringBeforeLast('/')}/$verb.cgi?$q", Http.form(fields + ("x.X_HW_Token" to once)), "application/x-www-form-urlencoded", mapOf("Referer" to "${http.base}/$file")) }
            catch (e: IOException) { if (e is java.net.ConnectException || e is java.net.UnknownHostException) throw zteNet(e); return } // the Wi-Fi can restart before the answer comes, so reading back decides
        if (out(r)) {
            // The phone can send a request twice when an answer is lost. The second one is refused, so again reading back decides.
            Thread.sleep(restMs); if (alive()) return
            signedIn = false; throw RouterException("The router ended the session before it made the change. Try again.", RouterException.Code.SESSION)
        }
        val wrong = Regex("err(?:or)?code\\s*=\\s*['\"]?(0x[0-9a-f]+|\\d+)", RegexOption.IGNORE_CASE).find(r.text)?.groupValues?.get(1)?.let { if (it.startsWith("0x", true)) it.substring(2).toLongOrNull(16) else it.toLongOrNull() }
        if (wrong == 1L) throw RouterException("The router doesn't let your account change this. Its provider keeps the setting.", RouterException.Code.UNSUPPORTED)
        if (r.code >= 400 || wrong != null && wrong != 0L) throw RouterException("The router refused the change" + (wrong?.let { " (error $it)" } ?: "") + ".", RouterException.Code.NOT_APPLIED)
    }
    private fun confirm(check: () -> Boolean) {
        var last: RouterException? = null
        for (i in 1..6) {
            last = null
            try { if (check()) return } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; last = e }
            if (i < 6) Thread.sleep(pollMs)
        }
        if (last != null) throw RouterException("The change was sent, but the app couldn't check it. If the phone lost the Wi-Fi, connect again and look.", last.code, last)
        throw RouterException("The router accepted the change but didn't make it. The provider may have closed this setting for your account.", RouterException.Code.NOT_APPLIED)
    }

    // What this router has

    private fun probe() {
        val about = part { HwPage(page(INFO)) }; val row = about?.rows("stDeviceInfo")?.firstOrNull()
        if (row != null) { found += Cap.INFO; model = row.at(4).orNull() }
        val lines = part { lines() }; if (!lines.isNullOrEmpty()) found += Cap.WAN
        if (part { traffic(lines?.let(::main)) } != null) { found += Cap.WAN; found += Cap.WAN_TRAFFIC }
        val hosts = part { HwPage(page(DEVICES, emptyList())).rows("USERDevice(?:New)?") }
        if (hosts != null) { found += Cap.DEVICES; found += Cap.OFFLINE_DEVICES }
        if (part { stations() }?.any { signal(it) != null } == true) found += Cap.DEVICE_SIGNAL
        val nets = part { nets() }.orEmpty()
        if (nets.isNotEmpty()) {
            found += listOf(Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE)
            if (nets.any { it.wps != null }) found += Cap.WPS_READ
            if (part { bands() }.orEmpty().isNotEmpty()) { found += Cap.CHANNEL; found += Cap.WIDTH }
        }
        val filters = listOf(true, false).map { w -> part { filter(w) }?.takeIf { it.known } }
        if (filters[0] != null) { found += Cap.BLOCKED_LIST; found += Cap.BLOCK }
        if (restart() != null) found += Cap.REBOOT
        val menu = part { Regex("url\\s*:\\s*[\"']([\\w./-]+)").findAll(page("asp/getMenuArray.asp", emptyList())).map { it.groupValues[1].substringAfterLast('/').removeSuffix(".asp") }.distinct().take(70).joinToString(" ") }
        facts = listOf("Fields of a device" to hosts?.firstOrNull()?.let(::shape), "Fields of a station" to part { stations() }?.firstOrNull()?.let(::shape), "Fields of a network" to nets.firstOrNull()?.row?.let(::shape), "Fields of a line" to lines?.firstOrNull()?.let(::shape),
            "Networks of the provider" to theirs.size.toString(), "Wi-Fi filter" to filters[0]?.let { if (it.on) "on" else "off" }, "Cable filter" to filters[1]?.let { if (it.on) "on" else "off" },
            "Pages closed to this account" to closed.joinToString(" ") { it.substringAfterLast('/') }.ifEmpty { "none" }, "Pages it doesn't have" to absent.joinToString(" ") { it.substringAfterLast('/') }.ifEmpty { "none" }, "Pages in its menu" to menu).map { "${it.first}: ${it.second.orNull() ?: "none"}" }
    }
    /** Names of fields, or only their number, never what is in them. */
    private fun shape(r: HwPage.Row) = "${r.all.size} (${r.fields.take(45).joinToString(" ")})"
    override fun facts() = facts
    override fun why(cap: Cap): String? = if ((cap == Cap.BLOCK || cap == Cap.BLOCKED_LIST) && signedIn && cap !in found) "The router doesn't open its blocking page to the account you signed in with. Providers often keep that page for themselves, so ask yours." else null

    override fun info(): RouterInfo {
        val p = HwPage(page(INFO)); val r = p.rows("stDeviceInfo").firstOrNull()
        fun percent(k: String) = p.word(k)?.trim()?.removeSuffix("%")?.toIntOrNull()?.takeIf { it in 0..100 }
        return RouterInfo("Huawei", r?.at(4).orNull() ?: model, r?.at(3).orNull(), r?.at(2).orNull(), (p.word("dev_uptime") ?: p.word("uptime"))?.toLongOrNull(), percent("cpuUsed"), percent("memUsed"))
    }

    // The line

    private fun lines(): List<HwPage.Row> {
        val names = part { page(LINE_NAMES) }.orEmpty()
        val t = part { page(LINES, emptyList()) } ?: page("html/bbsp/common/wan_list.asp")
        val p = HwPage(t, names)
        return p.rows("WanPPP", PPP) + p.rows("WanIP", IP)
    }
    /** There are other lines for the phone and for the provider's own use. */
    private fun main(l: List<HwPage.Row>): HwPage.Row? = l.filter { r -> r.all.any { "INTERNET" in it.uppercase() && "InternetGateway" !in it } }.let { m -> m.firstOrNull(::up) ?: m.firstOrNull() }
    private fun state(r: HwPage.Row): String? = listOf("ConnectionStatus", "Status").firstNotNullOfOrNull { k -> r.s(k)?.takeIf { it.lowercase() in STATES } } ?: r.all.firstOrNull { it.lowercase() in STATES }
    private fun up(r: HwPage.Row) = state(r).equals("Connected", true)

    /** What came in and went out on the line since it started. The page names both from the router's side. */
    private fun traffic(line: HwPage.Row?): Pair<Long, Long>? {
        val all = (part { HwPage(page("html/bbsp/waninfo/waninfo.asp")).rows("WANStats") }.orEmpty().ifEmpty { part { HwPage(page("html/bbsp/waninfo/waninfo_tedata.asp")).rows("WANStats") }.orEmpty() })
            .mapNotNull { r -> val sent = r.at(2)?.toLongOrNull(); val got = r.at(6)?.toLongOrNull(); if (sent == null || got == null || sent < 0 || got < 0) null else Triple(r.at(0).orEmpty(), got, sent) }
        val at = line?.at(0).orNull()
        return (all.firstOrNull { at != null && it.first.startsWith("$at.") } ?: all.maxByOrNull { it.second + it.third })?.let { it.second to it.third }
    }

    override fun wan(): WanInfo {
        val l = part { lines() }.orEmpty(); val w = main(l); val sum = part { traffic(w) }
        if (w == null && sum == null) throw RouterException("The router didn't say anything about the internet connection.")
        val on = w?.let(::up); val ip = w?.let { it.s("IPAddress") ?: it.s("ExternalIPAddress") }.orNull()?.takeIf { on == true && Regex("(\\d{1,3}\\.){3}\\d{1,3}").matches(it) }
        return WanInfo(on, w?.let { if ("PPP" in it.at(0).orEmpty()) "PPPoE" else "IP" }, ip, w?.s("Uptime")?.toLongOrNull()?.takeIf { on == true && it > 0 }, w?.s("dnsstr").orEmpty().split(",").mapNotNull { it.orNull() }.filter { Regex("[0-9a-fA-F:.]{3,45}").matches(it) },
            sum?.first, sum?.second, lastError = w?.s("LastConnErr").orNull()?.takeIf { on == false && it != "ERROR_NONE" })
    }

    // Devices

    private fun stations(): List<HwPage.Row> = HwPage(page(STATIONS, emptyList())).rows("stAssociatedDevice").filter { mac(it.at(1)) != null }
    private fun signal(r: HwPage.Row): Int? = r.at(5)?.toIntOrNull()?.takeIf { it in -120..-1 }
    private fun place(s: String?): Int? = Regex("WLANConfiguration\\.(\\d+)|^SSID-?(\\d+)$").find(s.orEmpty())?.groupValues?.drop(1)?.firstOrNull { it.isNotEmpty() }?.toIntOrNull()
    private fun bandAt(n: Int) = if (n <= 4) "2.4" else "5"

    override fun devices(): List<Device> {
        val rows = HwPage(page(DEVICES, emptyList())).rows("USERDevice(?:New)?")
        val near = part { stations() }.orEmpty().associateBy { mac(it.at(1))!! }
        val names = part { nets() }.orEmpty().associate { it.n to it.ssid }
        val barred = if (Cap.BLOCKED_LIST in found) part { blocked().map { it.mac }.toSet() } else null
        val out = LinkedHashMap<String, Device>()
        for (r in rows) {
            val m = mac(r.at(2)) ?: continue; val online = r.at(6).equals("Online", true)
            if (out[m]?.online == true) continue
            val s = near[m]?.takeIf { online }; val n = place(s?.at(0)) ?: place(r.at(3))
            val wired = if (n != null) false else if (r.at(3).orEmpty().startsWith("LAN", true) || r.at(7).orEmpty().uppercase() in setOf("ETH", "ETHERNET", "LAN")) true else if (r.at(7).equals("WIFI", true)) false else null
            val name = r.fields.indexOfFirst { "alias" in it.lowercase() }.let { if (it >= 0) r.at(it).orNull() else null } ?: r.at(9).orNull()
            out[m] = Device(m, name, r.at(1).orNull(), online, wired, n?.let(::bandAt), n?.let { names[it] }, s?.let(::signal), s?.let { maxOf(it.at(3)?.toIntOrNull() ?: 0, it.at(4)?.toIntOrNull() ?: 0) }?.takeIf { it > 0 }, s?.at(2)?.toLongOrNull()?.takeIf { it > 0 }, blocked = barred?.contains(m))
        }
        return out.values.toList()
    }

    // Blocking: one list for the Wi-Fi, for each network name, and one for the cables

    private class Rule(val at: String, val mac: String, val ssid: String?)
    private class Filter(val wifi: Boolean, val page: String, val on: Boolean, val onlyListed: Boolean, val known: Boolean, val rules: List<Rule>) { val blocks get() = on && !onlyListed }
    private fun filter(wifi: Boolean): Filter {
        val at = if (wifi) WIFI_FILTER else CABLE_FILTER; val p = HwPage(page(at)); val on = p.word("enableFilter"); val mode = p.word("Mode")
        return Filter(wifi, at, on == "1", mode == "1", on in setOf("0", "1") && mode in setOf("0", "1"), p.rows("stMacFilter").mapNotNull { r ->
            val m = r.all.drop(1).firstNotNullOfOrNull { a -> if (Regex("([0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}").matches(a)) mac(a) else null }; val d = r.at(0).orNull(); if (m == null || d == null) null else Rule(d, m, r.all.firstOrNull { Regex("SSID-?\\d+").matches(it) }) })
    }
    private fun filters() = listOfNotNull(filter(true), part { filter(false) }?.takeIf { it.known })

    override fun blocked(): List<Blocked> {
        if (Cap.BLOCKED_LIST !in found) no()
        return filters().filter { it.blocks }.flatMap { it.rules }.map { it.mac }.distinct().map { Blocked(it) }
    }

    override fun block(mac: String, name: String?) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        val dev = HwPage(page(DEVICES, emptyList())).rows("USERDevice(?:New)?").firstOrNull { mac(it.at(2)) == m }
        val cable = dev != null && place(dev.at(3)) == null && dev.at(3).orEmpty().startsWith("LAN", true)
        val all = filters(); val use = all.filter { if (it.wifi) !cable else cable || dev == null }
        if (use.isEmpty()) throw RouterException("The router doesn't open its page for blocking devices on a cable to your account.", RouterException.Code.UNSUPPORTED)
        val spots = nets().filter { it.on }.map { "SSID-${it.n}" }.ifEmpty { listOf("SSID-1", "SSID-5") }
        // Everything is looked at before the first change, so a refusal leaves the router as it was.
        val plan = use.map { f ->
            if (!f.known) throw RouterException("The app couldn't read the router's block list, so nothing was changed.", RouterException.Code.UNSUPPORTED)
            if (f.onlyListed) throw RouterException("The router's filter is set to let only listed devices in. The app doesn't change that, because it could cut off the others.", RouterException.Code.UNSUPPORTED)
            if (!f.on && f.rules.any { it.mac != m }) throw RouterException("The router's filter is off and still holds older entries. Turning it on would block those devices too, so nothing was changed. Clear them on the router's page first.", RouterException.Code.UNSUPPORTED)
            val need = (if (f.wifi) spots else listOf<String?>(null)).filter { s -> f.rules.none { it.mac == m && (s == null || it.ssid == s) } }
            if (need.any { s -> f.rules.count { s == null || it.ssid == s } >= MOST }) throw RouterException("The router's block list is full. It holds $MOST devices.")
            f to need
        }
        try {
            for ((f, need) in plan) {
                for (s in need) write("add", f.page, listOf("x" to SAFETY + if (f.wifi) ".WLANMacFilter" else ".MacFilter"), listOf("x.SourceMACAddress" to m) + if (s != null) listOf("x.SSIDName" to s, "x.Enable" to "1") else emptyList())
                if (!f.on) write("set", f.page, listOf("x" to SAFETY), listOf((if (f.wifi) "x.WlanMacFilterRight" else "x.MacFilterRight") to "1"))
                confirm { filter(f.wifi).let { n -> n.blocks && (if (f.wifi) spots.all { s -> n.rules.any { it.mac == m && it.ssid == s } } else n.rules.any { it.mac == m }) } }
            }
        } catch (e: RouterException) {
            // Half a block would be neither one thing nor the other.
            for ((f, _) in plan) try { val old = f.rules.map { it.at }.toSet(); unlist(f.wifi) { it.mac == m && it.at !in old } } catch (x: RouterException) { }
            throw e
        }
    }

    private fun unlist(wifi: Boolean, which: (Rule) -> Boolean) {
        val f = filter(wifi); val gone = f.rules.filter(which); if (gone.isEmpty()) return
        write("del", f.page, listOf("x" to SAFETY + if (wifi) ".WLANMacFilter" else ".MacFilter"), gone.map { it.at to "" })
        confirm { filter(wifi).rules.none(which) }
    }
    override fun unblock(mac: String) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        for (f in filters()) if (!f.onlyListed) unlist(f.wifi) { it.mac == m }
    }

    // Wi-Fi

    private class Net(val n: Int, val at: String, val row: HwPage.Row, val key: String?, val wps: Boolean?, val radioOn: Boolean) {
        val ssid = row.s("ssid", 3).orEmpty(); val on = row.s("enable", 2) == "1"; val hidden = row.s("wlHide", 4)?.let { it == "0" } // 1 means shown, whatever the name says
        val security: String? = when (row.s("BeaconType", 7)) {
            "Basic", "None" -> if (row.s("BasicEncryptionModes", 8) in setOf("None", "", null)) "open" else "wep"
            "WPA" -> "wpa"; "11i", "WPA2" -> "wpa2"; "WPAand11i", "WPA/WPA2" -> "wpa+wpa2"; "WPA3" -> "wpa3"; "WPA2/WPA3" -> "wpa2+wpa3"; else -> null
        }
    }
    /** Names on this router that belong to the provider, like a hotspot for its other customers. The app leaves them alone. */
    private var theirs: Set<Int> = emptySet()

    private fun nets(): List<Net> {
        val lists = part { HwPage(page("html/amp/common/wlan_list.asp")) }
        lists?.let { l -> theirs = l.rows("stIspWlan").mapNotNull { (it.s("SSID_IDX") ?: it.at(1))?.toIntOrNull() }.toSet() }
        val master = lists?.rows("stWlanEnable")?.firstOrNull { it.at(0) == LAN }?.let { it.s("enable", 1) } != "0"
        val out = LinkedHashMap<Int, Net>()
        for (q in listOf("?2G", "?5G")) {
            if (q == "?5G" && out.keys.any { it > 4 }) break // the first one mostly shows both
            val p = HwPage(if (out.isEmpty()) page(WLAN + q) else part { page(WLAN + q) } ?: break)
            val keys = p.rows("stPreSharedKey").associate { it.at(0) to it.at(1) }; val wps = p.rows("stWpsPin").associate { it.at(0) to (it.s("Enable") ?: it.at(2)) }
            for (r in p.rows("stWlan", BASIC)) {
                val at = r.at(0).orEmpty(); val n = Regex("WLANConfiguration\\.(\\d+)$").find(at)?.groupValues?.get(1)?.toIntOrNull() ?: continue
                if (n in theirs || n in out) continue
                out[n] = Net(n, at, r, keys["$at.PreSharedKey.1"]?.takeIf { k -> k.isNotEmpty() && k.any { it != '*' } }, wps["$at.WPS"]?.let { it == "1" }, master)
            }
        }
        return out.values.toList()
    }

    override fun networks(): List<WifiNet> {
        val list = nets(); if (list.isEmpty()) throw RouterException("The router didn't show its Wi-Fi networks.")
        val near = part { stations() }?.mapNotNull { place(it.at(0)) }?.groupingBy { it }?.eachCount()
        return list.map { w -> WifiNet("${w.n}", w.ssid, bandAt(w.n), w.on && w.radioOn, hidden = w.hidden, security = w.security, radioId = bandAt(w.n), clients = near?.let { it[w.n] ?: 0 }, wps = w.wps, password = w.key.takeIf { w.security != "open" && w.security != "wep" }) }
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        if (Cap.WIFI_SWITCH !in found) no()
        change.ssid?.let { if (it.isEmpty() || it.toByteArray().size > 32 || it.any { c -> c < ' ' }) throw RouterException("A Wi-Fi name has 1 to 32 characters, and fewer in Arabic.") }
        change.password?.let { if (it.length !in 8..63 || it.any { c -> c !in ' '..'~' }) throw RouterException("The Wi-Fi password must have 8 to 63 English letters, digits and signs.") }
        change.security?.let { if (it !in SECURE) throw RouterException(if (it == "open") "The app doesn't remove the password of a network." else "The app can set WPA2, or WPA and WPA2 together, on this router.", RouterException.Code.UNSUPPORTED) }
        val w = nets().firstOrNull { "${it.n}" == id } ?: throw RouterException("The router no longer has that network.")
        if (w.security == "wep") throw RouterException("This network uses the old WEP protection, which the app doesn't change. Choose WPA2 for it on the router's page first.", RouterException.Code.UNSUPPORTED)
        if (w.security == "open" && change.password != null && change.security == null) throw RouterException("This network has no password, so there is none to change. Choose a kind of security first.")
        if (w.security == "open" && change.security != null && change.password == null) throw RouterException("Give a password together with the new kind of security.")
        if (change.enabled == true && !w.radioOn) { write("set", WLAN + "?2G", listOf("y" to LAN), listOf("y.X_HW_WlanEnable" to "1")); confirm { nets().firstOrNull { it.n == w.n }?.radioOn == true } }
        // Only what changes is sent. The router keeps the rest as it is.
        val f = ArrayList<Pair<String, String>>(); val at = ArrayList<Pair<String, String>>()
        change.enabled?.takeIf { it != w.on }?.let { f += "y.Enable" to if (it) "1" else "0" }
        change.ssid?.takeIf { it != w.ssid }?.let { f += "y.SSID" to it }
        change.hidden?.takeIf { it != w.hidden }?.let { f += "y.SSIDAdvertisementEnabled" to if (it) "0" else "1" }
        change.security?.takeIf { it != w.security }?.let { f += SECURE.getValue(it) }
        if (f.isNotEmpty()) at += "y" to w.at
        change.password?.takeIf { it != w.key }?.let { at += "k" to "${w.at}.PreSharedKey.1"; f += "k.PreSharedKey" to it }
        if (f.isEmpty()) return
        write("set", WLAN + if (w.n <= 4) "?2G" else "?5G", at, f)
        confirm { nets().firstOrNull { it.n == w.n }?.let { n -> (change.enabled ?: n.on) == n.on && (change.ssid ?: n.ssid) == n.ssid && (change.hidden ?: n.hidden) == n.hidden && (change.security ?: n.security) == n.security && (change.password == null || n.key == null || n.key == change.password) } == true }
    }

    private class Band(val band: String, val at: String, val row: HwPage.Row) {
        val channel = row.s("Channel", 5)?.toIntOrNull(); val auto = row.s("AutoChannelEnable", 8) == "1" || channel == 0; val code = row.s("X_HW_HT20", 9).orEmpty()
        val standard = row.s("X_HW_Standard", 4).orEmpty(); val country = row.s("RegulatoryDomain", 7).orEmpty(); val possible = row.s("PossibleChannels", 10).orEmpty()
    }
    private fun bands(): List<Band> {
        val out = LinkedHashMap<String, Band>()
        for (q in listOf("$RADIO?2G", "$RADIO?5G", "html/amp/wlanadv/wlanadvance_com_api.asp")) {
            if (out.size == 2) break
            for (r in (part { HwPage(page(q)).rows("stWlanWifi", ADVANCED) } ?: continue)) {
                val at = r.at(0).orEmpty(); val n = Regex("WLANConfiguration\\.(\\d+)$").find(at)?.groupValues?.get(1)?.toIntOrNull() ?: continue
                if (n in theirs) continue
                val b = Band(bandAt(n), at, r); if (b.channel != null && b.code.isNotEmpty()) out.putIfAbsent(b.band, b) // the band's first network holds these for all
            }
        }
        return out.values.toList()
    }
    private val offered = HashMap<String, List<Int>>()
    private fun channels(b: Band, code: String): List<Int> = offered.getOrPut("${b.band} $code ${b.country} ${b.standard}") {
        fun list(s: String) = s.split(',').mapNotNull { it.trim().toIntOrNull() }.filter { it in 1..200 }
        val said = part { page("html/amp/common/WlanChannel.asp?&1=1", listOf("freq" to if (b.band == "5") "5G" else "2G", "country" to b.country, "standard" to b.standard, "width" to code)) }?.removePrefix("\uFEFF")?.trim()?.takeIf { Regex("[\\d,\\s]+").matches(it) }
        list(said ?: b.possible)
    }
    private fun widths(b: Band) = if (b.band == "2.4") listOf(20, 40) else if (b.standard.contains("ac") || b.standard.contains("ax") || b.code == "3") listOf(20, 40, 80) else listOf(20, 40)

    override fun radios(): List<Radio> {
        val on = part { nets() }.orEmpty(); val now = part { HwPage(page("html/amp/wlaninfo/wlaninfo.asp")).word("ChanInfo") }.orEmpty().split(",").map { it.trim().toIntOrNull() }
        return bands().map { b -> Radio(b.band, b.band, on.any { bandAt(it.n) == b.band && it.on && it.radioOn }, now.getOrNull(if (b.band == "2.4") 0 else 1)?.takeIf { it > 0 && (it <= 14) == (b.band == "2.4") } ?: b.channel?.takeIf { it > 0 }, b.auto, WIDTHS[b.code], if (b.band == "2.4") b.code == "0" else if (b.code == "0") true else null, channels(b, b.code), widths(b)) }
    }

    override fun updateRadio(id: String, change: RadioChange) {
        if (Cap.CHANNEL !in found) no()
        val b = bands().firstOrNull { it.band == id } ?: throw RouterException("The router doesn't have that Wi-Fi band.")
        val code = change.widthMhz?.let { w -> if (w == 0) "0" else { if (w !in widths(b)) throw RouterException("This band can't use a width of $w MHz."); CODES.getValue(w) } } ?: b.code
        val ch = change.channel ?: if (b.auto) 0 else b.channel ?: 0
        if (ch != 0) channels(b, code).let { if (it.isNotEmpty() && ch !in it) throw RouterException("Channel $ch can't be used here. Choose one of ${it.joinToString(", ")}, or automatic.") }
        val f = ArrayList<Pair<String, String>>()
        if (ch != (if (b.auto) 0 else b.channel)) f += listOf("y.Channel" to "$ch", "y.AutoChannelEnable" to if (ch == 0) "1" else "0")
        if (code != b.code) f += "y.X_HW_HT20" to code
        if (f.isEmpty()) return
        write("set", RADIO + if (id == "2.4") "?2G" else "?5G", listOf("y" to b.at), f)
        confirm { bands().firstOrNull { it.band == id }?.let { n -> n.code == code && (if (ch == 0) n.auto else !n.auto && n.channel == ch) } == true }
    }

    /** The page with the restart button. Its place differs by provider. */
    private fun restart(): String? = listOf("html/ssmp/reset/reset.asp", "html/ssmp/accoutcfg/ontmngt.asp", "html/ssmp/devicemanagement/devicemanagement.asp").firstOrNull { part { page(it) }?.let { Regex("ResetBoard|btnReboot|Reboot\\s*\\(").containsMatchIn(it) } == true }
    override fun reboot() {
        if (Cap.REBOOT !in found) no()
        write("set", restart() ?: closed(), listOf("x" to "InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard"), emptyList())
        signedIn = false
    }

    companion object {
        internal fun signInPage(t: String) = Regex("GetRandCount\\.asp|function\\s+GetRandCnt|txt_Username").containsMatchIn(t) && Regex("login\\.cgi|GetRandCnt|LoginTimes|LockLeftTime").containsMatchIn(t)
        private const val INFO = "html/ssmp/deviceinfo/deviceinfo.asp"; private const val DEVICES = "html/bbsp/common/GetLanUserDevInfo.asp"; private const val STATIONS = "html/amp/wlaninfo/getassociateddeviceinfo.asp"
        private const val LINES = "html/bbsp/common/getwanlist.asp"; private const val LINE_NAMES = "html/bbsp/common/getWanDynamicData.asp"; private const val ONCE = "html/ssmp/common/GetRandToken.asp"
        private const val WIFI_FILTER = "html/bbsp/wlanmacfilter/wlanmacfilter.asp"; private const val CABLE_FILTER = "html/bbsp/macfilter/macfilter.asp"
        private const val WLAN = "html/amp/wlanbasic/WlanBasic.asp"; private const val RADIO = "html/amp/wlanadv/WlanAdvance.asp"
        private const val LAN = "InternetGatewayDevice.LANDevice.1"; private const val SAFETY = "InternetGatewayDevice.X_HW_Security"
        /** For each network name, and for the cables. */
        private const val MOST = 8
        private val STATES = setOf("connected", "disconnected", "connecting", "unconfigured", "disconnecting", "pendingdisconnect", "authenticating")
        private val SECURE = mapOf("wpa2" to listOf("y.BeaconType" to "11i", "y.IEEE11iAuthenticationMode" to "PSKAuthentication", "y.IEEE11iEncryptionModes" to "AESEncryption"),
            "wpa+wpa2" to listOf("y.BeaconType" to "WPAand11i", "y.X_HW_WPAand11iAuthenticationMode" to "PSKAuthentication", "y.X_HW_WPAand11iEncryptionModes" to "TKIPandAESEncryption"))
        /** The page's codes for a width in MHz. 0 lets the router choose between 20 and 40, 3 goes up to 80. */
        private val WIDTHS = mapOf("0" to 40, "1" to 20, "2" to 40, "3" to 80); private val CODES = mapOf(20 to "1", 40 to "2", 80 to "3")
        private fun list(s: String) = s.split(' ')
        // The usual order, for pages that keep these names in another file.
        private val BASIC = list("domain name enable ssid wlHide DeviceNum wmmEnable BeaconType BasicEncryptionModes BasicAuthenticationMode KeyIndex EncypBit WPAEncryptionModes WPAAuthenticationMode IEEE11iEncryptionModes IEEE11iAuthenticationMode X_HW_WPAand11iEncryptionModes X_HW_WPAand11iAuthenticationMode")
        private val ADVANCED = list("domain name enable ssid X_HW_Standard Channel TransmitPower RegulatoryDomain AutoChannelEnable X_HW_HT20 PossibleChannels")
        private val PPP = list("domain ConnectionTrigger MACAddress Status LastConnErr RemoteWanInfo Name Enable EnableLanDhcp DstIPForwardingList ConnectionStatus Mode IPAddress Gateway NATEnable X_HW_NatType dnsstr")
        private val IP = list("domain ConnectionTrigger MACAddress Status LastConnErr RemoteWanInfo Name Enable EnableLanDhcp DstIPForwardingList ConnectionStatus Mode IPMode IPAddress SubnetMask Gateway NATEnable X_HW_NatType dnsstr")
    }
}
