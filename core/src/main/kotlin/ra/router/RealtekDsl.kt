package ra.router

import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.IOException

/**
 * DSL modem routers with Realtek's own pages, sold under many brands. Without a session every address answers with the same small
 * page that sends the browser to /login.htm, and the server calls itself "Virtual Web".
 */
object RealtekDslFamily : Family {
    override val id = "realtek-dsl"
    override val label = "DSL modem routers with Realtek pages (TP-Link TD-W8961N v5 and similar)"
    override val defaultUser = ""
    override val reported = listOf("TP-Link TD-W8961N v5")
    override val source = "Facts only, no code: github.com/BuddhaCodes/RedFilter, whose pages and forms were captured from a real TD-W8961N v5"
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.BLOCK, Cap.BLOCKED_LIST)
    const val LOGIN = "/login.htm"

    internal fun leadsToLogin(t: String) = Regex("location(?:\\.href)?\\s*=\\s*[\"']/?login\\.htm[\"']", RegexOption.IGNORE_CASE).containsMatchIn(t)

    override fun detect(http: Http): Match? = try {
        val home = http.get("/"); val named = home.header("Server")?.startsWith("Virtual Web", true) == true
        if (!named && !leadsToLogin(home.text)) null else {
            val page = http.get(LOGIN); val form = if (page.code == 200) RealtekDsl.signInForm(page.text) else null
            when {
                form == null -> null
                named && leadsToLogin(home.text) -> Match(96, "Its server and its sign-in page are those of Realtek's DSL routers")
                form == RealtekDsl.Form.DIGEST -> Match(90, "Its sign-in page is the one of Realtek's DSL routers")
                else -> Match(if (named) 80 else 60, "Its sign-in page is built like the one of Realtek's DSL routers")
            }
        }
    } catch (e: IOException) { null }

    override fun create(http: Http): RouterAdapter = RealtekDsl(http)
}

/**
 * Changing the Wi-Fi and restarting are left out, because no source gives the fields of those forms. The router counts packets per
 * device and not data. Its access list works for Wi-Fi only.
 */
class RealtekDsl(private val http: Http, private val restMs: Long = 1500) : RouterAdapter {
    enum class Form { DIGEST, PLAIN }
    override val family: Family = RealtekDslFamily
    override var caps: Set<Cap> = emptySet(); private set
    private var signedIn = false
    private val missing = LinkedHashSet<String>()

    @Synchronized override fun login(user: String, password: String) {
        if (user.isBlank()) throw RouterException("Type the user name too. It is the one for the router's page.")
        signedIn = false; caps = emptySet(); missing.clear(); http.cookies.clear()
        val page = net { http.get(RealtekDslFamily.LOGIN) }
        // It fills in the form that the page shows, so it never has to try one way and then the other.
        val body = when (signInForm(page.text)) {
            Form.DIGEST -> Http.form("usernameEncrypt" to md5(user), "passwordEncrypt" to md5(password), "submit.htm?login.htm" to "Send")
            Form.PLAIN -> Http.form("username" to user, "password" to password, "submit.htm?login.htm" to "Send")
            null -> throw RouterException("This router's sign-in page is another one than the app knows. Make a router check, so that it can be added.", RouterException.Code.UNSUPPORTED)
        }
        val r = net { http.post("/login.cgi", body) }
        if (r.code >= 400) throw RouterException("The router answered the sign-in with an error (${r.code}). Try again in a minute.")
        val status = net { http.get("/$STATUS") }
        if (out(status) || status.code != 200) {
            val t = r.text + status.text
            throw if (Regex("another user|other user|already log|too many", RegexOption.IGNORE_CASE).containsMatchIn(t)) RouterException("The router says that someone else is signed in, or that there were too many tries. Wait a few minutes, then try again.", RouterException.Code.BUSY)
            else RouterException("The router didn't accept the user name or password. It may lock after a few wrong tries, so check them first.", RouterException.Code.WRONG_PASSWORD)
        }
        signedIn = true
        caps = buildSet {
            add(Cap.INFO); if (speed(status.text).any { it != null }) add(Cap.WAN)
            if (has(STATIONS) { "mac" in it.lowercase() }) { add(Cap.DEVICES) }
            if (has(LEASES) { "ip" in it.lowercase() }) { add(Cap.DEVICES); add(Cap.OFFLINE_DEVICES) }
            if (has(ACCESS) { MODE.containsMatchIn(it) }) { add(Cap.BLOCK); add(Cap.BLOCKED_LIST) }
        }
    }
    private fun has(page: String, ok: (String) -> Boolean): Boolean {
        val r = net { http.get("/$page") }
        if (out(r)) { signedIn = alive(); if (!signedIn) throw ended() }
        return (r.code == 200 && !out(r) && ok(r.text)).also { if (!it) missing += page }
    }

    /** The router ends idle sessions by itself. No source names its sign-out, so the app makes nothing up. */
    @Synchronized override fun logout() { signedIn = false; http.cookies.clear() }

    private fun <T> net(f: () -> T): T = try { f() } catch (e: IOException) { throw RouterException("The router didn't answer. Check that you're on its Wi-Fi.", RouterException.Code.NETWORK, e) }
    private fun ended() = RouterException("The router ended the session. Try again.", RouterException.Code.SESSION)
    private fun out(r: Resp) = r.code == 401 || r.code == 403 || RealtekDslFamily.leadsToLogin(r.text) || r.code == 200 && signInForm(r.text) != null
    private fun alive() = try { http.get("/$STATUS").let { it.code == 200 && !out(it) } } catch (e: IOException) { false }
    private fun read(page: String): String {
        if (!signedIn) throw ended()
        if (page in missing) throw RouterException("This router doesn't show that page to the app.", RouterException.Code.UNSUPPORTED)
        val r = net { http.get("/$page") }
        if (out(r)) { signedIn = false; throw ended() }
        if (r.code != 200) throw RouterException("The router answered with an error (${r.code}).")
        return r.text
    }

    @Synchronized override fun info() = RouterInfo(null, null, null)
    private fun speed(t: String) = listOf("Downstream", "Upstream").map { k -> Regex("$k Speed\\s*(\\d{1,7})\\s*kbps", RegexOption.IGNORE_CASE).find(words(t))?.groupValues?.get(1)?.toLong()?.takeIf { it > 0 } }
    /** Whether the internet works and how much was used comes from the router's open UPnP service, where it is on. */
    @Synchronized override fun wan() = speed(read(STATUS)).let { WanInfo(null, lineDownKbps = it[0], lineUpKbps = it[1]) }

    @Synchronized override fun devices(): List<Device> {
        val on = if (STATIONS in missing) emptyMap() else rows(read(STATIONS)).filter { it.size >= 3 && isMac(it[0]) }.associateBy { mac(it[0])!! }
        val named = if (LEASES in missing) emptyMap() else rows(read(LEASES)).filter { it.size >= 3 && isMac(it[2]) && Regex("\\d{1,3}(\\.\\d{1,3}){3}").matches(it[1]) }.associateBy { mac(it[2])!! }
        val list = if (ACCESS in missing) null else access()
        // The router lists who is on its Wi-Fi. Of the others it only knows that they got an address, so they may be on a cable, or gone.
        return (on.keys + named.keys).distinct().map { m ->
            val s = on[m]; Device(m, named[m]?.get(0).orNull(), named[m]?.get(1), online = s != null, wired = if (s != null) false else null, linkMbps = s?.getOrNull(3)?.toDoubleOrNull()?.toInt()?.takeIf { it > 0 }, blocked = list?.let { it.mode == DENY && m in it.macs })
        }
    }

    private class Access(val mode: Int, val macs: List<String>)
    private fun access(): Access {
        val t = read(ACCESS); val mode = MODE.find(t)?.groupValues?.get(1)?.toInt()?.takeIf { it in 0..2 } ?: throw RouterException("The router's access list doesn't say how it is set, so the app left it alone.", RouterException.Code.UNSUPPORTED)
        return Access(mode, Regex("name=[\"']?select[\"']?\\s+value=[\"']?([0-9A-Fa-f]{12})\\b", RegexOption.IGNORE_CASE).findAll(t).mapNotNull { mac(it.groupValues[1]) }.distinct().toList())
    }
    @Synchronized override fun blocked() = access().let { a -> if (a.mode == DENY) a.macs.map { Blocked(it) } else emptyList() }

    @Synchronized override fun block(mac: String, name: String?) {
        val m = mac(mac) ?: throw RouterException("That isn't a device address"); val a = access()
        if (a.mode == ALLOW) throw RouterException("The router's list lets only listed devices in. Blocking would need the opposite list and could cut off your other devices, so the app didn't change it.", RouterException.Code.UNSUPPORTED)
        if (a.mode == DENY && m in a.macs) return
        val others = a.macs - m
        if (a.mode == OFF && others.isNotEmpty()) throw RouterException("The router's list is off, but it still holds ${others.size} other ${if (others.size == 1) "device" else "devices"}. Turning it on would block them too, so the app didn't. Empty the list on the router's own page first.", RouterException.Code.UNSUPPORTED)
        if (m !in a.macs) { post("wlanAcEnabled" to "${a.mode}", "checkWPS2" to "1", "mac" to bare(m), "addFilterMac" to "Add"); if (!settled { m in it.macs }) throw RouterException("The router didn't put the device on its list. It may be full.", RouterException.Code.NOT_APPLIED) }
        if (a.mode != DENY) { mode(DENY); if (!settled { it.mode == DENY && m in it.macs }) { try { remove(m, 1) } catch (e: RouterException) { }; throw RouterException("The router didn't turn its list on, so nothing is blocked.", RouterException.Code.NOT_APPLIED) } }
    }
    @Synchronized override fun unblock(mac: String) {
        val m = mac(mac) ?: throw RouterException("That isn't a device address"); val a = access()
        if (a.mode == ALLOW || m !in a.macs) return // taking it off an allow list would cut it off
        remove(m, a.macs.size); if (!settled { m !in it.macs }) throw RouterException("The router didn't take the device off its list.", RouterException.Code.NOT_APPLIED)
        if (a.mode == DENY && a.macs.size == 1) { mode(OFF); settled { it.mode == OFF } } // an empty list blocks nobody, whatever it says then
    }
    private fun bare(m: String) = m.replace(":", "").lowercase()
    private fun mode(n: Int) = post("wlanAcEnabled" to "$n", "checkWPS2" to "1", "setFilterMode" to "Apply Changes", "mac" to "")
    private fun remove(m: String, all: Int) = post("select" to bare(m), "totalNum" to "$all", "deleteSelFilterMac" to "Delete Selected")
    private fun post(vararg f: Pair<String, String>) {
        val r = try { http.post("/form2WlAc.cgi", Http.form(f.toList() + ("submit.htm?wlactrl.htm" to "Send"))) } catch (e: IOException) { return } // the Wi-Fi may restart before the answer comes; reading back decides
        if (out(r)) { signedIn = false; throw ended() }
        if (r.code >= 400) throw RouterException("The router refused the change (${r.code}).", RouterException.Code.NOT_APPLIED)
    }
    /** Reads back until the router shows the change. */
    private fun settled(ok: (Access) -> Boolean): Boolean {
        repeat(6) { i -> try { if (ok(access())) return true } catch (e: RouterException) { if (e.code != RouterException.Code.NETWORK) throw e }; if (i < 5) Thread.sleep(restMs) }
        return false
    }

    override fun why(cap: Cap) = if (cap == Cap.BLOCK && ACCESS in missing) "This router doesn't show its access list to this account." else null
    @Synchronized override fun facts(): List<String> {
        if (!signedIn) return emptyList()
        val out = ArrayList<String>(); if (missing.isNotEmpty()) out += "Pages it doesn't show: ${missing.joinToString(" ")}"
        for (p in listOf(STATUS, STATIONS, LEASES, ACCESS).filter { it !in missing }) out += "Titles on $p: " + try { titles(read(p)) } catch (e: RouterException) { "failed" }
        // The names of its pages and forms are what support for Wi-Fi changes and restart needs. These pages are only opened.
        val pages = LinkedHashSet<String>(); for (p in listOf("index.htm", "menu.htm", "left.htm", "code.htm", "navigation.htm", "top.htm")) try { http.get("/$p").takeIf { it.code == 200 && !out(it) }?.let { r -> pages += Regex("([\\w-]{2,30}\\.htm)\\b").findAll(r.text).map { it.groupValues[1] } } } catch (e: IOException) { }
        if (pages.isNotEmpty()) out += "Pages in its menu: ${pages.take(60).joinToString(" ")}"
        for (p in listOf("wlbasic.htm", "wlwpa.htm", "reboot.htm")) try { http.get("/$p").takeIf { it.code == 200 && !out(it) }?.let { r -> out += "Form on $p: ${fields(r.text)}" } } catch (e: IOException) { }
        return out
    }
    /** Heads of tables, which are the router's words and never a device's. */
    private fun titles(t: String) = Regex("<th[^>]*>(.*?)</th", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).findAll(t).map { words(it.groupValues[1]) }.filter { it.length in 2..30 && it.none { c -> c.isDigit() } }.distinct().take(24).joinToString(", ")
    private fun fields(t: String) = (Regex("action=[\"']?/?([\\w./-]{3,40})", RegexOption.IGNORE_CASE).findAll(t).map { it.groupValues[1] } + Regex("<(?:input|select)[^>]*\\bname=[\"']?([\\w.?-]{1,30})", RegexOption.IGNORE_CASE).findAll(t).map { it.groupValues[1] }).distinct().take(40).joinToString(" ")

    companion object {
        private const val STATUS = "status.htm"; private const val STATIONS = "wlstatbl.htm"; private const val LEASES = "dhcptbl.htm"; private const val ACCESS = "wlactrl.htm"
        private const val OFF = 0; private const val ALLOW = 1; private const val DENY = 2
        private val MODE = Regex("wlanAcEnabled\\.selectedIndex\\s*=\\s*(\\d)")
        private fun md5(s: String) = Crypto.hex(Crypto.hash("MD5", s.toByteArray()))
        private fun isMac(s: String) = Regex("[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}").matches(s)

        /** Null for any other page. */
        internal fun signInForm(t: String): Form? = when {
            "login.cgi" !in t && "usernameEncrypt" !in t -> null
            "passwordEncrypt" in t -> Form.DIGEST
            Regex("type=[\"']?password", RegexOption.IGNORE_CASE).containsMatchIn(t) && Regex("name=[\"']?username\\b", RegexOption.IGNORE_CASE).containsMatchIn(t) && Regex("name=[\"']?password\\b", RegexOption.IGNORE_CASE).containsMatchIn(t) && "hex_md5" !in t -> Form.PLAIN
            else -> null
        }
        private fun words(t: String) = t.replace(Regex("<[^>]*>"), " ").replace("&nbsp;", " ").replace("&#39;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace(Regex("\\s+"), " ").trim()
        /** The pages leave out some closing tags, so a cell ends where the next one starts. */
        internal fun rows(t: String): List<List<String>> = t.split(Regex("<tr", RegexOption.IGNORE_CASE)).drop(1).map { r -> Regex("<td[^>]*>(.*?)(?=<td|</tr|$)", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).findAll(r).map { words(it.groupValues[1]) }.toList() }.filter { it.isNotEmpty() }
    }
}
