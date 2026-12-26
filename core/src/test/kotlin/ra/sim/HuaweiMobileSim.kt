package ra.sim

import org.w3c.dom.Element
import ra.*
import java.util.Base64
import javax.xml.parsers.DocumentBuilderFactory

/**
 * A Huawei 4G/5G router. [signIn] is "plain" (type 0), "after-change" (type 3), "hash" (type 4), "scram" (type 4 with the newer steps),
 * "b310" (offers the newer steps but its page uses the older ones). [tokensFrom] is "home", "token" or "SesTokInfo".
 */
class HuaweiMobileSim(var password: String = "test-pass-1", val signIn: String = "scram", val tokensFrom: String = "home", val multi: Boolean = true, val lanHosts: Boolean = true, val filterEx: Boolean = false) : Sim() {
    class Host(val mac: String, var name: String?, var ip: String, var active: Boolean, val wired: Boolean = false)
    val hosts = mutableListOf(Host("AA:BB:CC:00:00:01", "هاتف سارة", "192.168.8.100;fe80::1", true), Host("AA:BB:CC:00:00:02", null, "192.168.8.101", true, wired = true),
        Host("AA:BB:CC:00:00:03", "Old-Laptop", "", false), Host("DA:A1:19:00:00:04", "iPhone", "192.168.8.103", true))
    class Net(val index: String, var on: Boolean, var ssid: String, val guest: Boolean, var auth: String = "WPA2-PSK", var psk: String = "wifi-pass-9", var broadcast: String = "1", val guestTime: String = "0")
    val nets = mutableListOf(Net("0", true, "بيت & سارة ", false), Net("1", true, "Home-5G", false, "WPA/WPA2-PSK"), Net("2", false, "Guests", true, guestTime = "4"))
    class Filter(val index: String, var mode: String = "0", val macs: Array<String> = Array(4) { "" }, val names: Array<String> = Array(4) { "" })
    val filters = List(3) { Filter("$it") }
    var hide = "0"; var ignoreChanges = false; var loseAnswer = false; var signIns = 0; var wrong = 0; var restarts = 0; var wifiRestarts = 0; var downloaded = 1_000_000L; var seconds = 100L; var connection = "901"; var writes = 0
    private var n = 0; private var session: String? = null
    private val sessions = HashMap<String, ArrayList<String>>() // cookie -> tokens that are still good
    private var challenge: Triple<String, String, String>? = null
    private val salt = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

    fun advance(s: Long) { seconds += s; downloaded += s * 250_000 }
    fun takeOver() { session?.let { sessions.remove(it) }; session = null }
    private fun rnd(p: String) = p + (++n).toString().padStart(6, '0') + "QWERTYUIOPASDFGHJKLZXCVBNM"
    private fun esc(s: String?) = (s ?: "").replace("&", "&amp;").replace("<", "&lt;")
    private fun xml(b: String, h: List<Pair<String, String>> = emptyList()) = SimReply("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<response>\n$b\n</response>", type = "text/html", headers = h)
    private fun ok(h: List<Pair<String, String>> = emptyList()) = SimReply("<?xml version=\"1.0\" encoding=\"UTF-8\"?><response>OK</response>", headers = h)
    private fun err(c: Int, h: List<Pair<String, String>> = emptyList()) = SimReply("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<error>\n<code>$c</code>\n<message></message>\n</error>", headers = h)
    private fun t(vararg f: Pair<String, Any?>) = f.joinToString("\n") { "<${it.first}>${esc(it.second?.toString())}</${it.first}>" }
    private fun Element.kids() = (0 until childNodes.length).map { childNodes.item(it) }.filterIsInstance<Element>()
    private fun Element.map() = kids().associate { it.nodeName to it.textContent }

    override fun handle(r: SimRequest): SimReply {
        val sid = r.cookies["SessionID"]?.takeIf { it in sessions }
        fun newSession() = rnd("sess").also { sessions[it] = arrayListOf() }
        if (r.path == "/") {
            val s = sid ?: newSession()
            val tok = if (tokensFrom == "home") rnd("home").also { sessions[s]!!.clear(); sessions[s]!!.add(it) } else null
            return SimReply("<html><head>" + (tok?.let { "<meta name=\"csrf_token\" content=\"$it\"/>" } ?: "") + "</head></html>", headers = if (sid == null && tokensFrom != "SesTokInfo") listOf("Set-Cookie" to "SessionID=$s; path=/; HttpOnly") else emptyList())
        }
        if (r.path == "/api/webserver/token") return if (tokensFrom == "token" && sid != null) xml(t("token" to rnd("tok").also { sessions[sid]!!.clear(); sessions[sid]!!.add(it) })) else err(100002)
        if (r.path == "/api/webserver/SesTokInfo") { if (tokensFrom != "SesTokInfo") return err(100002); val s = sid ?: newSession(); return xml(t("SesInfo" to "SessionID=$s", "TokInfo" to rnd("ses").also { sessions[s]!!.clear(); sessions[s]!!.add(it) })) }
        if (sid == null) return err(125002)
        val live = sid == session
        val path = r.path.removePrefix("/api/")
        if (r.method == "GET") return get(path, live)

        val token = r.header("__RequestVerificationToken")
        if (token == null || !sessions[sid]!!.remove(token)) return err(125003)
        fun next() = listOf("__RequestVerificationToken" to rnd("next").also { sessions[sid]!!.add(it) })
        val root = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(r.body.byteInputStream()).documentElement
        if (root.nodeName != "request") return err(100005, next())
        val f = root.map()
        when (path) {
            "user/login" -> {
                if (signIn == "scram") { signIns++; wrong++; return err(108006, next()) }
                if (f.keys.toList() != listOf("Username", "Password", "password_type")) return err(100005, next())
                signIns++
                if (wrong >= 3) return err(108007, next())
                fun b64(s: String) = Base64.getEncoder().encodeToString(s.toByteArray())
                fun sha(s: String) = ScramServer.hex(ScramServer.sha(s.toByteArray()))
                val want = if (type() == "4") b64(sha("admin" + b64(sha(password)) + token)) else b64(password)
                if (f["Username"] != "admin" || f["password_type"] != type() || f["Password"] != want) { wrong++; return err(108006, next()) }
                return signedIn(sid) { ok(it) }
            }
            "user/challenge_login" -> {
                if (signIn != "scram" && signIn != "b310") return err(100002, next())
                val first = f["firstnonce"] ?: ""
                if (first.length != 64 || f["mode"] != "1" || f["username"] != "admin") return err(100005, next())
                val server = first + rnd("s"); challenge = Triple(sid, first, server)
                return xml(t("salt" to salt, "iterations" to 100, "servernonce" to server, "modeselected" to 1), next())
            }
            "user/authentication_login" -> {
                signIns++
                val c = challenge; challenge = null
                if (wrong >= 3) return err(108007, next())
                val sig = if (c != null && c.first == sid && f["finalnonce"] == c.third) ScramServer.check(password, salt, 100, c.second, c.third, f["clientproof"] ?: "") else null
                if (sig == null) { wrong++; return err(108006, next()) }
                return signedIn(sid) { xml(t("serversignature" to sig, "rsan" to "00", "rsae" to "010001"), it) }
            }
        }
        if (!live) return err(100003, next())
        writes++
        fun apply(x: () -> Unit): SimReply { if (!ignoreChanges) x(); if (loseAnswer) { loseAnswer = false; r.x.close() }; return ok(next()) }
        return when (path) {
            "user/logout" -> if (f["Logout"] == "1") { session = null; ok() } else err(100005, next())
            "device/control" -> if (f["Control"] != "1") err(100005, next()) else { restarts++; seconds = 0; sessions.clear(); session = null; if (loseAnswer) { loseAnswer = false; r.x.close() }; ok() }
            "wlan/multi-macfilter-settings" -> {
                if (filterEx) return err(100002, next())
                val rows = root.kids().single { it.nodeName == "Ssids" }.kids().map { it.map() }
                if (rows.any { m -> m["WifiMacFilterStatus"] !in listOf("0", "1", "2") || filters.none { it.index == m["Index"] } || m.keys.any { k -> !Regex("Index|WifiMacFilterStatus|WifiMacFilterMac[0-3]|wifihostname[0-3]").matches(k) } }) return err(100005, next())
                apply { for (m in rows) { val x = filters.first { it.index == m["Index"] }; x.mode = m["WifiMacFilterStatus"]!!; for (i in 0..3) { m["WifiMacFilterMac$i"]?.let { x.macs[i] = it }; m["wifihostname$i"]?.let { x.names[i] = it } } } }
            }
            "wlan/multi-basic-settings" -> {
                if (!multi || f["WifiRestart"] != "1") return err(100005, next())
                val rows = root.kids().single { it.nodeName == "Ssids" }.kids().map { it.map() }
                val fields = listOf("Index", "WifiEnable", "WifiSsid", "WifiMac", "WifiBroadcast", "WifiAuthmode", "WifiWpaencryptionmodes", "WifiWepKeyIndex", "wifiguestofftime")
                if (rows.any { m -> m.keys.toList() != fields || nets.none { it.index == m["Index"] } || m["WifiSsid"].isNullOrEmpty() }) return err(100005, next())
                apply { wifiRestarts++; for (m in rows) nets.first { it.index == m["Index"] }.apply { on = m["WifiEnable"] == "1"; ssid = m["WifiSsid"]!!; broadcast = m["WifiBroadcast"]!!; auth = m["WifiAuthmode"]!!; check(m["wifiguestofftime"] == guestTime) } }
            }
            "wlan/basic-settings" -> if (f.keys.toList() != listOf("WifiSsid", "WifiHide", "WifiRestart")) err(100005, next()) else apply { nets[0].ssid = f["WifiSsid"]!!; hide = f["WifiHide"]!!; if (f["WifiRestart"] == "1") wifiRestarts++ }
            "wlan/security-settings" -> if (multi) err(100002, next()) else if (f.keys.toList() != listOf("WifiAuthmode", "WifiWepKey1", "WifiWpaencryptionmodes", "WifiBasicencryptionmodes", "WifiWpapsk", "WifiRestart")) err(100005, next())
                else apply { nets[0].auth = f["WifiAuthmode"]!!; nets[0].psk = f["WifiWpapsk"]!!; if (f["WifiRestart"] == "1") wifiRestarts++ }
            else -> err(100002, next())
        }
    }

    private fun type() = when (signIn) { "plain" -> "0"; "after-change" -> "3"; else -> "4" }
    /** The session number changes at sign-in, and the router gives two tokens at once. */
    private fun signedIn(old: String, reply: (List<Pair<String, String>>) -> SimReply): SimReply {
        wrong = 0; takeOver(); sessions.remove(old)
        val s = rnd("sess"); val a = rnd("one"); val b = rnd("two"); sessions[s] = arrayListOf(a, b); session = s
        return reply(listOf("Set-Cookie" to "SessionID=$s; path=/; HttpOnly", "__RequestVerificationTokenone" to a, "__RequestVerificationTokentwo" to b))
    }

    private fun get(path: String, live: Boolean): SimReply {
        when (path) {
            "user/state-login" -> return xml(t("State" to if (live) 0 else -1, "Username" to "", "password_type" to type()) + if (signIn == "b310") t("extern_password_type" to 0) else "")
            "device/basic_information" -> return xml(t("productfamily" to "LTE", "classify" to "cpe", "multimode" to 0, "devicename" to "B535-232"))
        }
        if (!live) return err(100003)
        return when (path) {
            "device/information" -> xml(t("DeviceName" to "B535-232", "SerialNumber" to "X", "HardwareVersion" to "WL1B535M", "SoftwareVersion" to "11.0.2.2", "WebUIVersion" to "WEBUI", "uptime" to seconds + 50, "Classify" to "cpe", "workmode" to "LTE"))
            "monitoring/status" -> xml(t("ConnectionStatus" to connection, "WifiConnectionStatus" to "", "WanIPAddress" to "10.20.30.40", "PrimaryDns" to "62.241.198.245", "SecondaryDns" to "62.241.198.246", "CurrentWifiUser" to 2))
            "monitoring/traffic-statistics" -> xml(t("CurrentConnectTime" to seconds, "CurrentUpload" to 244020, "CurrentDownload" to downloaded, "CurrentDownloadRate" to 250000, "CurrentUploadRate" to 1000, "TotalUpload" to 90688300183, "TotalDownload" to 250205129647 + downloaded, "TotalConnectTime" to 10613008, "showtraffic" to 1))
            "monitoring/month_statistics" -> xml(t("CurrentMonthDownload" to 5_000_000_000 + downloaded, "CurrentMonthUpload" to 700_000_000, "MonthDuration" to 864000, "MonthLastClearTime" to "2026-12-1", "CurrentDayUsed" to 300_000_000))
            "lan/HostInfo" -> if (!lanHosts) err(100002) else xml("<Hosts>" + hosts.joinToString("") { h -> "<Host>" + t("InterfaceType" to if (h.wired) "Ethernet" else "Wireless", "Active" to if (h.active) 1 else 0, "MacAddress" to h.mac, "HostName" to h.name, "IpAddress" to h.ip, "AssociatedSsid" to if (h.wired) "" else "SSID-1", "AddressSource" to "DHCP") + "</Host>" } + "</Hosts>")
            "wlan/host-list" -> xml("<Hosts>" + hosts.filter { it.active && !it.wired }.joinToString("") { h -> "<Host>" + t("MacAddress" to h.mac, "HostName" to h.name, "IpAddress" to h.ip, "AssociatedSsid" to "SSID-1") + "</Host>" } + "</Hosts>")
            "wlan/multi-macfilter-settings" -> if (filterEx) err(100002) else xml("<Ssids>" + filters.joinToString("") { f -> "<Ssid>" + t("Index" to f.index, "WifiMacFilterStatus" to f.mode) + (0..3).joinToString("") { t("WifiMacFilterMac$it" to f.macs[it], "wifihostname$it" to f.names[it]) } + "</Ssid>" } + "</Ssids>")
            "wlan/multi-macfilter-settings-ex" -> if (!filterEx) err(100002) else xml(t("enable" to 1, "wifimacfilterstatus" to 2) + "<Ssids><Ssid>" + t("Index" to 0) + "<wifimacblacklist>" + t("WifiMacFilterMac0" to "AA:BB:CC:00:00:03", "wifihostname0" to "Old-Laptop") + "</wifimacblacklist><wifimacwhitelist/></Ssid></Ssids>")
            "wlan/basic-settings" -> xml(t("WifiSsid" to nets[0].ssid, "WifiChannel" to 9, "WifiHide" to hide, "WifiCountry" to "ALL", "WifiMode" to "b/g/n", "WifiEnable" to 1, "wifibandwidth" to 0, "WifiRestart" to 0))
            "wlan/multi-basic-settings" -> if (!multi) err(100002) else xml("<Ssids>" + nets.joinToString("") { "<Ssid>" + t("Index" to it.index, "WifiEnable" to if (it.on) 1 else 0, "WifiSsid" to it.ssid, "WifiMac" to "02:00:00:00:00:0${it.index}", "WifiBroadcast" to it.broadcast, "WifiAuthmode" to it.auth, "WifiWpaencryptionmodes" to "AES", "WifiWepKeyIndex" to 1,
                "wifiguestofftime" to it.guestTime, "wifiisguestnetwork" to if (it.guest) 1 else 0, "WifiWpapsk" to "********", "ID" to "x${it.index}") + "</Ssid>" } + "</Ssids>")
            "wlan/security-settings" -> if (multi) err(100002) else xml(t("WifiAuthmode" to nets[0].auth, "WifiBasicencryptionmodes" to "NONE", "WifiWpaencryptionmodes" to "AES", "WifiWepKey1" to "", "WifiWpapsk" to nets[0].psk, "WifiRestart" to 0))
            else -> SimReply("<!DOCTYPE html><html><body>home</body></html>")
        }
    }
}
