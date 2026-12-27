package ra.sim

import ra.*
import java.security.MessageDigest

/** A DSL modem router with Realtek pages, after the pages of a TP-Link TD-W8961N v5. Without a session every address gives the same 151 bytes. */
class RealtekDslSim(val digest: Boolean = true) : Sim() {
    var user = "owner"; var password = "test-pass-1"; var signIns = 0; var mode = 0; val list = ArrayList<String>(); val posts = ArrayList<Map<String, String>>(); var full = false; var stuck = false; val gone = HashSet<String>(); private var sid = ""; private var n = 0
    fun drop() { sid = "" }
    private val on = listOf("3c:5a:b4:00:00:10" to "144", "da:a1:19:00:00:11" to "43.3"); private val leases = listOf(Triple("Phone <b>", "192.168.1.101", "3c:5a:b4:00:00:10"), Triple("tv", "192.168.1.102", "00:1a:2b:00:00:20"), Triple("", "192.168.1.103", "da:a1:19:00:00:11"))
    private fun md5(s: String) = MessageDigest.getInstance("MD5").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }
    private fun page(t: String) = SimReply(t, headers = listOf("Server" to "Virtual Web 0.9"))
    private val away = "<html><head><script language='javascript'>parent.location=\"/login.htm\"</script></head><body></body></html>".padEnd(151)
    override fun handle(r: SimRequest): SimReply {
        val p = r.path.trimStart('/')
        if (p == "login.htm") return page(if (digest) "<title>Router</title><script>function hex_md5(s){}</script><form action=/login.cgi method=POST name=cmlogin>Router Login <input type=text name=username><input type=password name=password><input type=hidden name=usernameEncrypt><input type=hidden name=passwordEncrypt></form>" else "<form action=\"/login.cgi\" method=\"POST\"><input type=\"text\" name=\"username\"><input type=\"password\" name=\"password\"></form>")
        if (p == "login.cgi") { signIns++; val f = r.form; val ok = if (digest) f["usernameEncrypt"] == md5(user) && f["passwordEncrypt"] == md5(password) && "password" !in f else f["username"] == user && f["password"] == password
            if (!ok || f["submit.htm?login.htm"] != "Send") return page(away); sid = "x${++n}"; return SimReply("<script>location='/index.htm'</script>", headers = listOf("Set-Cookie" to "SessionID=$sid; path=/")) }
        if (sid.isEmpty() || r.cookies["SessionID"] != sid) return page(away)
        if (p in gone) return SimReply("missing", 404)
        if (p == "form2WlAc.cgi") { val f = r.form; posts += f; check(f["submit.htm?wlactrl.htm"] == "Send"); val m = (f["mac"] ?: f["select"] ?: "").lowercase()
            if (stuck) return page("ok"); when { "addFilterMac" in f -> if (!full && m !in list) list += m; "setFilterMode" in f -> mode = f["wlanAcEnabled"]!!.toInt(); "deleteSelFilterMac" in f -> { check(f["totalNum"] == "${list.size}"); list -= m } }; return page("<html>ok</html>") }
        return when (p) {
            "status.htm" -> page("<table><tr><th>Upstream Speed</th><td>1148&nbsp;kbps</td></tr><tr><th>Downstream Speed</th><td>14607&nbsp;kbps</td></tr></table>")
            "wlstatbl.htm" -> page("<table><tr><th>MAC Address</th><th>Tx Packet</th></tr>\n<tr>\n" + on.joinToString("") { "<tr bgcolor=#b7b7b7><td><font size=2>${it.first}</td><td><font size=2>156027</td><td><font size=2>124141</td><td><font size=2>${it.second}</td><td><font size=2>no</td></tr>" } + "</tr></table>")
            "dhcptbl.htm" -> page("<table><tr><th>Name</th><th>IP Address</th></tr>" + leases.joinToString("") { "<TR>\n<TD bgcolor=\"#b7b7b7\">${it.first.replace("<", "&lt;").replace(">", "&gt;")}</TD>\n<TD>${it.second}</TD>\n<TD>${it.third}</TD>\n<TD>In 0 days</TD></TR>" } + "</table>")
            "wlactrl.htm" -> page("<select name=wlanAcEnabled></select>" + list.joinToString("") { "<input type=\"checkbox\" name=\"select\" value=\"$it\">" } + "<script>document.formWlAcAdd.wlanAcEnabled.selectedIndex = $mode;</script>")
            "menu.htm" -> page("<a href=status.htm>x</a><a href=wlbasic.htm>y</a>"); "wlbasic.htm" -> page("<form action=/form2WlanBasicSetup.cgi><input name=\"ssid\" value=\"Secret name\"></form>")
            else -> SimReply("missing", 404)
        }
    }
}

/** A router that nobody knows, with the open service that tells the state and the data of the line. */
class UnknownSim : Sim() {
    var down = 5_000_000_000L; var counts = true
    override fun handle(r: SimRequest): SimReply {
        val a = (r.header("SOAPAction") ?: "").substringAfter('#').trim('"'); fun x(vararg v: Pair<String, String>) = SimReply("<s:Envelope><s:Body>" + v.joinToString("") { "<${it.first}>${it.second}</${it.first}>" } + "</s:Body></s:Envelope>", type = "text/xml")
        return when {
            r.path == "/desc.xml" -> SimReply("<root><device><friendlyName>Serial 12345678</friendlyName><manufacturer>ACME CORP.</manufacturer><modelName>ADSL Modem</modelName><modelNumber>X1</modelNumber><serialNumber>12345678</serialNumber><serviceList>" + listOf("WANCommonInterfaceConfig" to "/c1", "WANPPPConnection" to "/c2").joinToString("") { "<service><serviceType>urn:schemas-upnp-org:service:${it.first}:1</serviceType><controlURL>${it.second}</controlURL></service>" } + "</serviceList></device></root>")
            a == "GetStatusInfo" -> x("NewConnectionStatus" to "Connected", "NewUptime" to "500"); a == "GetTotalBytesReceived" && counts -> x("NewTotalBytesReceived" to "$down"); a == "GetTotalBytesSent" && counts -> x("NewTotalBytesSent" to "1000000")
            a.isNotEmpty() -> SimReply("", 500); r.path == "/start.html" -> SimReply("<html><form action=\"/goform/enter\"><input name=\"pin\"></form></html>"); else -> SimReply("<html><script>top.location=\"/start.html\"</script></html>")
        }
    }
    fun gate(open: (java.net.URL) -> java.net.HttpURLConnection) = { _: String -> ra.net.Igd.open("$base/desc.xml", "127.0.0.1", open) }
}
