package ra.sim

import ra.*
import java.util.Base64

/**
 * A Huawei HG8145V5 as people with a real one describe it: one session, a lock after three wrong passwords, a number for each change
 * that works once, a filter that can be off with old entries in it, and pages that some accounts don't get.
 * [front] is the other server that answers on the plain address with one page for everything.
 */
class HuaweiFiberSim(val namesOnPage: Boolean = true, val byAddress: Boolean = false) : Sim() {
    var user = "owner"; var password = "test-pass-1"; var signIns = 0; var bad = 0; var lockLeft = 0; var held = false; var ignoreWrites = false; var refuseWrite = 0; var hasty = 0; var restarts = 0; var dropAfter = false
    val shut = HashSet<String>(); val gone = HashSet<String>(); val writes = ArrayList<Pair<String, Map<String, String>>>(); var trespass = 0
    private var sid = ""; private var n = 100; private val once = HashMap<String, String>(); private var login = ""
    val open get() = sid.isNotEmpty()
    fun takeOver() { sid = "" }

    class Wifi(var name: String, var on: String, var shown: String, var beacon: String, var key: String, var wps: String = "0")
    val wifi = sortedMapOf(1 to Wifi("بيت & Home", "1", "1", "WPAand11i", "home <pass>+1"), 2 to Wifi("Provider_Free", "1", "1", "Basic", ""), 3 to Wifi("Guest", "0", "1", "11i", "third-pass"), 5 to Wifi("بيت 5", "1", "1", "11i", "home <pass>+5"))
    class Band(var channel: String, var auto: String, var width: String)
    val band = mapOf("2.4" to Band("6", "1", "0"), "5" to Band("44", "0", "3")); var master = "1"
    class Rule(val at: String, val mac: String, val ssid: String?)
    var wifiOn = "0"; var wifiMode = "0"; val wifiRules = ArrayList<Rule>(); var cableOn = "0"; var cableMode = "0"; val cableRules = ArrayList<Rule>()
    var got = 5_000_000_000L
    private val hosts = listOf(listOf("192.168.100.10", "3c:5a:b4:00:00:10", "SSID5", "Online", "WIFI", "تليفون ماما"), listOf("192.168.100.11", "da:a1:19:00:00:11", "SSID1", "Online", "WIFI", "--"), listOf("192.168.100.20", "00:1a:2b:00:00:20", "LAN2", "Online", "ETH", "tv"), listOf("192.168.100.12", "3c:5a:b4:00:00:12", "SSID1", "Offline", "WIFI", "old tablet"))

    private fun esc(s: String) = s.toByteArray().joinToString("") { b -> val c = b.toInt() and 255; if (c.toChar().isLetterOrDigit() && c < 128) c.toChar().toString() else "\\x%02x".format(c) }
    private fun thing(name: String, vararg a: String) = "new $name(" + a.joinToString(",") { "\"${esc(it)}\"" } + "),"
    private fun says(name: String, fields: String) = if (namesOnPage) "function $name($fields) { this.x = 1; }\n" else ""
    private fun signIn() = "<html><head><title></title></head><script>var ProductName = 'HG8145V5'; var FailStat = '0'; var LoginTimes = '$bad'; var ModeCheckTimes = '0'; var LockLeftTime = '$lockLeft'; var errloginlockNum = '3'; var SSLPort = '80';\nfunction GetRandCnt() { return ajax('/asp/GetRandCount.asp'); }</script><input id=\"txt_Username\"><input id=\"txt_Password\" type=\"password\"></html>"
    private fun away() = SimReply("<html><head><title>Waiting...</title></head><script>var pageName = '/'; top.location.replace(pageName);</script></html>", 403)
    private val lan = "InternetGatewayDevice.LANDevice.1"; private val safety = "InternetGatewayDevice.X_HW_Security"

    override fun handle(r: SimRequest): SimReply {
        val path = r.path.trimStart('/')
        if (path == "") return SimReply(signIn())
        if (path == "asp/GetRandCount.asp") { login = "a1b2c3d4e5f6%04d".format(++n); return SimReply("\uFEFF$login\r\n") }
        if (path == "login.cgi") return login(r)
        val mine = if (byAddress) open else open && r.header("Cookie").orEmpty().contains("sid=$sid")
        if (!mine || hasty > 0) { if (hasty > 0) hasty--; return away() }
        if (path == "html/ssmp/common/GetRandToken.asp") return SimReply("\uFEFF" + number("any"))
        if (path == "logout.cgi") { sid = ""; return SimReply("") }
        if (path.endsWith(".cgi")) return act(path, r)
        if (path in shut) { trespass++; return away() }
        if (path in gone) return SimReply("", 404)
        return page(path, r)?.let { SimReply(it) } ?: SimReply("", 404)
    }
    private fun number(page: String) = "ffeeddccbbaa%06d".format(++n).also { once[page] = it }
    private fun hidden(page: String) = "<input type=\"hidden\" name=\"onttoken\" id=\"hwonttoken\" value=\"${number(page)}\">"

    private fun login(r: SimRequest): SimReply {
        signIns++; val f = r.form
        if (f["x.X_HW_Token"] != login || login.isEmpty()) return away(); login = ""
        if (held || lockLeft > 0) return away()
        if (f["UserName"] != user || String(Base64.getDecoder().decode(f["PassWord"])) != password) { bad++; if (bad >= 3) lockLeft = 60; return away() }
        sid = "s${++n}"; bad = 0; val t = "<script>top.location.replace('index.asp');</script>"
        return if (byAddress) SimReply(t) else SimReply(t, headers = listOf("Set-Cookie" to "Cookie=sid=$sid:Language:english:id=1;path=/;HttpOnly"))
    }

    private fun page(path: String, r: SimRequest): String? = when (path) {
        "html/ssmp/deviceinfo/deviceinfo.asp" -> thing("stDeviceInfo", "InternetGatewayDevice.DeviceInfo", "48575443AAAAAAAA", "15AD.A", "V5R020C00S115", "HG8145V5", "", "", "02:00:5E:00:00:01", "EchoLife") + "var cpuUsed = '12%'; var memUsed = '44%'; var dev_uptime = '86400';"
        "html/bbsp/common/getWanDynamicData.asp" -> "function WanPPP(domain, ConnectionTrigger, MACAddress, Status, LastConnErr, RemoteWanInfo, Name, Enable, EnableLanDhcp, DstIPForwardingList, ConnectionStatus, Mode, IPAddress, Gateway, NATEnable, X_HW_NatType, dnsstr, Username, Password, Uptime, ServiceList) {}"
        "html/bbsp/common/getwanlist.asp" -> "\uFEFF" + thing("WanPPP", "$WAN.2", "AlwaysOn", "02:00:5E:00:00:01", "Connected", "ERROR_NONE", "", "2_TR069_R_VID_10", "1", "", "", "Connected", "IP_Routed", "10.0.0.9", "10.0.0.1", "1", "0", "10.0.0.1", "prov-user", "prov-pass", "7200", "TR069") +
            thing("WanPPP", "$WAN.1", "AlwaysOn", "02:00:5E:00:00:01", "Connected", "ERROR_NONE", "", "1_INTERNET_R_VID_20", "1", "", "", "Connected", "IP_Routed", "198.51.100.7", "198.51.100.1", "1", "0", "203.0.113.1,203.0.113.2", "line-user", "line-pass", "7200", "INTERNET")
        "html/bbsp/waninfo/waninfo.asp" -> thing("WANStats", "$WAN.2.Stats", "1", "10", "0", "0", "1", "20", "0", "0") + thing("WANStats", "$WAN.1.Stats", "1", "400000000", "0", "0", "1", "$got", "0", "0")
        "html/bbsp/common/GetLanUserDevInfo.asp" -> if (r.method != "POST") null else (hosts + hosts.take(1)).mapIndexed { i, h -> thing("USERDevice", "$lan.X_HW_UserDev.${i + 1}", h[0], h[1], h[2], "DHCP", "phone", h[3], h[4], "1:06", h[5], "1", "", "") }.joinToString("") + "new USERDevice(\"\",\"\",\"\")"
        "html/amp/wlaninfo/getassociateddeviceinfo.asp" -> thing("stAssociatedDevice", "$lan.WLANConfiguration.5.AssociatedDevice.1", "3C:5A:B4:00:00:10", "4000", "390", "433", "-52", "-90", "38", "80", "11ac") + thing("stAssociatedDevice", "$lan.WLANConfiguration.1.AssociatedDevice.1", "DA:A1:19:00:00:11", "60", "52", "72", "-71", "-90", "20", "60", "11n") + "null"
        "html/amp/common/wlan_list.asp" -> says("stIspWlan", "domain, SSID_IDX") + thing("stIspWlan", "x.1", "2") + thing("stWlanEnable", lan, master)
        "html/amp/wlanbasic/WlanBasic.asp" -> says("stWlan", "domain,name,enable,ssid,wlHide,DeviceNum,wmmEnable,BeaconType,BasicEncryptionModes,BasicAuthenticationMode,KeyIndex") + wifi.entries.joinToString("") { (i, w) ->
            thing("stWlan", "$lan.WLANConfiguration.$i", "ath$i", w.on, w.name, w.shown, "32", "1", w.beacon, "None", "OpenSystem", "1") + thing("stPreSharedKey", "$lan.WLANConfiguration.$i.PreSharedKey.1", w.key, "") + thing("stWpsPin", "$lan.WLANConfiguration.$i.WPS", "PushButton", w.wps) } + hidden(path)
        "html/amp/wlanadv/WlanAdvance.asp" -> says("stWlanWifi", "domain,name,enable,ssid,X_HW_Standard,Channel,TransmitPower,RegulatoryDomain,AutoChannelEnable,X_HW_HT20,PossibleChannels") + wifi.entries.joinToString("") { (i, w) -> val b = band.getValue(if (i <= 4) "2.4" else "5")
            thing("stWlanWifi", "$lan.WLANConfiguration.$i", "ath$i", w.on, w.name, if (i <= 4) "11bgn" else "11ac", b.channel, "100", "EG", b.auto, b.width, if (i <= 4) "1,2,3,4,5,6,7,8,9,10,11,12,13" else "36,40,44,48,52,56,60,64") } + hidden(path)
        "html/amp/wlaninfo/wlaninfo.asp" -> "var ChanInfo = '11,${band.getValue("5").channel}';"
        "html/bbsp/wlanmacfilter/wlanmacfilter.asp" -> "var enableFilter = '$wifiOn'; var Mode = '$wifiMode';" + wifiRules.joinToString("") { thing("stMacFilter", it.at, it.ssid!!, "a name", it.mac) } + "function f() { return new stMacFilter(\"\",\"\",\"\") }" + hidden(path)
        "html/bbsp/macfilter/macfilter.asp" -> "var enableFilter = '$cableOn'; var Mode = '$cableMode';" + cableRules.joinToString("") { thing("stMacFilter", it.at, it.mac, "a name") } + hidden(path)
        "html/ssmp/reset/reset.asp" -> "function Reboot() { Form.setAction('set.cgi?x=InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard&RequestFile=html/ssmp/reset/reset.asp'); }" + hidden(path)
        "asp/getMenuArray.asp" -> "[{name:\"Home\",url:\"html/ssmp/deviceinfo/deviceinfo.asp\"},{name:\"Filter\",url:\"html/bbsp/wlanmacfilter/wlanmacfilter.asp\"}]"
        else -> null
    }

    private fun act(path: String, r: SimRequest): SimReply {
        val file = r.query["RequestFile"] ?: ""; val f = r.form; val verb = path.substringAfterLast('/').removeSuffix(".cgi")
        if (f["x.X_HW_Token"] != once.remove(file)) return away()
        check(path.substringBeforeLast('/') == file.substringBeforeLast('/')) { "$path is not next to $file" }
        writes += "$verb ${r.query.filterKeys { it != "RequestFile" }.entries.joinToString("&") { "${it.key}=${it.value}" }}" to f - "x.X_HW_Token"
        if (writes.size == refuseWrite) return SimReply("<script>var ErrCode = \"0x1\";</script>")
        if (ignoreWrites) return SimReply("<script>var errorCode = '0x0';</script>")
        val x = r.query["x"]; fun net(k: String) = Regex("WLANConfiguration\\.(\\d+)").find(r.query[k].orEmpty())?.groupValues?.get(1)?.toInt()?.let { wifi[it] }
        when {
            verb == "add" && x == "$safety.WLANMacFilter" -> wifiRules += Rule("$x.${++n}", f["x.SourceMACAddress"]!!, f["x.SSIDName"]!!)
            verb == "add" && x == "$safety.MacFilter" -> cableRules += Rule("$x.${++n}", f["x.SourceMACAddress"]!!, null)
            verb == "del" -> { wifiRules.removeAll { it.at in f }; cableRules.removeAll { it.at in f } }
            x == safety -> { f["x.WlanMacFilterRight"]?.let { wifiOn = it }; f["x.MacFilterRight"]?.let { cableOn = it } }
            x != null && x.endsWith("ResetBoard") -> { restarts++; sid = "" }
            r.query["y"] == lan -> f["y.X_HW_WlanEnable"]?.let { master = it }
            "wlanadv" in path -> band.getValue(if (Regex("WLANConfiguration\\.(\\d+)").find(r.query["y"]!!)!!.groupValues[1].toInt() <= 4) "2.4" else "5").let { b -> f["y.Channel"]?.let { b.channel = it }; f["y.AutoChannelEnable"]?.let { b.auto = it }; f["y.X_HW_HT20"]?.let { b.width = it } }
            else -> { net("y")?.let { w -> f["y.SSID"]?.let { w.name = it }; f["y.Enable"]?.let { w.on = it }; f["y.SSIDAdvertisementEnabled"]?.let { w.shown = it }; f["y.BeaconType"]?.let { w.beacon = it } }; net("k")?.let { w -> f["k.PreSharedKey"]?.let { w.key = it } } }
        }
        if (dropAfter) { dropAfter = false; r.x.close(); throw IllegalStateException("the Wi-Fi restarted") }
        return SimReply("<script>var errorCode = '0x0';</script>")
    }

    /** What its plain address says: one page for every request, that only names the encrypted door. */
    class Front(private val port: () -> Int) : Sim() { override fun handle(r: SimRequest) = SimReply("<html><script>var SSLPort = '${port()}'; window.location = 'https://' + window.location.hostname + ':' + SSLPort;</script></html>".padEnd(3495)) }

    companion object { private const val WAN = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection" }
}
