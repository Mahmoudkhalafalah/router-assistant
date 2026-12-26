package ra.sim

import ra.*
import ra.net.Crypto
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import javax.crypto.Cipher

typealias Fields = LinkedHashMap<String, String>
fun fields(vararg p: Pair<String, String>): Fields = linkedMapOf(*p)

/** Without this header, Java's small web server now and then cuts a connection before the reply is read. */
fun SimReply.closing() = SimReply(body, code, type, headers + ("Connection" to "close"))

/** What the ZTE simulators share: the XML of the newer pages. */
fun zteXml(objects: Map<String, List<Map<String, String>>>, encrypted: Map<String, List<String>> = emptyMap(), error: String = "SUCC"): String {
    fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#39;")
    return "<ajax_response_xml_root><IF_ERRORPARAM>SUCC</IF_ERRORPARAM><IF_ERRORTYPE>SUCC</IF_ERRORTYPE><IF_ERRORSTR>$error</IF_ERRORSTR><IF_ERRORID>0</IF_ERRORID>" + objects.entries.joinToString("") { (name, rows) ->
        "<$name>" + rows.joinToString("") { r -> "<Instance>" + r.entries.joinToString("") { "<ParaName>${it.key}</ParaName>" + if (it.value.isEmpty()) "<ParaValue/>" else "<ParaValue>${esc(it.value)}</ParaValue>" } + "</Instance>" } + "</$name>" +
            (encrypted[name]?.let { "<encode>${it.joinToString(",")}</encode>" } ?: "")
    } + "</ajax_response_xml_root>"
}

/**
 * A router with the newer ZTE pages. It gives data only for the page that is open, and refuses a change with a wrong
 * token, signature or missing field.
 *
 * [cousin]: an older model, with the plain device list, no radio settings and other internet pages.
 * [showsKey]: whether the login page holds the signing key. [signed]: whether changes need a signature.
 */
class ZteNewSim(val cousin: Boolean = false, val showsKey: Boolean = true, val signed: Boolean = true, val pageTokens: Boolean = true) : Sim() {
    var password = "test-pass-1"; var userName = "admin"
    var ignoreWrites = false; var locked = 0; var failures = 0; var signIns = 0; var steering = false; var restarts = 0
    /** The router answers these with an error. */
    val broken = HashSet<String>()
    val writes = ArrayList<Pair<String, Map<String, String>>>()
    private var sid: String? = null; private var pre = ""; private var challenge = ""; private var pageToken = ""; private var openView = ""; private var uptime = 90061L
    private val keys = KeyPairGenerator.getInstance("RSA").run { initialize(2048); generateKeyPair() }

    private fun ap(n: Int, rd: Int, ssid: String, on: String, sec: String) = fields("_InstID" to "DEV.WIFI.AP$n", "WLANViewName" to "DEV.WIFI.RD$rd", "ESSID" to ssid, "Enable" to on, "WebSecType" to sec, "BeaconType" to "11i", "11iAuthMode" to "PSKAuthentication",
        "ESSIDHideEnable" to "0", "MaxUserNum" to "32", "VapIsolationEnable" to "0")
    val aps = arrayListOf(ap(1, 1, "بيت & Home", "1", "WPA2_PSK_AES"), ap(2, 1, "Old guests", "0", "None"), ap(5, 2, "Home 5G", "1", "WPA2_PSK_AES"))
    val passwords = hashMapOf("AP1" to "home <pass>+1", "AP5" to "home-pass-5")
    private fun radio(n: Int, band: String, std: String, width: String) = fields("_InstID" to "DEV.WIFI.RD$n", "Band" to band, "Standard" to std, "BandWidth" to width, "RadioStatus" to "1", "Channel" to if (n == 1) "1" else "36", "AutoChannelEnabled" to "1", "SideBand" to "AboveControlChannel",
        "TxPower" to "100%", "CountryCode" to "EGI", "BasicDataRates" to "6,9,12", "OpDataRates" to "6,9,12,18", "11nMode" to "1", "GreenField" to "0", "UPLinkOFDMA" to "0", "SGIEnabled" to "0", "BeaconInterval" to "100", "PowerEnhance" to "0", "PreambleType" to "0", "RtsCts" to "2347")
    val radios = arrayListOf(radio(1, "2.4GHz", "b,g,n,ax", "20MHz"), radio(2, "5GHz", "a,n,ac,ax", "80MHz"))
    private val channels = listOf("2.4GHz" to "20MHz", "2.4GHz" to "40MHz").map { (b, w) -> fields("CountryCode" to "EGI", "Band" to b, "BandWidth" to w, "ChannelList" to (1..13).joinToString(",")) } +
        listOf("20MHz" to "36,40,44,48,52,56,60,64", "80MHz" to "36,40,44,48", "160MHz" to "36").map { (w, c) -> fields("CountryCode" to "EGI", "Band" to "5GHz", "BandWidth" to w, "ChannelList" to c) } + fields("CountryCode" to "USI", "Band" to "2.4GHz", "BandWidth" to "20MHz", "ChannelList" to "1,2,3")

    private fun station(ap: Int, name: String, ip: String, mac: String, rssi: String, rx: Long, tx: Long) = fields("_InstID" to "DEV.WIFI.AP$ap.AD1", "AliasName" to "DEV.WIFI.AP$ap", "SSIDName" to aps.first { it["_InstID"] == "DEV.WIFI.AP$ap" }["ESSID"]!!, "HostName" to name, "IPAddress" to ip, "MACAddress" to mac,
        "BAND" to "20MHz", "CurrentMode" to "11n", "RSSI" to rssi, "RxRate" to "65000", "TxRate" to "144000", "RXBytes" to "$rx", "TXBytes" to "$tx", "LinkTime" to "600")
    val stations = arrayListOf(station(1, "تليفون ماما", "192.168.1.10", "3c:5a:b4:00:00:10", "-59", 1000, 4294960000), station(5, "", "192.168.1.11", "da:a1:19:00:00:11", "-71", 2000, 3000))
    val cables = arrayListOf(fields("AliasName" to "LAN1", "HostName" to "tv", "IPAddress" to "192.168.1.20", "MACAddress" to "00:1a:2b:00:00:20"))
    private val leases = listOf(
        fields("HostName" to "laptop-lease", "IPAddr" to "192.168.1.11", "MACAddr" to "da:a1:19:00:00:11", "PhyPortName" to "SSID5", "ExpiredTime" to "3600"),
        fields("HostName" to "old-printer", "IPAddr" to "192.168.1.21", "MACAddr" to "00:1a:2b:00:00:21", "PhyPortName" to "LAN2", "ExpiredTime" to "60"),
        fields("HostName" to "tablet", "IPAddr" to "192.168.1.12", "MACAddr" to "3c:5a:b4:00:00:12", "PhyPortName" to "SSID1", "ExpiredTime" to "7200"),
        fields("HostName" to "expired", "IPAddr" to "", "MACAddr" to "3c:5a:b4:00:00:13", "PhyPortName" to "SSID1", "ExpiredTime" to "0"))
    val modes = arrayListOf(fields("_InstID" to "DEV.WIFI.AP1", "ACLPolicy" to "Disabled"), fields("_InstID" to "DEV.WIFI.AP2", "ACLPolicy" to "Disabled"), fields("_InstID" to "DEV.WIFI.AP5", "ACLPolicy" to "Ban"))
    val rules = arrayListOf(fields("_InstID" to "DEV.ACL3", "Name" to "جار", "Interface" to "DEV.WIFI.AP5", "MACAddress" to "3c:5a:b4:00:00:99"))
    private val wan = arrayListOf(
        fields("WANCName" to "voip", "TransType" to "DHCP", "ConnStatus" to "Connected", "ConnError" to "ERROR_NONE", "IPAddress" to "10.1.2.3", "UpTime" to "41000", "RxBytes" to "5", "TxBytes" to "5"),
        fields("WANCName" to "WAN_internet", "TransType" to "PPPoE", "ConnStatus" to "Connected", "ConnError" to "ERROR_NONE", "IPAddress" to "198.51.100.7", "DNS1" to "203.0.113.1", "DNS2" to "0.0.0.0", "DNS3" to "", "UpTime" to "41156", "RxBytes" to "1047570029", "TxBytes" to "421251352", "UserName" to "private-line-name"))

    fun advance(seconds: Long) = synchronized(this) {
        uptime += seconds
        for (s in stations) { s["RXBytes"] = "${(s["RXBytes"]!!.toLong() + seconds * 1000) % 4294967296L}"; s["TXBytes"] = "${(s["TXBytes"]!!.toLong() + seconds * 9000) % 4294967296L}"; s["LinkTime"] = "${s["LinkTime"]!!.toLong() + seconds}" }
        wan[1]["RxBytes"] = "${wan[1]["RxBytes"]!!.toLong() + seconds * 9000}"
    }
    /** Someone signs in from another phone. */
    fun takeOver() { sid = "someone-else"; pageToken = "" }

    private val login = SimReply("<!DOCTYPE html><html><head><title>login</title></head><body>Please sign in</body></html>")
    private val timeout = SimReply(zteXml(emptyMap(), error = "SessionTimeout"), type = "text/xml")

    override fun handle(r: SimRequest) = answer(r).closing()
    private fun answer(r: SimRequest): SimReply {
        val tag = r.query["_tag"]; val mine = sid != null && r.cookies["SID"] == sid
        if (r.path != "/") return SimReply("", 404)
        when (r.query["_type"]) {
            null -> {
                val pem = "-----BEGIN PUBLIC KEY-----\n" + Crypto.b64(keys.public.encoded).chunked(64).joinToString("\n") + "\n-----END PUBLIC KEY-----"
                return SimReply("<html><head><title>${if (cousin) "ZXHN H288A" else "&#70;8748Q"}</title></head><script>var pubKey = \"${if (showsKey) pem.replace("\n", "\\n") else ""}\";</script></html>")
            }
            "loginData" -> return when (tag) {
                "login_entry" -> if (r.method == "GET") { if (!mine) pre = Crypto.digits(12); SimReply("{\"lockingTime\":$locked,\"loginErrMsg\":\"\",\"promptMsg\":\"\",\"sess_token\":\"${if (mine) pageToken.ifEmpty { newToken() } else pre}\"}", type = "application/json") } else signIn(r)
                "login_token" -> { challenge = Crypto.digits(8); SimReply("<ajax_response_xml_root>$challenge</ajax_response_xml_root>", type = "text/xml") }
                "logout_entry" -> if (r.method == "POST" && mine && r.form["IF_LogOff"] == "1" && r.form["_sessionTOKEN"] == pageToken) { sid = null; SimReply("{}") } else SimReply("bad", 400)
                else -> SimReply("", 404)
            }
            "menuView" -> {
                if (!mine) return login
                if (tag !in served.keys) return SimReply("", 404)
                openView = tag!!; newToken()
                return SimReply("<div>page" + (if (tag == "rebootAndReset") " <button id=\"Btn_restart\">Restart</button>" else "") + "</div>" + if (pageTokens) "<script>_sessionTmpToken = \"${pageToken.map { "\\x%02x".format(it.code) }.joinToString("")}\";</script>" else "")
            }
            "menuData" -> {
                if (!mine) return if (cousin) timeout else login
                if (tag in broken) return SimReply(zteXml(emptyMap(), error = "FAIL"))
                if (tag !in served[openView].orEmpty()) return timeout
                return if (r.method == "POST") write(r, tag!!) else data(tag!!, r)
            }
        }
        return SimReply("", 404)
    }
    private fun newToken(): String { pageToken = "T" + Crypto.digits(20); return pageToken }

    private fun signIn(r: SimRequest): SimReply {
        signIns++
        if (locked > 0) return SimReply("{\"lockingTime\":$locked,\"loginErrMsg\":\"\",\"promptMsg\":\"locked\"}")
        val ok = r.form["action"] == "login" && r.form["_sessionTOKEN"] == pre && r.form["Username"] == userName && r.form["Password"] == Crypto.sha256Hex(password + challenge) && challenge.isNotEmpty()
        challenge = ""
        if (!ok) { failures++; return SimReply("{\"lockingTime\":0,\"loginErrMsg\":\"The user information is error\",\"login_need_refresh\":false}") }
        sid = Crypto.digits(24); pre = ""
        return SimReply("{\"lockingTime\":0,\"loginErrMsg\":\"\",\"login_need_refresh\":true}", headers = listOf("Set-Cookie" to "SID=$sid; path=/; HttpOnly"))
    }

    private val served: Map<String, List<String>> = if (cousin) mapOf(
        "statusMgr" to listOf("devmgr_statusmgr_lua.lua"), "localNetStatus" to listOf("accessdev_ssiddev_lua.lua", "accessdev_landevs_lua.lua"), "ethWanStatus" to listOf("wan_internet_lua.lua"), "dslWanStatus" to listOf("dsl_interface_status_lua.lua"),
        "wlanBasic" to listOf("wlan_wlansssidconf_lua.lua"), "wlanAdvanced" to listOf("wlan_macfilteraclpolicy_lua.lua", "wlan_macfilterrule_lua.lua"), "rebootAndReset" to listOf("devmgr_restartmgr_lua.lua"))
    else mapOf(
        "statusMgr" to listOf("devmgr_statusmgr_lua.lua"), "localNetStatus" to listOf("wlan_wlanstatus_lua.lua", "wlan_client_stat_lua.lua", "accessdev_landevs_lua.lua"), "ethWanStatus" to listOf("wan_internetstatus_lua.lua"), "lanMgrIpv4" to listOf("Localnet_LanMgrIpv4_DHCPHostInfo_lua.lua"),
        "wlanBasic" to listOf("wlan_wlansssidconf_lua.lua", "wlan_wlanbasicadconf_lua.lua"), "wlanAdvanced" to listOf("wlan_macfilteraclpolicy_lua.lua", "wlan_macfilterrule_lua.lua"), "wps" to listOf("wlan_wps_lua.lua"), "rebootAndReset" to listOf("devmgr_restartmgr_lua.lua"))

    private fun forPage(s: String) = aes(true, pageToken, pageToken.reversed(), s.toByteArray().let { it.copyOf((it.size + 15) / 16 * 16) }).let(Crypto::b64)
    private fun aes(enc: Boolean, k: String, iv: String, b: ByteArray) = Crypto.aesCbc(enc, Crypto.sha256(k), Crypto.sha256(iv).copyOf(16), b, "NoPadding")

    private fun data(tag: String, r: SimRequest): SimReply {
        val o = LinkedHashMap<String, List<Map<String, String>>>(); val enc = HashMap<String, List<String>>()
        when (tag) {
            "devmgr_statusmgr_lua.lua" -> { o["OBJ_DEVINFO_ID"] = listOf(fields("_InstID" to "IGD", "ModelName" to if (cousin) "H288A" else "F8748Q", "HardwareVer" to "V2.0", "SoftwareVer" to "V2.0.10P1N6B")); o["OBJ_CPUMEMUSAGE_ID"] = listOf(fields("CpuUsage1" to "4", "CpuUsage2" to "2", "MemUsage" to "36")); o["OBJ_POWERONTIME_ID"] = listOf(fields("PowerOnTime" to "$uptime")) }
            "wlan_client_stat_lua.lua" -> o["OBJ_WLAN_AD_ID"] = stations
            "accessdev_ssiddev_lua.lua" -> { o["OBJ_ACCESSDEV_ID"] = stations.map { s -> s.filterKeys { it in setOf("HostName", "IPAddress", "MACAddress", "AliasName") } }; o["OBJ_WLANAP_ID"] = aps.map { a -> a.filterKeys { it == "_InstID" || it == "ESSID" } } }
            "accessdev_landevs_lua.lua" -> o["OBJ_ACCESSDEV_ID"] = cables
            "Localnet_LanMgrIpv4_DHCPHostInfo_lua.lua" -> o["OBJ_DHCPHOSTINFO_ID"] = leases
            "wlan_wlanstatus_lua.lua" -> { o["OBJ_WLANAP_ID"] = aps; o["OBJ_WLANSETTING_ID"] = radios.map { fields("_InstID" to it["_InstID"]!!, "Band" to it["Band"]!!) }; o["OBJ_WLANCONFIGDRV_ID"] = aps.map { a -> val rd = radios.first { it["_InstID"] == a["WLANViewName"] }; fields("_InstID" to a["_InstID"]!!, "RealRF" to a["Enable"]!!, "ChannelInUsed" to if (rd["AutoChannelEnabled"] == "1" && rd["Band"] == "2.4GHz") "11" else rd["Channel"]!!, "BandWidthInUsed" to rd["BandWidth"]!!) } }
            "wlan_wlansssidconf_lua.lua" -> { o["OBJ_WLANAP_ID"] = aps; o["OBJ_WLANPSK_ID"] = passwords.map { (k, v) -> fields("_InstID" to "DEV.WIFI.$k.PSK1", "KeyPassphrase" to forPage(v)) }; o["OBJ_MAP_MASTER_ID"] = listOf(fields("EnBandSteer" to if (steering) "1" else "0")); if (cousin) enc["OBJ_WLANPSK_ID"] = listOf("KeyPassphrase") }
            "wlan_wlanbasicadconf_lua.lua" -> { o["OBJ_WLANSETTING_ID"] = radios; o["OBJ_CHANNEL_ID"] = channels }
            "wlan_macfilteraclpolicy_lua.lua" -> o["OBJ_WLANAP_ID"] = modes
            "wlan_macfilterrule_lua.lua" -> o["OBJ_ACLCFG_ID"] = rules
            "wlan_wps_lua.lua" -> o["OBJ_WPS_ID"] = listOf(fields("_InstID" to "DEV.WIFI.AP1.WPS", "Enable" to "1", "WPSMode" to "0"), fields("_InstID" to "DEV.WIFI.AP5.WPS", "Enable" to "0", "WPSMode" to "0"))
            "wan_internetstatus_lua.lua", "wan_internet_lua.lua" -> { if (r.query["TypeUplink"] != "2" || r.query["pageType"] != "1") return SimReply("", 404); o["ID_WAN_COMFIG"] = if (cousin) wan.map { w -> w.filterKeys { "Bytes" !in it } } else wan }
            "dsl_interface_status_lua.lua" -> o["OBJ_DSLINTERFACE_ID"] = listOf(fields("Status" to "Up", "Upstream_current_rate" to "10240", "Downstream_current_rate" to "61440"))
            else -> return timeout
        }
        return SimReply(zteXml(o, enc), type = "text/xml")
    }

    private fun unRsa(s: String) = Cipher.getInstance("RSA/ECB/PKCS1Padding").run { init(Cipher.DECRYPT_MODE, keys.private as RSAPrivateKey); String(doFinal(Crypto.unb64(s))) }
    private fun fail(why: String): SimReply { println("simulator refused: $why"); return SimReply(zteXml(emptyMap(), error = "FAIL")) }

    private fun write(r: SimRequest, tag: String): SimReply {
        val f = r.form
        if ('+' in r.body) return fail("spaces sent as +")
        if (signed) { val c = r.header("Check") ?: return fail("no signature"); if (unRsa(c) != Crypto.sha256Hex(r.body)) return fail("bad signature") }
        if (f["_sessionTOKEN"] != pageToken || !r.body.endsWith("&_sessionTOKEN=$pageToken") || !r.body.startsWith("IF_ACTION=")) return fail("bad token")
        writes += tag to f; val action = f["IF_ACTION"]; pageToken = ""
        val ok = SimReply(zteXml(emptyMap()), type = "text/xml")
        when (tag) {
            "devmgr_restartmgr_lua.lua" -> { if (action != "Restart" || "Btn_restart" !in f) return fail("bad restart"); restarts++; sid = null; uptime = 0 }
            "wlan_macfilterrule_lua.lua" -> {
                if (listOf("_InstID", "MACAddress", "Name", "Interface").any { it !in f } || modes.none { it["_InstID"] == f["Interface"] }) return fail("missing field")
                val i = rules.indexOfFirst { it["_InstID"] == f["_InstID"] }
                when {
                    action == "Delete" && i >= 0 && rules[i]["MACAddress"] == f["MACAddress"] -> if (!ignoreWrites) rules.removeAt(i)
                    action == "Apply" && f["_InstID"] == "-1" -> { if (f["Name"]!!.toByteArray().size !in 1..30 || !Regex("([0-9a-f]{2}:){5}[0-9a-f]{2}").matches(f["MACAddress"]!!)) return fail("bad rule"); if (!ignoreWrites) rules += fields("_InstID" to "DEV.ACL${(rules.maxOfOrNull { it["_InstID"]!!.removePrefix("DEV.ACL").toInt() } ?: 0) + 1}", "Name" to f["Name"]!!, "Interface" to f["Interface"]!!, "MACAddress" to f["MACAddress"]!!) }
                    else -> return fail("unknown rule")
                }
            }
            "wlan_macfilteraclpolicy_lua.lua" -> {
                if (action != "Apply" || f["_InstNum"] != "${modes.size}" || modes.indices.any { f["_InstID_$it"] != modes[it]["_InstID"] || f["ACLPolicy_$it"] !in setOf("Ban", "Allow", "Disabled") }) return fail("bad modes")
                if (!ignoreWrites) modes.forEachIndexed { i, m -> m["ACLPolicy"] = f["ACLPolicy_$i"]!! }
            }
            "wlan_wlansssidconf_lua.lua" -> {
                val a = aps.firstOrNull { it["_InstID"] == f["_InstID"] } ?: return fail("unknown network"); val id = a["_InstID"]!!.removePrefix("DEV.WIFI.")
                if (action != "Apply" || f["Enable"] !in setOf("0", "1")) return fail("bad switch")
                if ("ESSID" in f) {
                    if (a.keys.any { it !in f && it != "WLANViewName" } || f["_WEPCONIG"] != "N") return fail("missing field")
                    if (f["_PSKCONIG"] == "Y") {
                        if (f["_InstID_PSK"] != "DEV.WIFI.$id.PSK1") return fail("bad password ID")
                        val (k, iv) = unRsa(f["encode"] ?: return fail("no encode")).split("+")
                        val p = String(aes(false, k, iv, Crypto.unb64(f["KeyPassphrase"]!!)).dropLastWhile { it == 0.toByte() }.toByteArray())
                        if (p.length !in 8..63) return fail("bad password"); if (!ignoreWrites) passwords[id] = p
                    }
                    if (!ignoreWrites) for (n in a.keys) if (n in f) a[n] = f[n]!!
                }
                if (!ignoreWrites) a["Enable"] = f["Enable"]!!
            }
            "wlan_wlanbasicadconf_lua.lua" -> {
                val x = radios.firstOrNull { it["_InstID"] == f["_InstID"] } ?: return fail("unknown radio")
                if (action != "Apply" || x.keys.any { it !in f && it !in setOf("RadioStatus", "RtsCts", "SideBand") } || "Wifi1Block" !in f) return fail("missing field")
                if (f["AutoChannelEnabled"] == "1" != (f["Channel"] == "NULL")) return fail("bad channel")
                if (!ignoreWrites) for (n in x.keys) if (n in f && f[n] != "NULL") x[n] = f[n]!!
            }
            else -> return fail("unknown change")
        }
        return ok
    }
}
