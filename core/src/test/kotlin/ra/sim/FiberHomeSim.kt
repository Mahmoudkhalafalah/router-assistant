package ra.sim

import ra.*
import ra.net.Crypto

/**
 * A FiberHome HG6145F3 as its own pages know it. [account] is what the sign-in belongs to: 1 for the ordinary one, 2 for the
 * administrator's. [strict] is the web server that a first check on a real HG6145F3 showed on 27 December 2026: only HTTPS, a home page of
 * 2518 bytes that names /plugins/polyfill.min.js, and short refusals for all it doesn't know. Whether it also wants to see where a request
 * comes from is not known, so here it does. The filter pages are only in the administrator's menu, so asking for them with the ordinary account counts as [trespass].
 */
class FiberHomeSim(var account: Int = 1, val profile: String = "EG_TELECOM", val model: String = "HG6145F3", val oldKey: Boolean = false, val strict: Boolean = false) : Sim() {
    var user = "owner"; var password = "test-pass-1"; var signIns = 0; var failures = 0; var ignoreWrites = false; var busy = false; var steering = false; var mesh = false; var trespass = 0; var restarts = 0; var pon = 5_000_000_000L
    val writes = ArrayList<Map<String, String>>(); val lacks = HashSet<String>()
    private var random = "x".repeat(6) + "6HTTa1234567bLVL" + "y".repeat(7); private var signedIn = false; private var number = "0"
    private val key get() = if (oldKey) "opqrstuvwxyz{|}~".toByteArray() else random.substring(6, 22).toByteArray()
    fun seal(s: String) = Crypto.hex(Crypto.aesCbc(true, key, key, s.toByteArray())).uppercase()
    private fun open(s: String) = String(Crypto.aesCbc(false, key, key, Crypto.unhex(s)))
    fun takeOver() { signedIn = false }
    fun advance(seconds: Long) = synchronized(this) { pon += seconds * 100_000 }
    val open get() = signedIn

    class Wifi(var name: String, var on: Boolean, var beacon: String, var cipher: String, var pass: String, var shown: String = "1", var rekey: String = "3600", var steer: Boolean = false)
    val wifi2 = mutableListOf(Wifi("بيت & Home", true, "WPA/WPA2", "TKIPandAESEncryption", "home <pass>+1"), Wifi("Guest", false, "None", "", ""), Wifi("Three", false, "11i", "AESEncryption", "third-pass"), Wifi("Old", false, "Basic", "", ""))
    val wifi5 = mutableListOf(Wifi("بيت 5", true, "WPA2/WPA3", "AESEncryption", "home <pass>+5"), Wifi("Six", false, "11i", "AESEncryption", "sixth-pass"))
    val radio2 = fields("Standard" to "ax", "X_FH_ChannelWidth" to "2", "Channel" to "0", "RadioEnabled" to "1", "X_FH_SGI" to "4", "RegulatoryDomain" to "EG", "AutoChannelEnable" to "1", "index" to "1")
    val radio5 = fields("Standard" to "ax", "X_FH_ChannelWidth" to "3", "Channel" to "44", "RadioEnabled" to "1", "X_FH_SGI" to "4", "X_FH_GuardInterval" to "1", "RegulatoryDomain" to "EG", "AutoChannelEnable" to "0", "index" to "5", "X_FH_DFSChannelList" to "52,56")
    var shared = Wifi("بيت", true, "11i", "AESEncryption", "shared-pass-1")
    var wps = "0"
    var filterOn = "0"; var filterMode = "black"; val rules = ArrayList<LinkedHashMap<String, String>>(); private var next = 1
    fun rule(mac: String, on: String = "1", from: String = "00:00", to: String = "23:59") { rules += fields("ipv4_mac_filter_index" to "${next++}", "MAC" to mac, "TimeStart" to from, "TimeStop" to to, "Enable" to on) }
    private fun host(name: String, mac: String, ip: String, port: String, vararg more: Pair<String, String>) = fields("HostName" to name, "MACAddress" to mac, "IPAddress" to ip, "InterfaceType" to if ("WLAN" in port) "802.11" else "Ethernet", "Layer2Interface" to "InternetGatewayDevice.LANDevice.1.$port",
        "Active" to "1", "AddressSource" to "DHCP", "LeaseTimeRemaining" to "3600", "ParentMac" to "02:00:5E:00:00:01", "DeviceType" to "Unknown", "flag" to "1", "ClientUpTime" to "4000", "Tx_rate" to "433000", "rx_rate" to "390000", "rssi" to "-52", "UpSpeed" to "0", "DownSpeed" to "0").also { it.putAll(more) }
    val hosts = mutableListOf(host("تليفون ماما", "3c:5a:b4:00:00:10", "192.168.1.10", "WLANConfiguration.5"), host("unknown", "da:a1:19:00:00:11", "192.168.1.11", "WLANConfiguration.1", "rssi" to "-71", "Tx_rate" to "72000"),
        host("tv", "00:1a:2b:00:00:20", "192.168.1.20", "LANEthernetInterfaceConfig.2", "rssi" to "0", "Tx_rate" to "0"), host("old tablet", "3c:5a:b4:00:00:12", "192.168.1.12", "WLANConfiguration.1", "Active" to "0"),
        host("left", "3c:5a:b4:00:00:13", "192.168.1.13", "WLANConfiguration.1", "LeaseTimeRemaining" to "0"), host("mesh box", "02:00:5e:00:00:02", "192.168.1.3", "WLANConfiguration.5", "DeviceType" to "Agent"))

    private fun json(vararg p: Pair<String, Any?>) = SimReply(Json.str(mapOf<String, Any?>("session_valid" to if (signedIn) 1 else 0) + p).replace(Regex("(?<=\\d)\\.(?=\\d)"), "_point_"), type = "text/plain; charset=utf-8")
    private fun net(w: Wifi, i: Int, r: Map<String, String>) = mapOf("Enable" to if (w.on) "1" else "0", "SSID" to seal(w.name), "X_FH_SSIDHide" to w.shown, "BeaconType" to w.beacon, "BasicAuthenticationMode" to "OpenSystem", "BasicEncryptionModes" to if (w.beacon == "Basic") "WEPEncryption" else "None",
        "WPAEncryptionModes" to w.cipher, "PreSharedKey" to if (w.pass.isEmpty()) "" else seal(w.pass), "X_FH_WPARekeyInterval" to w.rekey, "bandsteering_enable" to if (w.steer) "1" else "0", "RadioEnabled" to r["RadioEnabled"], "channelIsInUse" to if (r["Channel"] == "0") "6" else r["Channel"], "index" to "$i")

    override fun handle(r: SimRequest): SimReply {
        if (strict) {
            val from = r.header("Referer")
            if (r.path == "/" && r.query.isEmpty() && r.method == "GET") return SimReply(HOME)
            if (r.path == "/" || r.path.startsWith("/cgi-bin/") && from?.startsWith("https://${r.header("Host")?.substringBefore(":")}/") != true || r.method == "POST" && !r.path.startsWith("/cgi-bin/")) return refuse(403, "Forbidden")
            if (r.path != "/cgi-bin/ajax" && r.path != "/cgi-bin/is_logined.cgi") return refuse(400, "Bad Request")
        }
        if (r.path == "/") return SimReply("<!DOCTYPE html><html><head><script language =\"javascript \">document.write('<script src=\"./js/xhr.js\"><'+'/'+'script>');</script></head><body onLoad='frmLoad();'></body></html>")
        if (r.path == "/cgi-bin/is_logined.cgi" && r.method == "POST") return SimReply(if (signedIn) "{\"result\":\"1\",\"user\":\"$account\"}" else "{\"result\":\"0\",\"user\":\"0\"}", type = "application/json")
        if (r.path != "/cgi-bin/ajax") return SimReply("", 404)
        return if (r.method == "GET") answer(r.query["ajaxmethod"] ?: "") else act(r.form["ajaxmethod"] ?: "", r.form)
    }

    private fun refuse(code: Int, why: String) = SimReply("<html>\r\n<head><title>$code $why</title></head>\r\n<body>\r\n<center><h1>$code $why</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n", code)
    private val HOME = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><script src=\"/plugins/polyfill.min.js\"></script></head><body><div id=app></div></body></html>".padEnd(2518)

    private fun answer(m: String): SimReply {
        if (m == "get_device_name" && m in lacks) return json("session_valid" to 0)
        when (m) { // before sign-in
            "get_device_name" -> return json("ModelName" to model)
            "get_operator" -> return json("operator_name" to profile, "operators_code" to "INTL", "SerialNumber" to "FHTT00000000", "area_code" to "")
            "get_acs_random" -> return if (oldKey) SimReply("", 404) else json("acsRandom" to random)
            "get_login_user" -> return json("sessionid" to number, "login_user" to "${if (signedIn) account else 0}")
            "get_refresh_sessionid" -> { number = Crypto.digits(8); return json("sessionid" to number) }
        }
        if (!signedIn) return json()
        if (m in lacks) return json("session_valid" to 0)
        return when (m) {
            "show_device_info" -> json("ModelName" to model, "operator_name" to profile, "wifi_cap" to "1", "wifi_5g_enable" to "1", "wifi_5g_index" to "5")
            "get_base_info" -> json("ModelName" to model, "SoftwareVersion" to "RP4552", "HardwareVersion" to "WKE2.134.408A1A", "Manufacturer" to "FiberHome", "SerialNumber" to "FHTT00000000", "brmac" to "02:00:5E:00:00:01", "uptime" to "86400", "cpu_usage" to "7", "mem_total" to "400000", "mem_free" to "100000", "ponBytesReceived" to "$pon", "ponBytesSent" to "400000000")
            "get_allwan_info" -> json("wan" to listOf(fields("Name" to "1_TR069_R_VID_10", "ServiceList" to "TR069", "ConnectionStatus" to "Connected", "AddressingType" to "DHCP", "ExternalIPAddress" to "10.1.1.1"),
                fields("Name" to "2_INTERNET_R_VID_20", "ServiceList" to "INTERNET", "ConnectionStatus" to "Connected", "AddressingType" to "PPPoE", "ExternalIPAddress" to "198.51.100.7", "DNSServers" to "203.0.113.1,203.0.113.2", "Uptime" to "7200", "LastConnectionError" to "ERROR_NONE")))
            "get_lan_status" -> json("lan_status" to mapOf("wifi_num_all" to 8, "data" to hosts))
            "get_wifi_status" -> json("wifi_status" to wifi2.mapIndexed { i, w -> net(w.also { it.steer = steering && i == 0 }, i + 1, radio2) })
            "get_wifi_status_5G" -> json("wifi_status5g" to wifi5.mapIndexed { i, w -> net(w.also { it.steer = steering && i == 0 }, i + 5, radio5) })
            "wlanBasicSettings" -> json("wifi_status" to radio2); "wlanBasicSettings_5G" -> json("wifi_status" to radio5)
            "get_wifi_possible_channels_2g" -> json("channels" to "1-13"); "get_wifi_possible_channels_5g" -> json("channels" to "36,40,44,48,52,56,60,64")
            "get_multiAP_enable" -> json("multiAP_enable" to mapOf("Enable" to if (mesh) "1" else "0"))
            "get_wps_info" -> json("Enable2g" to wps, "Enable5g" to "0")
            "get_bandSteering_wlan" -> json("bandSteering" to mapOf("X_FH_BandSteeringEnable" to if (steering) "1" else "0", "SSID" to shared.name, "X_FH_SSIDHide" to shared.shown, "BeaconType" to shared.beacon, "BasicEncryptionModes" to "None", "WPAEncryptionModes" to shared.cipher, "PreSharedKey" to seal(shared.pass),
                "X_FH_WPARekeyInterval" to shared.rekey, "X_FH_RSSIThreshold_2G" to "-60", "X_FH_RSSIThreshold_5G" to "-75"))
            "get_ipv4_mac_filter_info" -> if (account == 1) { trespass++; filter() } else filter()
            else -> error("The page of this account never asks for $m")
        }
    }
    private fun filter() = json("ipv4_mac_filter_info" to mapOf("MACFEnable" to filterOn, "MACFMode" to filterMode, "mac_filter_data" to rules))

    private fun act(m: String, f: Map<String, String>): SimReply {
        if (f["sessionid"] != number || number == "0") return json("session_valid" to 0)
        number = "0" // good for one change
        if (m == "do_login") {
            signIns++
            if (busy) return json("login_result" to 1)
            if (failures >= 3) return json("login_result" to 2)
            if (f["username"] != user || f["loginpd"] != seal(password) || f["port"] != "0") { failures++; return json("login_result" to 4) }
            signedIn = true; return json("login_result" to 0)
        }
        if (!signedIn) return json()
        if (m == "do_logout") { check(f["username"] == if (account == 2) "admin" else "common"); signedIn = false; return json("success" to "true") }
        writes += f - setOf("sessionid", "_")
        if (ignoreWrites) return json("success" to "true")
        fun text(k: String) = open(f.getValue(k))
        when (m) {
            "setWlanAdvancedCfg", "setWlanAdvancedCfg_5G" -> {
                val five = m.endsWith("5G"); val i = f.getValue("wifiIndex").toInt() - if (five) 5 else 1; val w = (if (five) wifi5 else wifi2)[i]
                check(!w.steer) { "the page leaves this network out" }
                w.on = f.getValue("Enable") == "1"; w.name = text("SSID"); w.shown = f.getValue("X_FH_SSIDHide"); beacon(w, f)
            }
            "set_bandSteering_wlan_MTK", "set_bandSteering_wlan" -> {
                check(m.endsWith("MTK") == (model == "HG6145F3")); check(f["action"] == "info"); check(f["X_FH_RSSIThreshold_2G"] == "-60" && f["X_FH_RSSIThreshold_5G"] == "-75")
                check((f["X_FH_BandSteeringEnable"] == "1") == (model == "HG6145F3")); check(("X_FH_SSIDHide" in f) == (profile == "EG_TELECOM"))
                shared.name = text("SSID"); f["X_FH_SSIDHide"]?.let { shared.shown = it }; beacon(shared, f)
            }
            "setWlanBasicCfg", "setWlanBasicCfg_5G" -> {
                val five = m.endsWith("5G"); val x = if (five) radio5 else radio2; if (five) check(f["wifiIndex"] == "5")
                if (f["mode"] == "setWifiEnable") x["RadioEnabled"] = f.getValue("RadioEnabled")
                else {
                    check(f["mode"] == "setWifiValue"); check(f["device_type"] == model); check((f["multiAP_enable"] == "1") == mesh); check(f["Standard"] == x["Standard"]); if (five) check(f["X_FH_GuardInterval"] == x["X_FH_GuardInterval"]) else check(f["X_FH_SGI"] == x["X_FH_SGI"])
                    check((f["AutoChannelEnable"] == "1") == (f["Channel"] == "0")); for (k in listOf("X_FH_ChannelWidth", "Channel", "AutoChannelEnable")) x[k] = f.getValue(k)
                }
            }
            "set_ipv4_mac_filter_info" -> {
                check(account == 2)
                when (f["action"]) {
                    "enable" -> { filterOn = f.getValue("ipv4_mac_filter_enable"); filterMode = f.getValue("ipv4_mac_filter_mode") }
                    "add" -> { check(f.getValue("MAC").let { it == it.uppercase() } && rules.none { it["MAC"] == f["MAC"] }); rule(f.getValue("MAC"), f.getValue("Enable"), f.getValue("TimeStart"), f.getValue("TimeStop")) }
                    "edit" -> rules.first { it["ipv4_mac_filter_index"] == f["ipv4_mac_filter_index"] }.let { for (k in listOf("MAC", "TimeStart", "TimeStop", "Enable")) it[k] = f.getValue(k) }
                    "delete" -> f.getValue("ipv4_mac_filter_index").split(",").forEach { n -> check(rules.removeIf { it["ipv4_mac_filter_index"] == n }) }
                    else -> error("unknown action")
                }
                return filter()
            }
            "set_onu_reboot" -> { restarts++; signedIn = false }
            else -> error("unknown change $m")
        }
        return json("success" to "true")
    }
    private fun beacon(w: Wifi, f: Map<String, String>) {
        w.beacon = f.getValue("BeaconType")
        if (w.beacon == "None") { check(f["BasicAuthenticationMode"] == "OpenSystem" && f["BasicEncryptionModes"] == "None"); w.pass = ""; return }
        check(w.beacon in setOf("11i", "WPA/WPA2", "WPA2/WPA3", "WPA3")); w.cipher = f.getValue("WPAEncryptionModes"); w.pass = open(f.getValue("PreSharedKey")); check(w.pass.length in 8..63)
        if (w.beacon == "11i" || w.beacon == "WPA/WPA2") w.rekey = f.getValue("X_FH_WPARekeyInterval")
    }
}
