package ra.sim

import ra.*
import ra.net.Crypto

/** A router with the newest ZTE pages. It has no page for changes here, because the source only reads. */
class ZteVueSim : Sim() {
    var password = "test-pass-1"; var signIns = 0; var tellsUser = true; var busy = false; var wrongTries = 0
    val lacks = HashSet<String>()
    private var sid: String? = null; private var pre = ""; private var challenge = ""; private var token = ""
    private fun dev(vararg p: Pair<String, String>) = fields("Active" to "1", "InterfaceType" to "0", "DevMeshType" to "0", "MLOEnable" to "0", "BytesReceived" to "100", "BytesSend" to "200", "DownloadSpeed" to "80", "UploadSpeed" to "8", "OnlineTime" to "60").also { it.putAll(p) }
    val devices = listOf(
        dev("MACAddress" to "3c:5a:b4:00:00:10", "DevName" to "تليفون <ماما>", "HostName" to "phone", "IPAddress" to "192.168.5.10", "Band" to "5G", "Rssi" to "-48"),
        dev("MACAddress" to "da-a1-19-00-00-11", "DevName" to "", "HostName" to "", "IPAddress" to "192.168.5.11", "Band" to "", "Interface" to "wl0", "Rssi" to "-70"),
        dev("MACAddress" to "00:1a:2b:00:00:20", "HostName" to "tv", "IPAddress" to "192.168.5.20", "InterfaceType" to "1", "Rssi" to "0"),
        dev("MACAddress" to "3c:5a:b4:00:00:12", "HostName" to "tablet", "IPAddress" to "", "Active" to "0", "DevMeshType" to "3", "DirectBand" to "1", "DirectRssi" to "-66"),
        dev("MACAddress" to "aa:bb:cc:00:00:01", "HostName" to "mesh box", "DevMeshType" to "2"))
    fun advance(seconds: Long) = synchronized(this) { for (d in devices) if (d["Active"] == "1") { d["BytesReceived"] = "${d["BytesReceived"]!!.toLong() + seconds * 1000}"; d["BytesSend"] = "${d["BytesSend"]!!.toLong() + seconds * 10000}" } }
    fun takeOver() { sid = "someone-else" }

    override fun handle(r: SimRequest) = answer(r).closing()
    private fun answer(r: SimRequest): SimReply {
        val tag = r.query["_tag"]; val type = r.query["_type"]; val mine = sid != null && r.cookies["SID"] == sid
        fun json(s: String, vararg h: Pair<String, String>) = SimReply(s, type = "application/json", headers = h.toList())
        when ("$type/$tag") {
            "null/null" -> return SimReply("<!DOCTYPE html><title>ZTE SR7410</title><div id=app></div>")
            "hiddenScene/initial_info_json" -> return json("{\"data\":{\"lockNum\":5${if (tellsUser) ",\"user\":\"owner\"" else ""}}}")
            "loginsceneData/login_token_json" -> { challenge = Crypto.digits(8); pre = Crypto.digits(10); return json("{\"logintoken\":\"$challenge\",\"_sessionToken\":\"$pre\"}") }
            "loginData/login_entry" -> {
                if (r.method != "POST") return SimReply("", 404)
                signIns++; val f = r.form
                val ok = r.body.endsWith("&_sessionTOKEN=$pre") && f["action"] == "login" && f["Frm_Logintoken"] == "" && f["captchaCode"] == "" && f["Username"] == (if (tellsUser) "owner" else "admin") && f["Password"] == Crypto.sha256Hex(password + challenge) && challenge.isNotEmpty()
                challenge = ""
                if (!ok) return if (++wrongTries >= 5) json("{\"lockingTime\":60,\"promptMsg\":\"locked\",\"login_need_refresh\":false}") else json("{\"lockingTime\":-1,\"loginErrMsg\":\"wrong\",\"promptMsg\":\"4 left\",\"login_need_refresh\":false}")
                sid = Crypto.digits(20); token = Crypto.digits(12)
                return json("{\"login_need_refresh\":true,\"sess_token\":\"$token\"}", "Set-Cookie" to "SID=$sid; path=/")
            }
        }
        if (!mine || tag in lacks) return if (type == "vueData") SimReply(zteXml(emptyMap(), error = "SessionTimeout")) else SimReply("<!DOCTYPE html><html>sign in</html>")
        return when ("$type/$tag") {
            "hiddenData/vue_userif_data" -> SimReply(zteXml(mapOf("LOGIN_PREEMPT_ID" to if (busy) listOf(fields("preempt_ip" to "192.168.5.33")) else emptyList())))
            "hiddenData/vue_dev_info_data" -> SimReply(zteXml(mapOf("OBJ_DEVINFO_ID" to listOf(fields("ModelName" to "SR7410", "SoftwareVer" to "V1.0", "HardwareVer" to "V1", "UpTime" to "500", "SerialNumber" to "SN")))))
            "vueData/localnet_lan_info_lua" -> SimReply(zteXml(mapOf("OBJ_LAN_INFO_ID" to devices)))
            "vueData/vue_internet_data" -> SimReply(zteXml(mapOf("OBJ_ETHWANCPPP_ID" to listOf(fields("ConnStatus" to "Connected", "TransType" to "PPPoE", "IPAddress" to "198.51.100.8", "DNS1" to "203.0.113.1", "OverridedDNS1" to "0.0.0.0", "UpTime" to "77", "ConnError" to "ERROR_NONE")), "OBJ_TOTALSPEED_ID" to listOf(fields("TotalDownRate" to "12.5Mbps", "TotalUpRate" to "800 Kbps")))))
            "vueData/wlanConfig_data" -> SimReply(zteXml(mapOf("OBJ_WLANAP_ID" to listOf(fields("_InstID" to "DEV.WIFI.AP1", "ESSID" to "بيت", "Enable" to "1", "BeaconType" to "11i"), fields("_InstID" to "DEV.WIFI.AP2", "ESSID" to "guest", "Enable" to "0", "BeaconType" to "None")))))
            "vueData/vue_logout_data" -> if (r.method == "POST" && r.form["IF_LogOff"] == "1" && r.form["_sessionTOKEN"] == token) { sid = null; SimReply("{}") } else SimReply("", 400)
            else -> SimReply("", 404)
        }
    }
    val signedIn get() = sid != null
}
