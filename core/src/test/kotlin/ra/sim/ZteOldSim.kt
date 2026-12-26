package ra.sim

import ra.*
import ra.net.Crypto

/**
 * A router with the older ZTE pages. Each page has a new token, and a change must carry the newest one.
 * [realNames] false: its block page names its fields in another way than the source, so the app must not use it.
 */
class ZteOldSim(val checkToken: Boolean = true, val realNames: Boolean = true) : Sim() {
    var password = "test-pass-1"; var ignoreWrites = false; var signIns = 0; var failures = 0; var restarts = 0
    val writes = ArrayList<Pair<String, Map<String, String>>>()
    val lacks = HashSet<String>()
    private var sid: String? = null; private var a = "7"; private var b = ""; private var token = ""
    val ssids = arrayListOf("بيت 'سامي'", "Old guests", "Garden", "")
    private val on = listOf("1", "0", "1", "0")
    var wifiPassword = "home's pass+1"
    val basic = fields("RadioStatus" to "1", "Channel" to "Auto", "BandWidth" to "20MHz", "11nMode" to "b,g,n", "BeaconInterval" to "100", "CountryCode" to "EGI", "TxPower" to "100%")
    val rules = arrayListOf(fields("Enable" to "1", "Action" to "Permit", "Type" to "Route", "Protocol" to "IP", "SrcMAC" to "3c:5a:b4:00:00:77", "DstMAC" to ""), fields("Enable" to "1", "Action" to "Discard", "Type" to "Bridge+Route", "Protocol" to "ALL", "SrcMAC" to "3c:5a:b4:00:00:99", "DstMAC" to ""))
    private val near = mapOf(1 to listOf(fields("ADMACAddress" to "3c:5a:b4:00:00:10", "ADIPAddress" to "192.168.1.10", "DeviceName" to "تليفون", "RSSI" to "-61", "TXRate" to "72000", "MCS" to "-1")), 3 to listOf(fields("ADMACAddress" to "da:a1:19:00:00:11", "ADIPAddress" to "0.0.0.0", "DeviceName" to "", "RSSI" to "-80")))
    fun takeOver() { sid = "someone-else" }
    val signedIn get() = sid != null

    private fun esc(s: String) = s.toByteArray().joinToString("") { v -> val c = v.toInt() and 255; if (c < 128 && c.toChar().isLetterOrDigit()) c.toChar().toString() else "\\x%02x".format(c) }
    private fun entity(s: String) = s.map { "&#${it.code};" }.joinToString("")
    private fun page(values: Map<String, String>, html: String = ""): SimReply {
        token = Crypto.digits(20)
        return SimReply("<html><script>var session_token = \"$token\";</script><body>$html<script>\nTransfer_meaning('IF_ERRORSTR','SUCC');\n" + values.entries.joinToString("\n") { "Transfer_meaning('${it.key}','${esc(it.value)}');" } + "\n</script></body></html>")
    }
    private fun list(rows: List<Map<String, String>>) = rows.flatMapIndexed { i, r -> r.map { (k, v) -> "$k$i" to v } }.toMap()
    private fun aes(enc: Boolean, d: ByteArray, t: String) = Crypto.aesCbc(enc, Crypto.sha256(t), Crypto.sha256(t.substring(5, 15)).copyOf(16), d, "NoPadding")

    override fun handle(r: SimRequest) = answer(r).closing()
    private fun answer(r: SimRequest): SimReply {
        val mine = sid != null && r.cookies["SID"] == sid
        if (r.path == "/" && r.method == "GET") return signInPage("")
        if (r.path == "/") {
            signIns++; val f = r.form
            val ok = f["action"] == "login" && f["Username"] == "admin" && f["Frm_Logintoken"] == a && (!checkToken || f["Frm_Loginchecktoken"] == b) && f["UserRandomNum"]!!.length == 8 && f["Password"] == Crypto.sha256Hex(password + f["UserRandomNum"])
            a = Crypto.digits(2).trimStart('0').ifEmpty { "5" }; b = Crypto.digits(24)
            if (!ok) { failures++; return signInPage(if (failures >= 3) "You have failed for three times, wait a minute" else "User information is error, please input again") }
            failures = 0; sid = Crypto.digits(20)
            return SimReply("", 302, headers = listOf("Set-Cookie" to "SID=$sid; PATH=/; HttpOnly", "Location" to "/start.ghtml"))
        }
        if (!mine) return SimReply("<html><h1>404 Not Found</h1></html>", 404)
        if (r.path == "/template.gch") return page(emptyMap())
        val name = r.query["nextpage"] ?: ""
        if (r.path != "/getpage.gch" || r.query["pid"] != "1002" || name in lacks) return SimReply("404 Not Found", 404)
        return if (r.method == "POST") change(name, r) else show(name)
    }
    private fun signInPage(error: String): SimReply {
        if (b.isEmpty()) b = Crypto.digits(24)
        return SimReply("<html><head><title>&#70;&#54;&#48;&#57;</title></head><script>createHiddenInput(\"Frm_Logintoken\", \"$a\");${if (checkToken) "createHiddenInput(\"Frm_Loginchecktoken\", \"$b\");" else ""}createHiddenInput(\"UserRandomNum\", x);</script>$error</html>")
    }

    private fun show(name: String, view: Int = 1): SimReply = when (name) {
        "status_dev_info_t.gch" -> page(emptyMap(), "<td id=\"Frm_ModelName\" class=\"tdright\">${entity("F609")}</td><td id=\"Frm_HardwareVer\" class=\"tdright\">V5.2</td><td id=\"Frm_SoftwareVer\" class=\"tdright\">\nV5.2.10P4T26</td>")
        "IPv46_status_wan2_if_t.gch" -> page(emptyMap(), "<table id=\"TestContent0\"><input type=\"text\" id=\"TextPPPMode0\" value=\"PPPoE\" class=x><input id=\"TextPPPIPAddress0\" value=\"198&#46;51&#46;100&#46;9\" ><input id=\"TextPPPDNS0\" value=\"203.0.113.1/203.0.113.2/0.0.0.0\" ><input id=\"TextPPPConStatus0\" value=\"Connected\" ><input id=\"TextPPPUpTime0\" value=\"17:32:12\" ></table>" +
            "<table id=\"TestContent1\"><input id=\"TextIPMode1\" value=\"DHCP\" ><input id=\"TextIPConnStatus1\" value=\"Connected\" ><input id=\"TextIPAddress1\" value=\"10.9.8.7\" ></table>")
        "status_wlanm_info1_t.gch" -> page(list(ssids.mapIndexed { i, s -> fields("Enable" to on[i], "ESSID" to s, "BeaconType" to if (i == 1) "None" else "WPAand11i", "ChannelInUsed" to (if (basic["Channel"] == "Auto") "11" else basic["Channel"]!!), "RadioStatus" to "1") }))
        "status_wlanm_info2_t.gch" -> page(list(listOf(fields("Enable" to "1", "ESSID" to "Home 5G", "BeaconType" to "11i", "ChannelInUsed" to "44"))))
        "net_wlanm_assoc1_t.gch" -> near[view].orEmpty().let { page(mapOf("IF_VIEWID" to "IGD.LD1.WLAN$view", "IF_INSTNUM" to "${it.size}") + list(it)) }
        "net_dhcp_dynamic_t.gch" -> page(mapOf("IPAddress" to "192.168.1.1", "SubnetMask" to "255.255.255.0", "MinAddress" to "192.168.1.2"), "<tr><td class=a>da:a1:19:00:00:11</td> <td>192.168.1.11</td>\n<td>3600</td><td>${entity("laptop")}</td><td>SSID3</td></tr><tr><td>00:1a:2b:00:00:21</td><td>192.168.1.21</td><td>99</td><td>&nbsp;</td><td>LAN2</td></tr>")
        "manager_diag_macTable_t.gch" -> page(list(listOf(fields("LanName" to "LAN1", "MACAddr" to "00:1a:2b:00:00:20", "AgingTm" to "290.1"), fields("LanName" to "SSID1", "MACAddr" to "3c:5a:b4:00:00:10", "AgingTm" to "1"), fields("LanName" to "br0", "MACAddr" to "00:11:22:33:44:55", "AgingTm" to "1"))))
        "manager_diag_arpTable_t.gch" -> page(list(listOf(fields("DestIP" to "192.168.1.20", "MACAddr" to "00:1a:2b:00:00:20", "Status" to "2", "Interface" to "br0"), fields("DestIP" to "10.9.8.1", "MACAddr" to "00:99:99:99:99:99", "Status" to "2", "Interface" to "nbif0"))))
        "net_wlanm_essid1_t.gch" -> page(mapOf("IF_VIEWID" to "IGD.LD1.WLAN1", "ESSID" to ssids[0], "Enable" to "1", "ESSIDHideEnable" to "0", "MaxUserNum" to "32") + list(ssids.map { fields("Name" to it) }))
        "net_wlanm_secrity1_t.gch" -> { val p = page(emptyMap()); val e = aes(true, wifiPassword.toByteArray().let { it.copyOf((it.size + 15) / 16 * 16) }, token).let(Crypto::b64)
            SimReply(p.body.replace("</script></body>", "Transfer_meaning('BeaconType','WPAand11i');\nTransfer_meaning('WPAGroupRekey','600');\nTransfer_meaning('KeyPassphrase','${esc(e)}');\n</script></body>")) }
        "net_wlanm_conf1_t.gch" -> page(basic)
        "sec_macfilter_conf_t.gch" -> if (realNames) page(list(rules), "<input type=checkbox id=\"Enable\"><select name=\"Action\"><option value=\"Discard\"><option value=\"Permit\"></select><select name=\"Type\"><option value=\"Bridge\"><option value=\"Bridge+Route\"></select><select name=\"Protocol\"><option value=\"ALL\"></select><input id=\"SrcMAC\" ><input id=\"DstMAC\" >")
            else page(list(rules.map { fields("Enable" to "1", "SrcMacAddr" to it["SrcMAC"]!!) }), "<input id=\"SrcMacAddr\" >")
        "manager_dev_conf_t.gch" -> page(emptyMap(), "<input type=button id=\"Submit1\" value=\"Reboot\">")
        else -> SimReply("404 Not Found", 404)
    }

    private fun change(name: String, r: SimRequest): SimReply {
        val f = r.form
        if (f["_SESSION_TOKEN"] != token || token.isEmpty()) { println("simulator refused a wrong token"); return SimReply("404 Not Found", 404) }
        if (name == "net_wlanm_assoc1_t.gch" && f.keys == setOf("IF_VIEWID", "_SESSION_TOKEN")) return show(name, f["IF_VIEWID"]!!.removePrefix("IGD.LD1.WLAN").toInt())
        writes += name to f
        fun no(why: String): SimReply { println("simulator refused: $why"); return show(name).let { SimReply(it.body.replace("</script></body>", "Transfer_meaning('IF_ERRORSTR','$why');</script></body>")) } }
        val used = token
        when (name) {
            "net_wlanm_essid1_t.gch" -> { if (f["IF_ACTION"] != "apply" || f["IF_INDEX"] != "0" || listOf("Enable", "ESSIDHideEnable", "MaxUserNum").any { it !in f } || "Name0" in f) return no("missing"); if (!ignoreWrites) ssids[0] = f["ESSID"]!! }
            "net_wlanm_secrity1_t.gch" -> { if (f["IF_ACTION"] != "apply" || f["IF_INDEX"] != "0" || f["BeaconType"] != "WPAand11i" || f["WPAGroupRekey"] != "600") return no("missing"); if (!ignoreWrites) wifiPassword = String(aes(false, Crypto.unb64(f["KeyPassphrase"]!!), used).dropLastWhile { it == 0.toByte() }.toByteArray()) }
            "net_wlanm_conf1_t.gch" -> { if (f["IF_ACTION"] != "apply" || basic.keys.any { it !in f }) return no("missing"); if (!ignoreWrites) for (k in basic.keys) basic[k] = f[k]!! }
            "sec_macfilter_conf_t.gch" -> when (f["IF_ACTION"]) {
                "add" -> { if (f["Action"] !in setOf("Discard", "Permit") || f["Type"] != "Bridge+Route" || f["Protocol"] != "ALL" || "DstMAC" !in f || f["Enable"] != "1") return no("bad rule"); if (!ignoreWrites) rules += fields("Enable" to "1", "Action" to f["Action"]!!, "Type" to f["Type"]!!, "Protocol" to f["Protocol"]!!, "SrcMAC" to f["SrcMAC"]!!, "DstMAC" to f["DstMAC"]!!) }
                "delete" -> { val i = f["IF_INDEX"]!!.toInt(); if (i !in rules.indices) return no("no rule"); if (!ignoreWrites) rules.removeAt(i) }
                else -> return no("bad action")
            }
            "manager_dev_conf_t.gch" -> { if (f["IF_ACTION"] != "devrestart" || f["flag"] != "1") return no("bad"); restarts++; return page(mapOf("flag" to "1")).also { sid = null } }
            else -> return SimReply("404 Not Found", 404)
        }
        return show(name)
    }
}
