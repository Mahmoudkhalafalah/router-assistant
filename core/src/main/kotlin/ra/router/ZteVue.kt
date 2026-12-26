package ra.router

import ra.*
import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.IOException

/** The newest ZTE pages (`_type=vueData`), on home Wi-Fi 6 and 7 routers. The public source only reads, so this only reads too. */
object ZteVueFamily : Family {
    override val id = "zte-vue"
    override val label = "ZTE (newest pages, view only)"
    override val defaultUser = ""
    /** The router tells its own user name before sign-in. */
    override val asksUser get() = false
    override val reported = listOf("E2631 (AX3000)", "SR7110", "SR7410 (BE7200 Pro+)")
    override val source = "npm home-router-mcp (MIT), ZTE part. The models are named by github.com/juacas/zte_tracker (GPL-3.0, facts only), which reads the same pages."
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_USAGE, Cap.DEVICE_RATE, Cap.DEVICE_SIGNAL, Cap.WIFI)

    override fun detect(http: Http): Match? {
        val token = try { Json.obj(http.get("/?_type=loginsceneData&_tag=login_token_json").text)["logintoken"] } catch (e: Exception) { null }
        return if (token is String && token.isNotEmpty()) Match(97, "Its sign-in page answers like the newest ZTE pages", zteModel(http)) else null
    }
    override fun create(http: Http): RouterAdapter = ZteVue(http)
}

class ZteVue(private val http: Http) : RouterAdapter {
    override val family = ZteVueFamily
    private val found = java.util.EnumSet.noneOf(Cap::class.java)
    override val caps: Set<Cap> get() = found.toSet()
    private var user = ""; private var password = ""; private var signedIn = false; private var token = ""
    /** Pages that stayed missing right after a sign-in: asking for them must not lead to another sign-in. */
    private val missing = HashSet<String>()
    private var fresh = false

    private fun send(params: List<Pair<String, String>>, form: List<Pair<String, String>>? = null, formToken: String = ""): Resp = try {
        val path = if (params.isEmpty()) "/" else "/?" + Http.form(params + if (form == null) listOf("_" to System.currentTimeMillis().toString()) else emptyList())
        val r = if (form == null) http.get(path) else http.post(path, Http.form(form + ("_sessionTOKEN" to formToken)))
        r.header("x_xsrf_token")?.takeIf { it.isNotEmpty() }?.let { token = it }
        r
    } catch (e: IOException) { throw zteNet(e) }
    private fun json(type: String, tag: String): Obj? = try { Json.obj(send(listOf("_type" to type, "_tag" to tag)).text) } catch (e: JsonException) { null }

    override fun login(user: String, password: String) {
        found.clear(); missing.clear(); signedIn = false; fresh = false
        signIn(user, password)
        this.user = user; this.password = password; signedIn = true
        fresh = true // a page that is missing right after a sign-in is not a session that ended
        if (part { page("hiddenData", "vue_dev_info_data") } != null) found += Cap.INFO
        part { page("vueData", DEVICES)[LAN] }?.let { found += Cap.DEVICES; found += Cap.OFFLINE_DEVICES; learn(it) }
        if (part { page("vueData", "vue_internet_data")[WAN].isNotEmpty() } == true) found += Cap.WAN
        if (part { page("vueData", "wlanConfig_data")["OBJ_WLANAP_ID"].isNotEmpty() } == true) found += Cap.WIFI
        fresh = false
    }

    /** One try, never more. */
    private fun signIn(given: String, password: String) {
        http.cookies.clear(); token = ""
        send(emptyList())
        // "admin" is only for a router that doesn't tell its user name.
        val name = given.ifBlank { json("hiddenScene", "initial_info_json")?.o("data")?.s("user").orEmpty() }.ifBlank { "admin" }
        val start = json("loginsceneData", "login_token_json")
        val challenge = start?.s("logintoken").orEmpty()
        if (challenge.isEmpty()) throw RouterException("The router's sign-in page answered in a way the app doesn't know.", RouterException.Code.UNSUPPORTED)
        val form = listOf("Username" to name, "Password" to Crypto.sha256Hex(password + challenge), "action" to "login", "Frm_Logintoken" to "", "captchaCode" to "")
        val r = try { Json.obj(send(listOf("_type" to "loginData", "_tag" to "login_entry"), form, start?.s("_sessionToken").orEmpty()).text) } catch (e: JsonException) { throw RouterException("The router gave no clear answer to the sign-in.") }
        if (r.b("login_need_refresh") != true) {
            http.cookies.clear()
            val wait = r.l("lockingTime") ?: 0
            if (wait > 0 || wait != -1L && !r.s("promptMsg").isNullOrEmpty()) throw zteLocked(wait)
            throw RouterException(ZTE_REFUSED, RouterException.Code.WRONG_PASSWORD)
        }
        r.s("sess_token").orNull()?.let { token = it }
        // The router accepts the password and then still says that another session is open.
        if (ZteReply.parse(send(listOf("_type" to "hiddenData", "_tag" to "vue_userif_data")).text)?.get("LOGIN_PREEMPT_ID").orEmpty().isNotEmpty()) {
            http.cookies.clear()
            throw RouterException("Someone else is signed in to the router now. Close the router's page on the other phone or computer and try again.", RouterException.Code.BUSY)
        }
    }

    override fun logout() {
        if (!signedIn) return
        signedIn = false; password = ""
        try { send(listOf("_type" to "vueData", "_tag" to "vue_logout_data"), listOf("IF_LogOff" to "1"), token) } catch (e: RouterException) { }
        http.cookies.clear()
    }

    private fun fetch(type: String, tag: String, extra: List<Pair<String, String>>): ZteReply? {
        val r = send(listOf("_type" to type, "_tag" to tag) + extra)
        return if (r.code == 200) ZteReply.parse(r.text)?.takeIf { it.error != "SessionTimeout" } else null
    }
    private fun ended() = RouterException("The router ended the session, probably because someone else signed in. Sign in again.", RouterException.Code.SESSION)

    private fun page(type: String, tag: String, vararg extra: Pair<String, String>): ZteReply {
        if (!signedIn) throw ended()
        var r = fetch(type, tag, extra.toList())
        // The router answers in the same way for an ended session and for a page that it lacks, so another page tells them apart.
        if (r == null && !fresh && tag !in missing && (tag == INFO || INFO in missing || fetch("hiddenData", INFO, emptyList()) == null)) {
            signedIn = false
            try { signIn(user, password) } catch (e: RouterException) { password = ""; throw if (e.code == RouterException.Code.SESSION || e.code == RouterException.Code.WRONG_PASSWORD) ended() else e }
            signedIn = true
            r = fetch(type, tag, extra.toList())
        }
        if (r == null) { missing += tag; throw RouterException("This router doesn't have the page that the app needs for this.", RouterException.Code.UNSUPPORTED) }
        if (r.error != null) throw RouterException("The router answered with an error instead of its settings.")
        return r
    }
    private fun <T> part(f: () -> T): T? = try { f() } catch (e: RouterException) { if (e.code in setOf(RouterException.Code.SESSION, RouterException.Code.BUSY, RouterException.Code.LOCKED)) throw e; null }

    private fun num(r: Row, k: String): Long? = r[k]?.trim()?.toLongOrNull()?.takeIf { it >= 0 }
    private fun rate(s: String?): Long? {
        val m = Regex("^\\s*([\\d.]+)\\s*([KMG]?)bps\\s*$", RegexOption.IGNORE_CASE).find(s ?: return null) ?: return null
        val scale = when (m.groupValues[2].uppercase()) { "" -> 0.001; "K" -> 1.0; "M" -> 1e3; else -> 1e6 }
        return m.groupValues[1].toDoubleOrNull()?.let { Math.round(it * scale) }
    }

    override fun info(): RouterInfo {
        val r = page("hiddenData", INFO)["OBJ_DEVINFO_ID"].firstOrNull().orEmpty()
        return RouterInfo("ZTE", r["ModelName"].orNull(), r["SoftwareVer"].orNull(), r["HardwareVer"].orNull(), num(r, "UpTime"))
    }

    override fun wan(): WanInfo {
        val p = page("vueData", "vue_internet_data"); val r = p[WAN].firstOrNull() ?: throw RouterException("The router didn't say anything about the internet connection."); val speed = p["OBJ_TOTALSPEED_ID"].firstOrNull()
        return WanInfo(r["ConnStatus"].orNull()?.equals("Connected", true), r["TransType"].orNull(), r["IPAddress"].orNull(), num(r, "UpTime"),
            listOf("OverridedDNS1", "OverridedDNS2", "DNS1", "DNS2").mapNotNull { r[it].orNull() }.distinct(),
            downKbps = rate(speed?.get("TotalDownRate")), upKbps = rate(speed?.get("TotalUpRate")), lastError = r["ConnError"].orNull()?.takeIf { it != "ERROR_NONE" })
    }

    private fun learn(rows: List<Row>) {
        if (rows.any { num(it, "BytesReceived") != null }) found += Cap.DEVICE_USAGE
        if (rows.any { num(it, "DownloadSpeed") != null }) found += Cap.DEVICE_RATE
        if (rows.any { (it["Rssi"]?.trim()?.toIntOrNull() ?: 0) < 0 }) found += Cap.DEVICE_SIGNAL
    }

    override fun devices(): List<Device> {
        val rows = page("vueData", DEVICES)[LAN]; learn(rows)
        return rows.filter { it["DevMeshType"] != "2" && it["DevMeshType"] != "4" }.mapNotNull { r -> // the router's own mesh boxes
            val m = mac(r["MACAddress"]) ?: return@mapNotNull null
            val port = r["Interface"].orEmpty().lowercase()
            val far = r["DevMeshType"] == "3" // it hangs on a mesh box, which reports the link in fields of its own
            val several = r["MLOEnable"] == "1"
            val wired = when { several -> false; far -> r["DirectBand"] != "1" && r["DirectBand"] != "2"; r["InterfaceType"] == "1" -> true; r["Band"].orNull() != null || port in BANDS -> false; port.startsWith("eth") || port.startsWith("lan") -> true; else -> null }
            val band = when { several || wired == true -> null; far -> if (r["DirectBand"] == "1") "2.4" else "5"; else -> bandOf(r["Band"]) ?: BANDS[port] }
            // The source passes the byte counters on without saying whose side they are on. The usual meaning of these names for a
            // device on an access point is what the router received from it, so BytesReceived is taken as the device's upload.
            // The two speeds are named from the device's side.
            Device(m, r["DevName"].orNull() ?: r["HostName"].orNull(), r["IPAddress"].orNull(), r["Active"] == "1", wired, band,
                signalDbm = (if (far) r["DirectRssi"] else r["Rssi"])?.trim()?.toIntOrNull()?.takeIf { it < 0 && wired != true }, connectedSec = num(r, "OnlineTime") ?: num(r, "OnlineTimes"),
                rxBytes = num(r, "BytesSend"), txBytes = num(r, "BytesReceived"), downKbps = num(r, "DownloadSpeed"), upKbps = num(r, "UploadSpeed"))
        }
    }

    override fun networks(): List<WifiNet> = page("vueData", "wlanConfig_data")["OBJ_WLANAP_ID"].mapIndexed { i, r ->
        // The source shows no field for the band.
        WifiNet(r["_InstID"].orNull() ?: "$i", r["ESSID"].orEmpty(), null, r["Enable"] == "1", security = when (r["BeaconType"]) { "None" -> "open"; "Basic" -> "wep"; "WPA" -> "wpa"; "WPAand11i" -> "wpa+wpa2"; "11i" -> "wpa2"; "11iandWPA3" -> "wpa2+wpa3"; else -> null })
    }

    private companion object {
        const val INFO = "vue_dev_info_data"; const val DEVICES = "localnet_lan_info_lua"; const val LAN = "OBJ_LAN_INFO_ID"; const val WAN = "OBJ_ETHWANCPPP_ID"
        val BANDS = mapOf("wl0" to "2.4", "wlan0" to "2.4", "wlan1" to "2.4", "wl1" to "2.4", "wl3" to "5", "wl4" to "5", "wlan3" to "5", "wlan4" to "5", "wlan5" to "5")
    }
}
