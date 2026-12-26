package ra.router

import ra.net.Crypto
import ra.net.Http
import ra.net.Resp
import java.io.ByteArrayOutputStream
import java.io.IOException

/**
 * The older ZTE pages (`getpage.gch?pid=1002&nextpage=...`), whose values are in calls of Transfer_meaning.
 *
 * What the public sources say about changes is thin, and models differ in the names of their fields. So a change is
 * offered only when this router's own page has the fields that the source names.
 */
object ZteOldFamily : Family {
    override val id = "zte-old"
    override val label = "ZTE (older pages)"
    override val defaultUser = "admin"
    override val reported = listOf("F609", "F670", "F616")
    override val source = "github.com/CallMeJaja/zte-cli (MIT): sign-in, pages, changes, on an F609. " +
        "Facts only, no code: github.com/walangkaji/zte-f609-api (MIT in its composer.json) and github.com/walangkaji/ztef (no licence given), for restart, connected devices and the 5 GHz page, on F609, F670 and F616."
    override val possible = setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_SIGNAL, Cap.BLOCKED_LIST, Cap.BLOCK, Cap.WIFI, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.CHANNEL, Cap.REBOOT)

    override fun detect(http: Http): Match? {
        val page = try { http.get("/").text } catch (e: IOException) { return null }
        if ("Frm_Logintoken" !in page) return null
        val title = Regex("<title>([^<]*)</title>", RegexOption.IGNORE_CASE).find(page)?.let { ZteReply.unescape(it.groupValues[1]) }
        return Match(92, "Its sign-in page is the older ZTE one", title?.let { Regex("\\b[HFE]\\d{3,4}[A-Z]{0,2}\\b").find(it)?.value })
    }
    override fun create(http: Http): RouterAdapter = ZteOld(http)
}

class ZteOld(private val http: Http, private val pollMs: Long = 2000) : RouterAdapter {
    override val family = ZteOldFamily
    private val found = java.util.EnumSet.noneOf(Cap::class.java)
    override val caps: Set<Cap> get() = found.toSet()
    private var user = ""; private var password = ""; private var signedIn = false

    /** One page: its text, its values and the token that a change from it needs. */
    private class Page(val html: String) {
        val values: Map<String, String> = LinkedHashMap<String, String>().also { m -> VALUE.findAll(html).forEach { m[it.groupValues[1]] = unescape(it.groupValues[2]) } } // the last one counts
        val token: String = SESSION.find(html)?.groupValues?.get(1) ?: SETTER.find(html)?.groupValues?.get(1) ?: ""
        operator fun get(k: String): String? = values[k]
        /** An element of the page's form, not just a word in its text. */
        fun hasField(name: String) = name in values || Regex("\\b(?:name|id)\\s*=\\s*[\"']?" + Regex.escape(name) + "[\"'\\s>]").containsMatchIn(html)
        fun offers(value: String) = Regex("\\bvalue\\s*=\\s*[\"']?" + Regex.escape(value) + "[\"'\\s>]").containsMatchIn(html)
        /** Numbers of a list such as MACAddr0, MACAddr1. */
        fun indexes(key: String) = values.keys.mapNotNull { if (it.startsWith(key)) it.substring(key.length).toIntOrNull() else null }.sorted()
    }

    private fun send(path: String, form: List<Pair<String, String>>? = null): Resp = try {
        if (form == null) http.get(path) else http.post(path, Http.form(form), "application/x-www-form-urlencoded")
    } catch (e: IOException) { throw zteNet(e) }
    private fun pathOf(page: String) = "/getpage.gch?pid=1002&nextpage=$page"

    override fun login(user: String, password: String) {
        found.clear(); signedIn = false
        signIn(user, password)
        this.user = user; this.password = password; signedIn = true
        probe()
    }

    /** One try, never more. */
    private fun signIn(user: String, password: String) {
        http.cookies.clear()
        val page = send("/").text
        if ("Frm_Logintoken" !in page) throw RouterException("The router's sign-in page answered in a way the app doesn't know.", RouterException.Code.UNSUPPORTED)
        fun hidden(name: String) = Regex("createHiddenInput\\(\\s*[\"']$name[\"']\\s*,\\s*[\"']([^\"']*)[\"']").find(page)?.groupValues?.get(1)
        val number = (10_000_000 + Crypto.random.nextInt(89_999_999)).toString()
        val form = ArrayList(listOf("action" to "login", "Username" to user, "Password" to Crypto.sha256Hex(password + number), "Frm_Logintoken" to (hidden("Frm_Logintoken").orNull() ?: "4"), "UserRandomNum" to number))
        hidden("Frm_Loginchecktoken")?.let { form += "Frm_Loginchecktoken" to it } // only some versions have it
        val reply = send("/", form).text
        if ("failed for three times" in reply) throw zteLocked(60)
        if ("User information is error" in reply) throw RouterException(ZTE_REFUSED, RouterException.Code.WRONG_PASSWORD)
        if (alive()) return
        // Still older versions send the password in another way, which the sources don't describe.
        if (!page.contains("UserRandomNum") && !page.contains("sha256", true)) throw RouterException("The router refused the sign-in. The password may be wrong, or this model signs in in a way that the app doesn't know. The app won't try again by itself.", RouterException.Code.WRONG_PASSWORD)
        throw RouterException(ZTE_REFUSED, RouterException.Code.WRONG_PASSWORD)
    }

    /** The main page exists only for someone who is signed in. */
    private fun alive(): Boolean = send("/template.gch").let { it.code == 200 && "404 Not Found" !in it.text && "Frm_Logintoken" !in it.text }

    /** The sources describe no way to sign out, so the router ends the session itself after its idle time. */
    override fun logout() { signedIn = false; password = ""; http.cookies.clear() }

    private fun ended() = RouterException("The router ended the session, probably because someone else signed in. Sign in again.", RouterException.Code.SESSION)

    private fun fetch(page: String, form: List<Pair<String, String>>? = null): Page? = send(pathOf(page), form).let { if (it.code == 200 && "404 Not Found" !in it.text && "Frm_Logintoken" !in it.text) Page(it.text) else null }

    private fun read(page: String): Page {
        if (!signedIn) throw ended()
        fetch(page)?.let { return it }
        if (!alive()) {
            signedIn = false // a second failure must not lead to a third try
            try { signIn(user, password) } catch (e: RouterException) { password = ""; throw if (e.code == RouterException.Code.WRONG_PASSWORD) ended() else e }
            signedIn = true
            fetch(page)?.let { return it }
            if (!alive()) throw ended()
        }
        throw RouterException("This router doesn't have the page that the app needs for this.", RouterException.Code.UNSUPPORTED)
    }

    private fun <T> part(errors: MutableList<RouterException>? = null, f: () -> T): T? = try { f() } catch (e: RouterException) {
        if (e.code == RouterException.Code.SESSION || e.code == RouterException.Code.LOCKED) throw e
        errors?.add(e); null
    }

    /** [from] is the page that was read just before: its token signs the change. */
    private fun submit(page: String, from: Page, fields: List<Pair<String, String>>) {
        if (from.token.isEmpty()) throw RouterException("The router didn't give the code that a change needs.")
        val r = try { fetch(page, fields + ("_SESSION_TOKEN" to from.token)) } catch (e: RouterException) { if (sent(e)) return else throw e } ?: throw if (alive()) RouterException("The router gave no clear answer, so the change may or may not have been made. Look at the current settings before you try again.") else ended()
        r["IF_ERRORSTR"].orNull()?.let { if (it != "SUCC") throw RouterException("The router refused the change.") }
    }

    /** Everything that the page itself would send back, with [change] on top. Rows of numbered lists are not part of its form. */
    private fun whole(p: Page, change: Map<String, String>): List<Pair<String, String>> =
        p.values.filterKeys { k -> k != "_SESSION_TOKEN" && k !in change && Regex("^(.*\\D)\\d+$").find(k)?.let { it.groupValues[1] + "0" !in p.values } != false }.toList() + change.toList()

    private fun confirm(check: () -> Boolean) {
        var last: RouterException? = null
        for (i in 1..5) {
            last = null
            try { if (check()) return } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; last = e }
            if (i < 5) Thread.sleep(pollMs)
        }
        if (last != null) throw RouterException("The change was sent, but the app couldn't check it. If the phone lost the Wi-Fi, connect again and look.", last.code, last)
        throw RouterException("The router accepted the change but didn't make it.", RouterException.Code.NOT_APPLIED)
    }

    private val pages = HashSet<String>()

    private fun probe() {
        pages.clear()
        fun has(page: String): Page? = part { read(page) }?.also { pages += page }
        if (has(INFO)?.let { field(it.html, "Frm_ModelName") ?: field(it.html, "Frm_SoftwareVer") } != null) found += Cap.INFO
        if (has(WAN)?.let(::connections).orEmpty().isNotEmpty()) found += Cap.WAN
        val nets = listOfNotNull(has(WIFI), has(WIFI_5)).filter { "ESSID0" in it.values }
        if (nets.isNotEmpty()) found += Cap.WIFI
        val near = has(NEAR); val dhcp = has(DHCP); val ports = has(PORTS); val arp = has(ARP)
        if (near != null || dhcp != null || ports != null || arp != null) found += Cap.DEVICES
        if (dhcp != null) found += Cap.OFFLINE_DEVICES
        near?.let(::learn)
        if (nets.isNotEmpty()) {
            if (has(NAME)?.let { it["ESSID"] != null && it.token.isNotEmpty() } == true) found += Cap.WIFI_NAME
            if (has(SECURITY)?.let { it["KeyPassphrase"].orNull() != null && it.token.isNotEmpty() } == true) found += Cap.WIFI_PASSWORD
        }
        if (has(BASIC)?.let { it["Channel"].orNull() != null && it.token.isNotEmpty() && (it["Channel"] == "Auto" || it["Channel"]!!.toIntOrNull() != null) } == true) found += Cap.CHANNEL
        has(FILTER)?.let { p ->
            if (RULE_FIELDS.all(p::hasField) || p.indexes("SrcMAC").isNotEmpty()) {
                found += Cap.BLOCKED_LIST
                if (p.token.isNotEmpty() && RULE_FIELDS.all(p::hasField) && RULE.values.all(p::offers)) found += Cap.BLOCK
            }
        }
        if (has(RESTART)?.token.orEmpty().isNotEmpty()) found += Cap.REBOOT // only opens the page with the button
    }

    // Status

    /** The text of an element with this ID. */
    private fun field(html: String, id: String): String? = Regex("id=\"" + Regex.escape(id) + "\"[^>]*>([\\s\\S]*?)</td>").find(html)?.let { unescape(ZteReply.unescape(it.groupValues[1].replace(Regex("<[^>]*>"), ""))) }.orNull()
    /** The value of an input with this ID, with or without quotes. */
    private fun input(html: String, id: String): String? {
        val tag = Regex("<input\\b[^>]*\\bid=[\"']?" + Regex.escape(id) + "[\"'\\s>][^>]*>?", RegexOption.IGNORE_CASE).find(html)?.value ?: return null
        val m = Regex("\\bvalue=(?:\"([^\"]*)\"|'([^']*)'|([^\\s>\"']*))", RegexOption.IGNORE_CASE).find(tag) ?: return null
        return unescape(ZteReply.unescape(m.groupValues.drop(1).firstOrNull { it.isNotEmpty() } ?: "")).orNull()
    }

    override fun info(): RouterInfo { val h = read(INFO).html; return RouterInfo("ZTE", field(h, "Frm_ModelName"), field(h, "Frm_SoftwareVer"), field(h, "Frm_HardwareVer")) }

    private fun seconds(s: String?): Long? {
        val t = s.orNull() ?: return null
        t.toLongOrNull()?.let { return it }
        val p = Regex("^(\\d+):(\\d{1,2}):(\\d{1,2})$").find(t)?.groupValues?.drop(1)?.map { it.toLong() } ?: return null
        return p[0] * 3600 + p[1] * 60 + p[2]
    }

    private fun connections(p: Page): List<WanInfo> = (0..7).mapNotNull { i ->
        fun one(vararg ids: String) = ids.firstNotNullOfOrNull { input(p.html, it + i) }
        val state = one("TextPPPConStatus", "TextETHConStatus", "TextIPConnStatus") ?: return@mapNotNull null
        WanInfo(state.equals("Connected", true), one("TextPPPMode", "TextIPMode"), one("TextPPPIPAddress", "TextETHIPAddress", "TextIPAddress"), seconds(one("TextPPPUpTime", "TextETHUpTime", "TextIPUpTime")),
            one("TextPPPDNS", "TextETHDNS", "TextIPDNS").orEmpty().split(Regex("[/,;\\s]+")).mapNotNull { it.orNull() }.filter { it.any(Char::isDigit) }, lastError = one("TextIPConnError")?.takeIf { it != "ERROR_NONE" && it != "None" })
    }

    override fun wan(): WanInfo {
        val all = connections(read(WAN)).ifEmpty { throw RouterException("The router didn't say anything about the internet connection.") }
        // There can be more connections, such as one for the phone line. The dial-up one carries the internet.
        return all.maxByOrNull { (if (it.connected == true) 4 else 0) + (if (it.type.orEmpty().contains("PPP", true)) 2 else 0) + (if (it.ip != null) 1 else 0) }!!
    }

    // Devices

    private fun learn(p: Page) { if (p.indexes("RSSI").any { (p["RSSI$it"]?.toIntOrNull() ?: 0) < 0 }) found += Cap.DEVICE_SIGNAL }

    /** The page shows one network at a time. For the others it takes a form that only chooses which one to show. */
    private fun nearby(): List<Pair<Int, Page>> {
        val status = if (WIFI in pages) part { read(WIFI) } else null
        val first = read(NEAR); val all = arrayListOf(0 to first); var last = first
        for (i in 1..3) {
            if (status?.get("Enable$i") != "1" || last.token.isEmpty()) continue
            last = part { fetch(NEAR, listOf("IF_VIEWID" to "$SSID_ID${i + 1}", "_SESSION_TOKEN" to last.token)) } ?: break
            if (last["IF_VIEWID"].orNull().let { it == null || it == "$SSID_ID${i + 1}" }) all += i to last
        }
        return all
    }

    override fun devices(): List<Device> {
        val errors = ArrayList<RouterException>(); val list = LinkedHashMap<String, Device>()
        val status = if (WIFI in pages) part { read(WIFI) } else null
        val dhcp = if (DHCP in pages) part(errors) { read(DHCP) } else null
        val near = if (NEAR in pages) part(errors) { nearby() } else null
        val ports = if (PORTS in pages) part(errors) { read(PORTS) } else null
        val arp = if (ARP in pages) part(errors) { read(ARP) } else null
        if (dhcp == null && near == null && ports == null && arp == null) throw errors.firstOrNull() ?: RouterException("This router doesn't show its devices to the app.", RouterException.Code.UNSUPPORTED)

        near?.forEach { (i, p) ->
            learn(p)
            for (n in p.indexes("ADMACAddress")) {
                val m = mac(p["ADMACAddress$n"]) ?: continue
                list[m] = Device(m, p["DeviceName$n"].orNull(), p["ADIPAddress$n"].orNull(), true, false, status?.let { bandOf(it, i) }, status?.get("ESSID$i").orNull(), p["RSSI$n"]?.trim()?.toIntOrNull()?.takeIf { it < 0 })
            }
        }
        // The router forgets an address in this table within minutes, so a device in it is here now.
        ports?.let { p -> for (n in p.indexes("MACAddr")) {
            val m = mac(p["MACAddr$n"]) ?: continue; val port = p["LanName$n"].orEmpty()
            if (m !in list && (port.startsWith("LAN", true) || port.startsWith("SSID", true))) list[m] = Device(m, wired = port.startsWith("LAN", true))
        } }
        val leases = dhcp?.let { LEASE.findAll(it.html).mapNotNull { r -> mac(r.groupValues[1])?.let { m -> Triple(m, r.groupValues[2], text(r.groupValues[4])) } }.toList() }.orEmpty()
        val names = leases.associateBy { it.first }
        arp?.let { p -> for (n in p.indexes("MACAddr")) {
            val m = mac(p["MACAddr$n"]) ?: continue; val ip = p["DestIP$n"].orNull() ?: continue
            if (m == "00:00:00:00:00:00") continue
            val now = list[m]
            if (now != null) { if (now.ip == null) list[m] = now.copy(ip = ip) }
            // Without the other table this is the only sign of cable devices. The provider's side must stay out.
            else if (ports == null && dhcp != null && inHome(ip, dhcp)) list[m] = Device(m, ip = ip)
        } }
        val seesOnline = near != null || ports != null || arp != null
        for ((m, ip, name) in leases) { val now = list[m]; list[m] = now?.copy(name = now.name ?: name, ip = now.ip ?: ip) ?: Device(m, name, ip, online = !seesOnline) }
        val blocked = if (Cap.BLOCKED_LIST in found) part { blocked().map { it.mac }.toSet() } else null
        return list.values.map { it.copy(name = it.name ?: names[it.mac]?.third, blocked = blocked?.contains(it.mac)) }
    }
    private fun text(cell: String): String? = unescape(ZteReply.unescape(cell.replace("&nbsp;", " "))).orNull()?.takeIf { it != "-" }

    private fun ip4(s: String?): Long? = s?.split(".")?.takeIf { it.size == 4 }?.map { it.trim().toLongOrNull()?.takeIf { n -> n in 0..255 } ?: return null }?.fold(0L) { a, b -> a * 256 + b }
    private fun inHome(ip: String, dhcp: Page): Boolean { val a = ip4(ip) ?: return false; val b = ip4(dhcp["IPAddress"]) ?: return false; val mask = ip4(dhcp["SubnetMask"]) ?: return false; return a and mask == b and mask }

    // Blocking: rules that drop everything from one device

    private class Rule(val index: Int, val mac: String, val on: Boolean)
    private fun rules(p: Page) = p.indexes("SrcMAC").mapNotNull { i -> mac(p["SrcMAC$i"])?.let { Rule(i, it, p["Enable$i"] == "1" && p["Action$i"].equals("Discard", true)) } }

    override fun blocked(): List<Blocked> { if (Cap.BLOCKED_LIST !in found) no(); return rules(read(FILTER)).filter { it.on }.map { Blocked(it.mac) }.distinct() }

    override fun block(mac: String, name: String?) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        val p = read(FILTER)
        if (rules(p).any { it.on && it.mac == m }) return
        submit(FILTER, p, listOf("IF_ACTION" to "add", "Enable" to "1") + RULE.toList() + listOf("SrcMAC" to m.lowercase(), "DstMAC" to ""))
        confirm { rules(read(FILTER)).any { it.on && it.mac == m } }
    }

    override fun unblock(mac: String) {
        if (Cap.BLOCK !in found) no()
        val m = mac(mac) ?: throw RouterException("That is not the address of a device.")
        // The router numbers its rules again after each removal, so the list is read before every one.
        for (i in 1..20) {
            val p = read(FILTER); val before = rules(p); val r = before.firstOrNull { it.mac == m && it.on } ?: return
            submit(FILTER, p, listOf("IF_ACTION" to "delete", "IF_INDEX" to r.index.toString()))
            confirm { rules(read(FILTER)).count { it.mac == m } < before.count { it.mac == m } }
        }
    }

    // Wi-Fi

    private fun bandOf(p: Page, i: Int): String? = (p["ChannelInUsed$i"] ?: p["ChannelInUsed0"])?.trim()?.toIntOrNull()?.let { if (it in 1..14) "2.4" else if (it >= 36) "5" else null }
    private fun decrypted(p: Page): String? = p["KeyPassphrase"].orNull()?.let { ZteCrypto.decrypt(p.token, ivOf(p.token), it) }.takeIf { !it.isNullOrEmpty() }
    private fun ivOf(token: String) = if (token.length > 15) token.substring(5, 15) else token

    override fun networks(): List<WifiNet> {
        if (Cap.WIFI !in found) no()
        // The page with the password shows the first network.
        val first = if (Cap.WIFI_PASSWORD in found) part { decrypted(read(SECURITY)) } else null
        return listOf(WIFI to "1", WIFI_5 to "2").filter { it.first in pages }.flatMap { (page, radio) ->
            val p = part { read(page) } ?: return@flatMap emptyList()
            p.indexes("ESSID").mapNotNull { i ->
                val ssid = p["ESSID$i"].orEmpty(); if (ssid.isEmpty()) return@mapNotNull null
                val id = "$radio.$i"
                WifiNet(id, ssid, bandOf(p, i) ?: if (radio == "2") "5" else null, p["Enable$i"] == "1", security = when (p["BeaconType$i"]) { "None" -> "open"; "Basic" -> "wep"; "WPA" -> "wpa"; "WPAand11i" -> "wpa+wpa2"; "11i" -> "wpa2"; else -> null }, radioId = radio, password = if (id == FIRST) first else null)
            }
        }
    }

    override fun updateNetwork(id: String, change: WifiChange) {
        if (change.ssid == null && change.password == null && change.enabled == null && change.hidden == null && change.security == null) return
        if (change.enabled != null || change.hidden != null || change.security != null || change.ssid != null && Cap.WIFI_NAME !in found || change.password != null && Cap.WIFI_PASSWORD !in found) no()
        if (id != FIRST) throw RouterException("On this router the app can only change the first Wi-Fi network.", RouterException.Code.UNSUPPORTED)
        change.ssid?.let { if (it.isEmpty() || it.toByteArray().size > 32 || it.any { c -> c < ' ' }) throw RouterException("A Wi-Fi name has 1 to 32 characters, and fewer in Arabic.") }
        change.password?.let { if (it.length !in 8..63 || !plain(it)) throw RouterException("The Wi-Fi password must have 8 to 63 English letters, digits and signs.") }
        change.password?.let { w ->
            val p = read(SECURITY)
            if (decrypted(p) != w) {
                submit(SECURITY, p, whole(p, mapOf("IF_ACTION" to "apply", "IF_INDEX" to "0", "KeyPassphrase" to ZteCrypto.encrypt(p.token, ivOf(p.token), w))))
                confirm { decrypted(read(SECURITY)) == w }
            }
        }
        change.ssid?.let { s ->
            val p = read(NAME)
            if (p["ESSID"] != s) {
                submit(NAME, p, whole(p, mapOf("IF_ACTION" to "apply", "IF_INDEX" to "0", "ESSID" to s)))
                confirm { read(NAME)["ESSID"] == s }
            }
        }
    }
    private fun plain(s: String) = s.all { it in ' '..'~' }

    override fun radios(): List<Radio> {
        if (Cap.CHANNEL !in found) no()
        val p = read(BASIC); val status = if (WIFI in pages) part { read(WIFI) } else null
        val auto = isAuto(p); val set = p["Channel"]?.trim()?.toIntOrNull()?.takeIf { it > 0 }; val used = status?.get("ChannelInUsed0")?.trim()?.toIntOrNull()?.takeIf { it > 0 }
        val width = p["BandWidth"].orNull()
        return listOf(Radio("1", if ((used ?: set ?: 1) >= 36) "5" else "2.4", p["RadioStatus"]?.let { it != "0" } ?: (status?.get("RadioStatus0") != "0"), used ?: set.takeIf { !auto }, auto, width?.let { Regex("^(\\d+)\\s*MHz$", RegexOption.IGNORE_CASE).find(it)?.groupValues?.get(1)?.toInt() }, width?.equals("Auto", true)))
    }
    private fun isAuto(p: Page) = p["Channel"].equals("Auto", true) || p["AutoChannelEnabled"] == "1"

    override fun updateRadio(id: String, change: RadioChange) {
        if (Cap.CHANNEL !in found || change.widthMhz != null) no()
        val c = change.channel ?: return
        if (id != "1") throw RouterException("The router doesn't have that Wi-Fi band.")
        if (c !in 0..13) throw RouterException("Choose a channel from 1 to 13, or automatic.")
        val p = read(BASIC)
        val want = LinkedHashMap<String, String>()
        if ("AutoChannelEnabled" in p.values) { want["AutoChannelEnabled"] = if (c == 0) "1" else "0"; if (c > 0) want["Channel"] = "$c" } else want["Channel"] = if (c == 0) "Auto" else "$c"
        if (want.all { p[it.key] == it.value }) return
        submit(BASIC, p, whole(p, mapOf("IF_ACTION" to "apply") + want))
        confirm { val now = read(BASIC); want.all { now[it.key] == it.value } }
    }

    override fun reboot() {
        if (Cap.REBOOT !in found) no()
        val p = read(RESTART)
        submit(RESTART, p, listOf("IF_ACTION" to "devrestart", "IF_ERRORSTR" to "SUCC", "IF_ERRORPARAM" to "SUCC", "IF_ERRORTYPE" to "-1", "flag" to "1"))
        signedIn = false
    }

    private companion object {
        const val INFO = "status_dev_info_t.gch"; const val WAN = "IPv46_status_wan2_if_t.gch"; const val WIFI = "status_wlanm_info1_t.gch"; const val WIFI_5 = "status_wlanm_info2_t.gch"
        const val NEAR = "net_wlanm_assoc1_t.gch"; const val DHCP = "net_dhcp_dynamic_t.gch"; const val ARP = "manager_diag_arpTable_t.gch"; const val PORTS = "manager_diag_macTable_t.gch"
        const val NAME = "net_wlanm_essid1_t.gch"; const val SECURITY = "net_wlanm_secrity1_t.gch"; const val BASIC = "net_wlanm_conf1_t.gch"; const val FILTER = "sec_macfilter_conf_t.gch"; const val RESTART = "manager_dev_conf_t.gch"
        const val SSID_ID = "IGD.LD1.WLAN"; const val FIRST = "1.0"
        val RULE = linkedMapOf("Action" to "Discard", "Type" to "Bridge+Route", "Protocol" to "ALL")
        val RULE_FIELDS = listOf("Enable", "Action", "Type", "Protocol", "SrcMAC", "DstMAC")
        val VALUE = Regex("Transfer_meaning\\('([^']*)'\\s*,\\s*'([^']*)'\\)")
        val SESSION = Regex("\\bsession_token\\s*=\\s*\"([^\"]+)\"")
        val SETTER = Regex("tokenInput\\.setAttribute\\(\"value\",\\s*\"?(\\d+)\"?\\)")
        val LEASE = Regex("<td[^>]*>\\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\\s*</td>\\s*<td[^>]*>\\s*([0-9.]+)\\s*</td>\\s*<td[^>]*>([^<]*)</td>(?:\\s*<td[^>]*>([^<]*)</td>)?")

        /** The pages write most signs as \x2d, one per byte. */
        fun unescape(s: String): String {
            if ("\\x" !in s) return s
            val out = ByteArrayOutputStream(); var i = 0
            while (i < s.length) {
                val b = if (s.startsWith("\\x", i) && i + 4 <= s.length) s.substring(i + 2, i + 4).toIntOrNull(16) else null
                if (b != null) { out.write(b); i += 4 } else { val c = s.codePointAt(i); val n = Character.charCount(c); out.write(s.substring(i, i + n).toByteArray()); i += n }
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        }
    }
}
