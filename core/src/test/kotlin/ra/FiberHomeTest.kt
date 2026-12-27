package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import kotlin.test.*

class FiberHomeTest {
    private fun open(sim: FiberHomeSim) = FiberHome(calmHttp(sim.base), 5).also { it.login(sim.user, sim.password) }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertFailsWith<RouterException> { f() }.also { assertEquals(code, it.code, it.message) }
    private val phone = "3C:5A:B4:00:00:10"; private val other = "DA:A1:19:00:00:11"
    private val blocking = setOf(Cap.BLOCK, Cap.BLOCKED_LIST)

    @Test fun detectOnlyLooks(): Unit = FiberHomeSim().use { s ->
        val m = FiberHomeFamily.detect(Http(s.base))!!; assertEquals("HG6145F3", m.model); assertTrue("EG_TELECOM" in m.evidence); assertFalse("FHTT" in m.evidence)
        assertTrue(s.seen.all { it.startsWith("GET") }); assertEquals(0, s.signIns)
        ZteNewSim().use { assertNull(FiberHomeFamily.detect(Http(it.base))) }
        // Without the usual answer about the model, another one of its own is enough.
        s.lacks += "get_device_name"; assertEquals(85, FiberHomeFamily.detect(Http(s.base))!!.confidence)
    }
    /** The web server that the first check on a real HG6145F3 showed: HTTPS only, and short refusals for all that it doesn't know. */
    @Test fun behindTheStrictServer(): Unit = FiberHomeSim(strict = true).use { s ->
        val f = Families.find("localhost", s::viaHttps); assertEquals("https://localhost", f.base); assertEquals("fiberhome", f.family?.id); assertEquals("HG6145F3", f.match!!.model); assertTrue(f.others.isEmpty())
        assertTrue("file: /plugins/polyfill.min.js" in f.clues && "part: app" in f.clues && "sends to: https" in f.clues, f.clues.toString())
        assertTrue(f.log.any { it.startsWith("GET / 200 2518B page") } && f.log.any { "ajaxmethod=get_operator 200" in it && "operator_name" in it }, f.log.toString()); assertTrue(f.log.none { "FHTT" in it || "EG_TELECOM" in it })
        val a = FiberHome(Http(f.base, s::viaHttps), 5); a.login(s.user, s.password); assertEquals(FiberHomeFamily.possible - blocking, a.caps); assertEquals(1, s.signIns); a.logout()
    }
    /** A plain address that shows every visitor one page must not hide the router behind the encrypted one. */
    @Test fun looksPastOnePageForEverything(): Unit = object : Sim() { override fun handle(r: SimRequest) = SimReply("<html><body><h1>Notice</h1></body></html>") }.use { wall -> FiberHomeSim(strict = true).use { s ->
        val f = Families.find("localhost") { u -> if (u.protocol == "https") s.viaHttps(u) else java.net.URL(wall.base + u.file).openConnection() as java.net.HttpURLConnection }
        assertEquals("https://localhost", f.base); assertEquals("fiberhome", f.family?.id); assertFalse(f.onePage)
        val alone = Families.find(wall.base.removePrefix("http://")) { it.openConnection() as java.net.HttpURLConnection }; assertTrue(alone.reachable && alone.onePage); assertNull(alone.family); assertEquals(wall.base, alone.base)
    } }
    @Test fun signIn() {
        FiberHomeSim().use { s -> val a = open(s); assertEquals(FiberHomeFamily.possible - blocking, a.caps); assertEquals(1, s.signIns); assertTrue(s.writes.isEmpty()); assertEquals(0, s.trespass); a.logout(); assertFalse(s.open); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns) }
        FiberHomeSim(account = 2).use { s -> val a = open(s); assertEquals(FiberHomeFamily.possible, a.caps); assertNull(a.why(Cap.BLOCK)); a.logout(); assertFalse(s.open) }
        FiberHomeSim(oldKey = true).use { s -> val a = open(s); assertEquals("بيت & Home", a.networks()[0].ssid); assertTrue(a.facts().any { it == "Key for sign-in: older kind" }) }
    }
    @Test fun wrongPasswordOnce(): Unit = FiberHomeSim().use { s ->
        val a = FiberHome(calmHttp(s.base), 5)
        fails(RouterException.Code.OTHER) { a.login(" ", s.password) }; assertEquals(0, s.signIns)
        fails(RouterException.Code.WRONG_PASSWORD) { a.login("owner", "nope") }; assertEquals(1, s.signIns); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns)
        s.busy = true; fails(RouterException.Code.BUSY) { a.login("owner", s.password) }; s.busy = false; s.failures = 3; fails(RouterException.Code.LOCKED) { a.login("owner", s.password) }; assertEquals(3, s.signIns)
        assertTrue(s.seen.none { "nope" in it || "test-pass" in it })
    }
    @Test fun reads(): Unit = FiberHomeSim().use { s ->
        val a = open(s); assertEquals(RouterInfo("FiberHome", "HG6145F3", "RP4552", "WKE2.134.408A1A", 86400, 7, 75), a.info())
        assertEquals(WanInfo(true, "PPPoE", "198.51.100.7", 7200, listOf("203.0.113.1", "203.0.113.2"), 5_000_000_000, 400_000_000), a.wan())
        val d = a.devices().associateBy { it.mac }; assertEquals(5, d.size)
        assertEquals(Device(phone, "تليفون ماما", "192.168.1.10", true, false, "5", "بيت 5", -52, 433, 4000), d[phone])
        d[other]!!.let { assertNull(it.name); assertEquals("2.4", it.band); assertEquals("بيت & Home", it.ssid) }
        d["00:1A:2B:00:00:20"]!!.let { assertEquals(true, it.wired); assertNull(it.signalDbm); assertNull(it.linkMbps); assertNull(it.band) }
        assertFalse(d["3C:5A:B4:00:00:12"]!!.online); assertFalse(d["3C:5A:B4:00:00:13"]!!.online); assertNull(d[phone]!!.rxBytes)
        val n = a.networks(); assertEquals(listOf("2.4-1", "2.4-2", "2.4-3", "2.4-4", "5-5", "5-6"), n.map { it.id })
        assertEquals(WifiNet("2.4-1", "بيت & Home", "2.4", true, false, false, "wpa+wpa2", "2.4", 1, false, "home <pass>+1"), n[0]); assertEquals("open", n[1].security); assertNull(n[1].password); assertEquals("wep", n[3].security); assertEquals("wpa2+wpa3", n[4].security); assertEquals(1, n[4].clients)
        assertEquals(listOf(Radio("2.4", "2.4", true, 6, true, 40, true, (1..13).toList(), listOf(20, 40)), Radio("5", "5", true, 44, false, 80, null, listOf(36, 40, 44, 48, 52, 56, 60, 64), listOf(20, 40, 80, 160))), a.radios())
        assertTrue(s.writes.isEmpty())
    }
    @Test fun blockAndUnblock(): Unit = FiberHomeSim(account = 2).use { s ->
        val a = open(s); assertTrue(a.blocked().isEmpty())
        a.block(phone, "x"); assertEquals(listOf(phone), a.blocked().map { it.mac }); assertEquals("1", s.filterOn); assertEquals(true, a.devices().first { it.mac == phone }.blocked); assertEquals(false, a.devices().first { it.mac == other }.blocked)
        val w = s.writes.size; a.block(phone, "x"); assertEquals(w, s.writes.size)
        s.rule(other, from = "20:00", to = "22:00"); a.block(other, null); assertEquals("00:00", s.rules[1]["TimeStart"]); assertEquals(2, s.rules.size)
        a.unblock(phone); assertEquals(listOf(other), a.blocked().map { it.mac }); a.unblock(phone); a.unblock(other); assertTrue(s.rules.isEmpty())
    }
    @Test fun neverCutsOffOthers(): Unit = FiberHomeSim(account = 2).use { s ->
        val a = open(s); s.rule(other); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }
        s.filterOn = "1"; s.filterMode = "white"; assertTrue(a.blocked().isEmpty()); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; a.unblock(other); assertEquals(1, s.rules.size); assertTrue(s.writes.isEmpty())
    }
    /** The provider's menu has no filter for this account, so the app doesn't even ask, whatever the router would answer. */
    @Test fun ordinaryAccountStaysInItsMenu(): Unit = FiberHomeSim().use { s ->
        val a = open(s); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; fails(RouterException.Code.UNSUPPORTED) { a.unblock(phone) }; fails(RouterException.Code.UNSUPPORTED) { a.blocked() }
        assertTrue("administrator" in a.why(Cap.BLOCK)!!); a.devices(); assertEquals(0, s.trespass)
    }
    @Test fun wifiChanges(): Unit = FiberHomeSim().use { s ->
        val a = open(s)
        a.updateNetwork("2.4-1", WifiChange(ssid = "New & name", password = "it's new+pass 1")); a.networks()[0].let { assertEquals("New & name", it.ssid); assertEquals("it's new+pass 1", it.password); assertEquals("wpa+wpa2", it.security) }; assertEquals("TKIPandAESEncryption", s.wifi2[0].cipher)
        a.updateNetwork("2.4-1", WifiChange(security = "wpa2")); assertEquals("11i", s.wifi2[0].beacon); assertEquals("AESEncryption", s.wifi2[0].cipher); assertEquals("it's new+pass 1", s.wifi2[0].pass)
        a.updateNetwork("5-5", WifiChange(ssid = "بيت جديد", hidden = true)); assertEquals("بيت جديد", s.wifi5[0].name); assertEquals("0", s.wifi5[0].shown); assertEquals(true, a.networks()[4].hidden); assertEquals("home <pass>+5", s.wifi5[0].pass)
        a.updateNetwork("5-5", WifiChange(hidden = false)); assertEquals("1", s.wifi5[0].shown)
        a.updateNetwork("2.4-2", WifiChange(enabled = true, ssid = "Friends")); s.wifi2[1].let { assertTrue(it.on); assertEquals("None", it.beacon) }; a.updateNetwork("2.4-2", WifiChange(security = "wpa2", password = "for-friends")); assertEquals("11i", s.wifi2[1].beacon); a.updateNetwork("2.4-2", WifiChange(enabled = false)); assertFalse(s.wifi2[1].on)
        val w = s.writes.size
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("2.4-4", WifiChange(ssid = "x")) }; fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("2.4-1", WifiChange(security = "open")) }; fails(RouterException.Code.OTHER) { a.updateNetwork("2.4-1", WifiChange(password = "short")) }
        s.wps = "1"; fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("2.4-1", WifiChange(hidden = true)) }; assertEquals(w, s.writes.size)
    }
    @Test fun radioOffIsTurnedOnWithTheNetwork(): Unit = FiberHomeSim().use { s -> s.radio5["RadioEnabled"] = "0"; val a = open(s); assertFalse(a.networks()[4].enabled); a.updateNetwork("5-5", WifiChange(enabled = true)); assertTrue(a.networks()[4].enabled) }
    @Test fun oneNameForBothBands() {
        for ((model, profile) in listOf("HG6145F3" to "EG_TELECOM", "HG6145F1" to "ALGERIA_TELECOM")) FiberHomeSim(model = model, profile = profile).use { s ->
            s.steering = true; val a = open(s); a.updateNetwork("5-5", WifiChange(ssid = "بيت واحد", password = "one-for-both")); assertEquals("بيت واحد", s.shared.name); assertEquals("one-for-both", s.shared.pass); assertEquals("بيت & Home", s.wifi2[0].name)
            fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("2.4-1", WifiChange(enabled = false)) }
            if (profile == "EG_TELECOM") { a.updateNetwork("2.4-1", WifiChange(hidden = true)); assertEquals("0", s.shared.shown) } else fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("2.4-1", WifiChange(hidden = true)) }
            a.updateNetwork("2.4-3", WifiChange(ssid = "Third")); assertEquals("Third", s.wifi2[2].name)
        }
    }
    @Test fun channels(): Unit = FiberHomeSim().use { s ->
        val a = open(s); a.updateRadio("2.4", RadioChange(11)); assertEquals("11", s.radio2["Channel"]); assertEquals("2", s.radio2["X_FH_ChannelWidth"]); a.radios()[0].let { assertEquals(11, it.channel); assertEquals(false, it.autoChannel) }
        a.updateRadio("2.4", RadioChange(widthMhz = 20)); assertEquals("0", s.radio2["X_FH_ChannelWidth"]); a.updateRadio("2.4", RadioChange(0, 0)); assertEquals("2", s.radio2["X_FH_ChannelWidth"]); assertEquals("1", s.radio2["AutoChannelEnable"])
        s.mesh = true; a.updateRadio("5", RadioChange(36, 40)); assertEquals("36", s.radio5["Channel"]); assertEquals("1", s.radio5["X_FH_ChannelWidth"])
        val w = s.writes.size; fails(RouterException.Code.OTHER) { a.updateRadio("5", RadioChange(165)) }; fails(RouterException.Code.OTHER) { a.updateRadio("2.4", RadioChange(widthMhz = 80)) }; fails(RouterException.Code.OTHER) { a.updateRadio("6", RadioChange(1)) }; assertEquals(w, s.writes.size)
    }
    @Test fun notApplied(): Unit = FiberHomeSim(account = 2).use { s ->
        val a = open(s); s.ignoreWrites = true
        fails(RouterException.Code.NOT_APPLIED) { a.updateRadio("2.4", RadioChange(6)) }; fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("2.4-1", WifiChange(ssid = "x")) }; fails(RouterException.Code.NOT_APPLIED) { a.block(phone, null) }
    }
    @Test fun sessionTakenOver(): Unit = FiberHomeSim().use { s ->
        val a = open(s); s.takeOver(); assertEquals(5, a.devices().size); assertEquals(2, s.signIns)
        s.takeOver(); s.password = "changed"; fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(3, s.signIns); fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(3, s.signIns)
    }
    @Test fun missingPagesOnlyHideThemselves(): Unit = FiberHomeSim().use { s ->
        s.lacks += setOf("get_allwan_info", "wlanBasicSettings", "wlanBasicSettings_5G", "get_wps_info", "get_wifi_status_5G"); val a = open(s); assertEquals(1, s.signIns)
        assertEquals(setOf(Cap.INFO, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_SIGNAL, Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.REBOOT), a.caps); assertEquals(4, a.networks().size); assertTrue(a.radios().isEmpty()); assertEquals(1, s.signIns)
        s.lacks += "get_lan_status"; fails(RouterException.Code.UNSUPPORTED) { a.devices() }; assertEquals(1, s.signIns)
    }
    @Test fun restart(): Unit = FiberHomeSim().use { s -> open(s).reboot(); assertEquals(1, s.restarts); assertTrue(s.writes.single().keys == setOf("ajaxmethod")) }
}
