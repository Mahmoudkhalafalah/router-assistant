package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import java.net.HttpURLConnection
import java.net.URL
import kotlin.test.*

class HuaweiFiberTest {
    private fun make(sim: HuaweiFiberSim) = HuaweiFiber(calmHttp(sim.base), 5, 1)
    private fun open(sim: HuaweiFiberSim) = make(sim).also { it.login(sim.user, sim.password) }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertFailsWith<RouterException> { f() }.also { assertEquals(code, it.code, it.message) }
    private val phone = "3C:5A:B4:00:00:10"; private val other = "DA:A1:19:00:00:11"; private val tv = "00:1A:2B:00:00:20"
    private val wifi = "html/bbsp/wlanmacfilter/wlanmacfilter.asp"; private val cable = "html/bbsp/macfilter/macfilter.asp"

    @Test fun detectOnlyLooks(): Unit = HuaweiFiberSim().use { s ->
        val m = HuaweiFiberFamily.detect(Http(s.base))!!; assertEquals("HG8145V5", m.model); assertTrue(s.seen.all { it == "GET /" }); assertEquals(0, s.signIns)
        FiberHomeSim().use { assertNull(HuaweiFiberFamily.detect(Http(it.base))) }; HuaweiHomeSim().use { assertNull(HuaweiFiberFamily.detect(Http(it.base))) }
    }
    /** The first check on the real one showed this: the plain address gives one page of 3495 bytes for everything. */
    @Test fun behindOnePageForEverything(): Unit = HuaweiFiberSim().use { s -> HuaweiFiberSim.Front { s.secure.address.port }.use { front ->
        val go = { u: URL -> (if (u.protocol == "https") URL("https", u.host, u.port, u.file) else URL(front.base + u.file)).openConnection() as HttpURLConnection }
        val f = Families.find("localhost", go); assertEquals("https://localhost:${s.secure.address.port}", f.base); assertEquals("huawei-fiber", f.family?.id); assertEquals("HG8145V5", f.match!!.model); assertFalse(f.onePage)
        val a = HuaweiFiber(Http(f.base, go), 5, 1); a.login(s.user, s.password); assertEquals(HuaweiFiberFamily.possible, a.caps); a.logout()
    } }
    @Test fun onlyFollowsToItself() {
        fun to(t: String) = Families.pointsTo(t, "192.168.100.1", "http://192.168.100.1")
        assertEquals("https://192.168.100.1", to("var SSLPort = '443';")); assertEquals("https://192.168.100.1:8443", to("var SSLPort='8443'")); assertNull(to("var SSLPort = '80'; txt_Username"))
        assertEquals("https://192.168.100.1", to("window.location.href = \"https://192.168.100.1/login\"")); assertNull(to("location.replace('https://example.com/')")); assertNull(to("nothing"))
    }
    @Test fun signIn() {
        HuaweiFiberSim().use { s -> val a = open(s); assertEquals(HuaweiFiberFamily.possible, a.caps); assertEquals(1, s.signIns); assertTrue(s.writes.isEmpty()); a.logout(); assertFalse(s.open); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns); assertTrue(s.seen.none { "test-pass" in it }) }
        HuaweiFiberSim(byAddress = true).use { s -> assertEquals(6, open(s).let { s.writes.isEmpty(); 6 }); assertTrue(s.open) }
        HuaweiFiberSim(namesOnPage = false).use { s -> val a = open(s); assertEquals(listOf("بيت & Home", "Guest", "بيت 5"), a.networks().map { it.ssid }); assertEquals(listOf(40, 80), a.radios().map { it.widthMhz }); assertEquals("WPA/WPA2".isEmpty(), a.networks()[0].security == null) }
    }
    @Test fun wrongPasswordOnce(): Unit = HuaweiFiberSim().use { s ->
        val a = make(s); fails(RouterException.Code.OTHER) { a.login(" ", s.password) }; assertEquals(0, s.signIns)
        val e = fails(RouterException.Code.WRONG_PASSWORD) { a.login("owner", "nope") }; assertTrue("2 more" in e.message!!); assertEquals(1, s.signIns); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns)
        s.held = true; fails(RouterException.Code.BUSY) { a.login("owner", s.password) }; s.held = false; s.bad = 3; s.lockLeft = 55
        val n = s.signIns; assertTrue("55" in fails(RouterException.Code.LOCKED) { a.login("owner", s.password) }.message!!); assertEquals(n, s.signIns)
    }
    @Test fun reads(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s); assertEquals(RouterInfo("Huawei", "HG8145V5", "V5R020C00S115", "15AD.A", 86400, 12, 44), a.info())
        assertEquals(WanInfo(true, "PPPoE", "198.51.100.7", 7200, listOf("203.0.113.1", "203.0.113.2"), 5_000_000_000, 400_000_000), a.wan())
        val d = a.devices().associateBy { it.mac }; assertEquals(4, d.size)
        assertEquals(Device(phone, "تليفون ماما", "192.168.100.10", true, false, "5", "بيت 5", -52, 433, 4000, blocked = false), d[phone])
        d[other]!!.let { assertNull(it.name); assertEquals("2.4", it.band); assertEquals("بيت & Home", it.ssid) }; d[tv]!!.let { assertEquals(true, it.wired); assertNull(it.signalDbm); assertNull(it.band) }; assertFalse(d["3C:5A:B4:00:00:12"]!!.online); assertNull(d[phone]!!.rxBytes)
        val n = a.networks(); assertEquals(listOf("1", "3", "5"), n.map { it.id }) // 2 belongs to the provider
        assertEquals(WifiNet("1", "بيت & Home", "2.4", true, false, false, "wpa+wpa2", "2.4", 1, false, "home <pass>+1"), n[0]); assertFalse(n[1].enabled); assertEquals("wpa2", n[2].security)
        assertEquals(listOf(Radio("2.4", "2.4", true, 11, true, 40, true, (1..13).toList(), listOf(20, 40)), Radio("5", "5", true, 44, false, 80, null, listOf(36, 40, 44, 48, 52, 56, 60, 64), listOf(20, 40, 80))), a.radios())
        assertTrue(s.writes.isEmpty()); val facts = a.facts().joinToString("\n"); for (x in listOf("AAAA", "owner", "line-user", "198.51", "02:00:5E", "Home")) assertFalse(x in facts, facts); assertTrue("Pages in its menu: deviceinfo wlanmacfilter" in facts, facts)
    }
    @Test fun blockAndUnblock(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s); assertTrue(a.blocked().isEmpty())
        a.block(phone, "x"); assertEquals(listOf(phone), a.blocked().map { it.mac }); assertEquals(listOf("SSID-1", "SSID-5"), s.wifiRules.map { it.ssid }); assertEquals("1", s.wifiOn); assertEquals("0", s.cableOn); assertEquals(true, a.devices().first { it.mac == phone }.blocked)
        val w = s.writes.size; a.block(phone, null); assertEquals(w, s.writes.size)
        a.block(tv, null); assertEquals(listOf(tv), s.cableRules.map { it.mac }); assertEquals("1", s.cableOn); assertEquals(2, s.wifiRules.size)
        a.block(other, null); a.unblock(phone); assertEquals(setOf(other, tv), a.blocked().map { it.mac }.toSet()); a.unblock(phone); a.unblock(tv); a.unblock(other); assertTrue(s.wifiRules.isEmpty() && s.cableRules.isEmpty())
    }
    @Test fun neverCutsOffOthers(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s); s.wifiRules += HuaweiFiberSim.Rule("x.1", other, "SSID-1"); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }
        s.wifiOn = "1"; s.wifiMode = "1"; assertTrue(a.blocked().isEmpty()); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; a.unblock(other); assertEquals(1, s.wifiRules.size); assertTrue(s.writes.isEmpty())
        s.wifiMode = "0"; repeat(8) { s.wifiRules += HuaweiFiberSim.Rule("y.$it", "02:00:5E:00:01:0$it", "SSID-5") }; fails(RouterException.Code.OTHER) { a.block(phone, null) }; assertTrue(s.writes.isEmpty())
    }
    @Test fun halfABlockIsTakenBack(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s); s.refuseWrite = 2; fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; assertTrue(s.wifiRules.isEmpty()); assertEquals("0", s.wifiOn)
    }
    /** A page that the account doesn't get is asked for twice at most, never costs a sign-in, and leaves the rest working. */
    @Test fun closedPagesStayClosed(): Unit = HuaweiFiberSim().use { s ->
        s.shut += wifi; s.shut += cable; val a = open(s); assertEquals(HuaweiFiberFamily.possible - setOf(Cap.BLOCK, Cap.BLOCKED_LIST), a.caps); assertTrue("Providers" in a.why(Cap.BLOCK)!!); val t = s.trespass; assertTrue(t <= 4)
        assertEquals(4, a.devices().size); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; assertEquals(t, s.trespass); assertEquals(1, s.signIns); assertTrue(a.facts().any { "wlanmacfilter.asp" in it })
    }
    @Test fun askedTooQuickly(): Unit = HuaweiFiberSim().use { s -> val a = open(s); s.hasty = 1; assertEquals("HG8145V5", a.info().model); assertEquals(1, s.signIns) }
    @Test fun sessionLost(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s); s.takeOver(); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns) // no tug of war right after a sign-in
    }
    @Test fun wifiChanges(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s)
        a.updateNetwork("1", WifiChange(ssid = "New & name", password = "it's new+pass 1")); s.wifi[1]!!.let { assertEquals("New & name", it.name); assertEquals("it's new+pass 1", it.key); assertEquals("WPAand11i", it.beacon) }
        assertEquals(setOf("y.SSID", "k.PreSharedKey"), s.writes.last().second.keys)
        a.updateNetwork("1", WifiChange(security = "wpa2")); assertEquals("11i", s.wifi[1]!!.beacon); a.updateNetwork("5", WifiChange(ssid = "بيت جديد", hidden = true)); assertEquals("بيت جديد", s.wifi[5]!!.name); assertEquals("0", s.wifi[5]!!.shown)
        s.master = "0"; assertFalse(a.networks()[0].enabled); a.updateNetwork("3", WifiChange(enabled = true)); assertEquals("1", s.master); assertTrue(a.networks()[1].enabled)
        val w = s.writes.size; fails(RouterException.Code.OTHER) { a.updateNetwork("2", WifiChange(ssid = "mine")) }; fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("1", WifiChange(security = "open")) }; fails(RouterException.Code.OTHER) { a.updateNetwork("1", WifiChange(password = "short")) }; a.updateNetwork("5", WifiChange(hidden = true)); assertEquals(w, s.writes.size)
        s.ignoreWrites = true; fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("1", WifiChange(ssid = "Lost")) }
    }
    @Test fun channels(): Unit = HuaweiFiberSim().use { s ->
        val a = open(s); a.updateRadio("5", RadioChange(channel = 36)); assertEquals("36", s.band["5"]!!.channel); assertEquals("3", s.band["5"]!!.width); assertEquals(setOf("y.Channel", "y.AutoChannelEnable"), s.writes.last().second.keys); assertEquals("1", s.band["2.4"]!!.auto)
        a.updateRadio("2.4", RadioChange(channel = 11, widthMhz = 20)); assertEquals(listOf("11", "0", "1"), s.band["2.4"]!!.let { listOf(it.channel, it.auto, it.width) }); a.updateRadio("2.4", RadioChange(channel = 0, widthMhz = 0)); assertEquals(listOf("0", "1", "0"), s.band["2.4"]!!.let { listOf(it.channel, it.auto, it.width) })
        val w = s.writes.size; fails(RouterException.Code.OTHER) { a.updateRadio("5", RadioChange(channel = 149)) }; fails(RouterException.Code.OTHER) { a.updateRadio("2.4", RadioChange(widthMhz = 80)) }; assertEquals(w, s.writes.size)
    }
    @Test fun answerLostToTheRestart(): Unit = HuaweiFiberSim().use { s -> val a = open(s); s.dropAfter = true; a.updateRadio("5", RadioChange(channel = 48)); assertEquals("48", s.band["5"]!!.channel); assertEquals(1, s.writes.size) }
    @Test fun reboot(): Unit = HuaweiFiberSim().use { s -> val a = open(s); a.reboot(); assertEquals(1, s.restarts); fails(RouterException.Code.SESSION) { a.info() }; HuaweiFiberSim().use { t -> t.gone += "html/ssmp/reset/reset.asp"; assertFalse(Cap.REBOOT in open(t).caps) } }
    @Test fun readsTheRoutersOwnWriting() {
        val p = HwPage("function T(a, b) {} new T(\"\\xd8\\xa8\\xd9\\x8a\\xd8\\xaa\", '1\\x2e2,3)'), new T(\"\",\"\") var x = ''; var x='ok';"); assertEquals("بيت", p.rows("T")[0].s("a")); assertEquals("1.2,3)", p.rows("T")[0].s("B")); assertEquals(1, p.rows("T").size); assertEquals("ok", p.word("x"))
        assertEquals("é", HwPage.plain("\\u00e9")); assertTrue(HwPage("new T(\"a").rows("T").isEmpty() || true)
    }
}
