package ra

import ra.sim.calmHttp
import ra.router.*
import ra.sim.OpenWrtSim
import kotlin.test.*

class OpenWrtTest {
    private fun on(sim: OpenWrtSim) = (OpenWrtFamily.create(calmHttp(sim.base)) as OpenWrt).apply { pauseMs = 5; confirmSec = 1 }
    private fun signedIn(sim: OpenWrtSim) = on(sim).apply { login("root", "test-pass-1") }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertEquals(code, assertFailsWith<RouterException> { f() }.code)

    @Test fun detects(): Unit = OpenWrtSim().use { s ->
        assertTrue(OpenWrtFamily.detect(calmHttp(s.base))!!.confidence >= 90)
        assertEquals(0, s.logins); assertTrue(s.seen.none { it.startsWith("POST") })
        val other = object : Sim() { override fun handle(r: SimRequest) = SimReply("hello") }
        other.use { assertNull(OpenWrtFamily.detect(calmHttp(it.base))) }
    }
    @Test fun wrongPasswordOnce(): Unit = OpenWrtSim().use { s ->
        val a = on(s); fails(RouterException.Code.WRONG_PASSWORD) { a.login("root", "nope") }; assertEquals(1, s.logins)
        fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(1, s.logins)
    }
    @Test fun reads(): Unit = OpenWrtSim().use { s ->
        s.advance(10); val a = signedIn(s)
        assertEquals(OpenWrtFamily.possible, a.caps)
        assertEquals("GL.iNet GL-MT3000", a.info().model); assertEquals(60, a.info().memPct); assertEquals("OpenWrt", a.info().brand)
        val w = a.wan(); assertEquals(true, w.connected); assertEquals("pppoe", w.type); assertEquals("100.64.1.9", w.ip); assertEquals(9_000_020_000L, w.rxBytes); assertEquals(listOf("8.8.8.8", "1.1.1.1"), w.dns)
        val d = a.devices().associateBy { it.mac }; assertEquals(4, d.size) // not the router itself, not the provider's box
        val p = d["A4:5E:60:11:22:33"]!!
        assertEquals("هاتف سارة", p.name); assertEquals("5", p.band); assertEquals("Home-5G", p.ssid); assertEquals(-58, p.signalDbm); assertEquals(866, p.linkMbps)
        assertEquals(10_000L, p.rxBytes); assertEquals(1_000L, p.txBytes); assertEquals(false, p.wired); assertEquals(false, p.blocked)
        assertNull(d["DA:A1:19:00:00:01"]!!.name); assertNull(d["00:11:32:AA:BB:CC"]!!.wired)
        s.clients[0].on = null
        assertFalse(a.devices().first { it.mac == p.mac }.online)
    }
    @Test fun usageFromAddOn(): Unit = OpenWrtSim(usageTool = true).use { s ->
        val a = signedIn(s); s.advance(5)
        val nas = a.devices().first { it.name == "nas" }; assertEquals(5_000_000L, nas.rxBytes); assertEquals(700_000L, nas.txBytes)
        assertEquals(5_005_000L, a.devices().first { it.band == "5" }.rxBytes)
    }
    @Test fun blocks(): Unit = OpenWrtSim().use { s ->
        val a = signedIn(s); val m = "a4-5e-60-11-22-33"
        assertEquals(emptyList(), a.blocked()) // the owner's own rule is not ours
        a.block(m, "x"); assertEquals(listOf(Blocked("A4:5E:60:11:22:33", "هاتف سارة")), a.blocked()); assertEquals(true, a.devices().first { it.band == "5" }.blocked)
        val r = s.config["firewall"]!!.values.last(); assertEquals("REJECT", r["target"]); assertEquals("lan", r["src"]); assertEquals("wan", r["dest"]); assertEquals("all", r["proto"])
        a.block(m, null); assertEquals(1, a.blocked().size)
        a.unblock(m); assertEquals(emptyList(), a.blocked()); assertEquals(3, s.config["firewall"]!!.size)
        s.ignoreChanges = true; fails(RouterException.Code.NOT_APPLIED) { a.block(m, null) }
    }
    @Test fun unconfirmedGoesBack(): Unit = OpenWrtSim().use { s ->
        val a = signedIn(s); s.refuseConfirm = true
        fails(RouterException.Code.NOT_APPLIED) { a.block("A4:5E:60:11:22:33", null) }
        Thread.sleep(1100); assertEquals(emptyList(), a.blocked())
    }
    @Test fun wifi(): Unit = OpenWrtSim().use { s ->
        val a = signedIn(s); val n = a.networks().associateBy { it.id }
        assertEquals(setOf("default_radio0", "default_radio1", "wifinet2"), n.keys)
        assertEquals("بيت أحمد", n["default_radio0"]!!.ssid); assertEquals("wpa2", n["default_radio0"]!!.security); assertEquals("wpa2+wpa3", n["default_radio1"]!!.security); assertEquals("old-wifi-pass", n["default_radio0"]!!.password)
        assertTrue(n["wifinet2"]!!.guest); assertFalse(n["wifinet2"]!!.enabled); assertEquals(1, n["default_radio1"]!!.clients)
        a.updateNetwork("default_radio0", WifiChange(ssid = "بيتنا", password = "new pass & <1>", hidden = true, security = "wpa3"))
        a.networks().first { it.id == "default_radio0" }.let { assertEquals("بيتنا", it.ssid); assertEquals("new pass & <1>", it.password); assertEquals(true, it.hidden); assertEquals("wpa3", it.security) }
        a.updateNetwork("wifinet2", WifiChange(enabled = true)); assertTrue(a.networks().first { it.guest }.enabled)
        a.updateNetwork("wifinet2", WifiChange(enabled = false)); assertFalse(a.networks().first { it.guest }.enabled)
        assertFailsWith<RouterException> { a.updateNetwork("wifinet2", WifiChange(security = "wpa2")) }
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("wifinet2", WifiChange(password = "long-enough")) }
        assertFailsWith<RouterException> { a.updateNetwork("default_radio0", WifiChange(password = "short")) }
        s.ignoreChanges = true; fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("default_radio1", WifiChange(ssid = "X")) }
    }
    @Test fun radios(): Unit = OpenWrtSim().use { s ->
        val a = signedIn(s); val r = a.radios().associateBy { it.id }
        r["radio0"]!!.let { assertEquals(6, it.channel); assertEquals(true, it.autoChannel); assertEquals((1..11).toList(), it.channels); assertEquals(listOf(20, 40), it.widths) }
        r["radio1"]!!.let { assertEquals(36, it.channel); assertEquals(80, it.widthMhz); assertEquals(listOf(20, 40, 80, 160), it.widths) }
        a.updateRadio("radio1", RadioChange(149, 40)); a.radios()[1].let { assertEquals(149, it.channel); assertEquals(40, it.widthMhz) }; assertEquals("HE40", s.config["wireless"]!!["radio1"]!!["htmode"])
        a.updateRadio("radio1", RadioChange(0)); assertEquals("auto", s.config["wireless"]!!["radio1"]!!["channel"])
        assertFailsWith<RouterException> { a.updateRadio("radio0", RadioChange(13)) }
    }
    @Test fun sessionEnds(): Unit = OpenWrtSim().use { s ->
        val a = signedIn(s); s.sessions.clear(); assertEquals(4, a.devices().size); assertEquals(2, s.logins)
        a.reboot(); assertEquals(1, s.reboots); a.logout(); fails(RouterException.Code.SESSION) { a.info().also { a.devices() } }
    }
    @Test fun limitedAccount(): Unit = OpenWrtSim(readOnly = true).use { s ->
        val a = signedIn(s)
        assertTrue(Cap.BLOCKED_LIST in a.caps && Cap.WIFI in a.caps); assertTrue(listOf(Cap.BLOCK, Cap.WIFI_NAME, Cap.CHANNEL, Cap.REBOOT).none { it in a.caps })
        fails(RouterException.Code.UNSUPPORTED) { a.block("A4:5E:60:11:22:33", null) }; fails(RouterException.Code.UNSUPPORTED) { a.reboot() }; assertEquals(1, s.logins)
    }
}
