package ra

import ra.router.*
import ra.sim.XiaomiSim
import ra.sim.calmHttp
import kotlin.test.*

class XiaomiTest {
    private fun on(sim: XiaomiSim) = (XiaomiFamily.create(calmHttp(sim.base)) as Xiaomi).apply { pauseMs = 5 }
    private fun signedIn(sim: XiaomiSim) = on(sim).apply { login("", "test-pass-1") }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertEquals(code, assertFailsWith<RouterException> { f() }.code)
    private val phone = "A4:5E:60:11:22:33"

    @Test fun detects(): Unit = XiaomiSim().use { s ->
        val m = XiaomiFamily.detect(calmHttp(s.base))!!; assertTrue(m.confidence > 90); assertEquals("Xiaomi路由器BE6500 Pro", m.model)
        assertEquals(0, s.logins); assertTrue(s.seen.none { it.startsWith("POST") })
        val other = object : Sim() { override fun handle(r: SimRequest) = SimReply("{\"code\":0}") }
        other.use { assertNull(XiaomiFamily.detect(calmHttp(it.base))) }
    }
    @Test fun wrongPasswordOnce(): Unit = XiaomiSim().use { s ->
        val a = on(s); fails(RouterException.Code.WRONG_PASSWORD) { a.login("", "nope") }; assertEquals(1, s.logins)
        fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(1, s.logins)
        s.failures = 4; fails(RouterException.Code.LOCKED) { a.login("", "test-pass-1") }
    }
    @Test fun reads(): Unit = XiaomiSim().use { s ->
        s.advance(10); val a = signedIn(s); assertEquals(XiaomiFamily.possible, a.caps)
        a.info().let { assertEquals("Xiaomi路由器BE6500 Pro", it.model); assertEquals("1.1.26", it.firmware); assertEquals(5583L, it.uptimeSec); assertEquals(38, it.memPct) }
        a.wan().let { assertEquals(true, it.connected); assertEquals("pppoe", it.type); assertEquals("100.64.1.9", it.ip); assertEquals(8_000_040_000L, it.rxBytes); assertEquals(72L, it.downKbps); assertEquals(3488L, it.upKbps) }
        val d = a.devices().associateBy { it.mac }; assertEquals(5, d.size)
        d[phone]!!.let { assertEquals("هاتف سارة", it.name); assertEquals("5", it.band); assertEquals(false, it.wired); assertEquals(10_000L, it.rxBytes); assertEquals(1_000L, it.txBytes); assertEquals(536L, it.downKbps); assertEquals(661L, it.connectedSec) }
        assertEquals(true, d["00:11:32:AA:BB:CC"]!!.wired); assertNull(d["DA:A1:19:00:00:01"]!!.name); assertFalse(d["3C:52:82:01:02:03"]!!.online)
        s.advance(5); assertEquals(15_000L, a.devices().first { it.mac == phone }.rxBytes)
    }
    @Test fun olderVersion(): Unit = XiaomiSim(modern = false).use { s ->
        val a = signedIn(s); val d = a.devices().associateBy { it.mac }
        assertEquals("5", d[phone]!!.band); assertEquals(true, d["00:11:32:AA:BB:CC"]!!.wired); assertEquals("R3L", a.info().model)
        a.updateNetwork("wl0", WifiChange(ssid = "New 5G")); assertEquals("New 5G", s.bands["wl0"]!!.ssid); assertEquals(44, s.bands["wl0"]!!.channel); assertEquals("بيت أحمد", s.bands["wl1"]!!.ssid)
    }
    @Test fun blocks(): Unit = XiaomiSim().use { s ->
        val a = signedIn(s); assertEquals(emptyList(), a.blocked())
        a.block("a45e60112233", null); assertEquals(listOf(Blocked(phone, "هاتف سارة")), a.blocked()); assertEquals(true, a.devices().first { it.mac == phone }.blocked)
        a.unblock(phone); assertEquals(emptyList(), a.blocked())
        fails(RouterException.Code.UNSUPPORTED) { a.block("50:D2:F5:00:00:09", null) }; fails(RouterException.Code.UNSUPPORTED) { a.block("02:00:00:00:00:77", null) }
        s.ignoreChanges = true; fails(RouterException.Code.NOT_APPLIED) { a.block(phone, null) }
    }
    @Test fun wifi(): Unit = XiaomiSim().use { s ->
        val a = signedIn(s); val n = a.networks().associateBy { it.id }
        assertEquals(setOf("wl1", "wl0", "wl14"), n.keys); assertEquals("بيت أحمد", n["wl1"]!!.ssid); assertEquals("2.4", n["wl1"]!!.band); assertEquals("wpa2", n["wl1"]!!.security); assertTrue(n["wl14"]!!.guest)
        a.updateNetwork("wl1", WifiChange(ssid = "بيتنا", password = "new pass & <1>", hidden = true))
        s.bands["wl1"]!!.let { assertEquals("بيتنا", it.ssid); assertEquals("new pass & <1>", it.pwd); assertEquals(1, it.hidden) }; assertEquals("Home_5G", s.bands["wl0"]!!.ssid)
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("wl0", WifiChange(ssid = "X")) } // it would have to send that password back
        a.updateNetwork("wl1", WifiChange(password = "plain-pass-2")); a.updateNetwork("wl0", WifiChange(enabled = false)); assertEquals(0, s.bands["wl0"]!!.on)
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("wl14", WifiChange(enabled = true)) }
        s.ignoreChanges = true; fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("wl1", WifiChange(ssid = "X")) }
    }
    @Test fun oneNameForAll(): Unit = XiaomiSim().use { s ->
        s.bsd = 1; val a = signedIn(s); assertEquals(listOf("all", "wl14"), a.networks().map { it.id })
        a.updateNetwork("all", WifiChange(ssid = "Everywhere")); assertEquals("Everywhere", s.bands["wl0"]!!.ssid)
        fails(RouterException.Code.UNSUPPORTED) { a.updateRadio("wl0", RadioChange(36)) }; a.updateRadio("wl1", RadioChange(11)); assertEquals(11, s.bands["wl1"]!!.channel)
    }
    @Test fun radios(): Unit = XiaomiSim().use { s ->
        val a = signedIn(s); val r = a.radios()
        r[0].let { assertEquals(6, it.channel); assertEquals(true, it.autoChannel); assertEquals(true, it.autoWidth); assertEquals((1..13).toList(), it.channels); assertEquals(listOf(20, 40), it.widths) }
        r[1].let { assertEquals(44, it.channel); assertEquals(false, it.autoChannel); assertEquals(80, it.widthMhz) }
        a.updateRadio("wl0", RadioChange(52, 160)); assertEquals(52, s.bands["wl0"]!!.channel); assertEquals(160, s.bands["wl0"]!!.bw); assertEquals(1, s.confirms)
        a.updateRadio("wl0", RadioChange(0, 0)); assertEquals(0, s.bands["wl0"]!!.channel)
        assertFailsWith<RouterException> { a.updateRadio("wl1", RadioChange(14)) }
    }
    @Test fun sessionEnds(): Unit = XiaomiSim().use { s ->
        val http = calmHttp(s.base); val a = XiaomiFamily.create(http); a.login("", "test-pass-1"); s.token = "someoneelse"
        assertEquals(5, a.devices().size); assertEquals(2, s.logins)
        assertTrue(http.log.none { Regex("stok=\\w").containsMatchIn(it) })
        a.reboot(); assertEquals(1, s.reboots)
        a.logout(); fails(RouterException.Code.SESSION) { a.devices() }
    }
}
