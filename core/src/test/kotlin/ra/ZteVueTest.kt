package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import kotlin.test.*

class ZteVueTest {
    private fun open(sim: ZteVueSim, user: String = "") = ZteVue(Http(sim.base)).also { it.login(user, sim.password) }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertFailsWith<RouterException> { f() }.also { assertEquals(code, it.code, it.message) }

    @Test fun detectOnlyLooks(): Unit = ZteVueSim().use { s ->
        val m = ZteVueFamily.detect(Http(s.base))!!; assertEquals("SR7410", m.model); assertTrue(s.seen.all { it.startsWith("GET") }); assertEquals(0, s.signIns)
        ZteNewSim().use { assertNull(ZteVueFamily.detect(Http(it.base))) }
    }
    @Test fun signInAndOut(): Unit = ZteVueSim().use { s ->
        val a = open(s); assertEquals(ZteVueFamily.possible, a.caps); assertEquals(1, s.signIns)
        a.logout(); assertFalse(s.signedIn); fails(RouterException.Code.SESSION) { a.info() }
        s.tellsUser = false; open(s); assertEquals(2, s.signIns)
    }
    @Test fun wrongPasswordOnce(): Unit = ZteVueSim().use { s ->
        val a = ZteVue(Http(s.base)); fails(RouterException.Code.WRONG_PASSWORD) { a.login("", "nope") }; assertEquals(1, s.signIns)
        s.wrongTries = 4; fails(RouterException.Code.LOCKED) { a.login("", "nope") }; assertEquals(2, s.signIns)
        s.busy = true; fails(RouterException.Code.BUSY) { a.login("", s.password) }; assertEquals(3, s.signIns)
    }
    @Test fun reads(): Unit = ZteVueSim().use { s ->
        val a = open(s); assertEquals(RouterInfo("ZTE", "SR7410", "V1.0", "V1", 500), a.info())
        val w = a.wan(); assertEquals(12500, w.downKbps); assertEquals(800, w.upKbps); assertEquals(listOf("203.0.113.1"), w.dns); assertEquals(true, w.connected)
        val d = a.devices().associateBy { it.mac }; assertEquals(4, d.size)
        assertEquals(Device("3C:5A:B4:00:00:10", "تليفون <ماما>", "192.168.5.10", true, false, "5", null, -48, null, 60, 200, 100, 80, 8), d["3C:5A:B4:00:00:10"])
        d["DA:A1:19:00:00:11"]!!.let { assertNull(it.name); assertEquals("2.4", it.band) }
        d["00:1A:2B:00:00:20"]!!.let { assertEquals(true, it.wired); assertNull(it.signalDbm); assertNull(it.band) }
        d["3C:5A:B4:00:00:12"]!!.let { assertFalse(it.online); assertEquals("2.4", it.band); assertEquals(-66, it.signalDbm); assertNull(it.ip) }
        s.advance(5); assertEquals(50200, a.devices()[0].rxBytes)
        val n = a.networks(); assertEquals("بيت", n[0].ssid); assertEquals("wpa2", n[0].security); assertEquals("open", n[1].security); assertNull(n[0].password)
        fails(RouterException.Code.UNSUPPORTED) { a.block("3C:5A:B4:00:00:10", null) }
    }
    @Test fun missingPageIsNoLostSession(): Unit = ZteVueSim().use { s ->
        s.lacks += listOf("vue_dev_info_data", "vue_internet_data"); val a = open(s)
        assertEquals(1, s.signIns); assertFalse(Cap.WAN in a.caps); assertFalse(Cap.INFO in a.caps); assertEquals(4, a.devices().size)
        fails(RouterException.Code.UNSUPPORTED) { a.wan() }; assertEquals(1, s.signIns)
    }
    @Test fun sessionTakenOver(): Unit = ZteVueSim().use { s ->
        val a = open(s); s.takeOver(); assertEquals(4, a.devices().size); assertEquals(2, s.signIns)
        s.takeOver(); s.password = "changed"; fails(RouterException.Code.SESSION) { a.wan() }; fails(RouterException.Code.SESSION) { a.wan() }; assertEquals(3, s.signIns)
    }
}
