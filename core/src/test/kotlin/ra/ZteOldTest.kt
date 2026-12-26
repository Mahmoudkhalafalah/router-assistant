package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import kotlin.test.*

class ZteOldTest {
    private fun open(sim: ZteOldSim) = ZteOld(Http(sim.base), 5).also { it.login("admin", sim.password) }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertFailsWith<RouterException> { f() }.also { assertEquals(code, it.code, it.message) }
    private val phone = "3C:5A:B4:00:00:10"

    @Test fun detectOnlyLooks(): Unit = ZteOldSim().use { s ->
        assertEquals("F609", ZteOldFamily.detect(Http(s.base))!!.model); assertTrue(s.seen.all { it.startsWith("GET") }); assertEquals(0, s.signIns)
        ZteNewSim().use { assertNull(ZteOldFamily.detect(Http(it.base))) }
    }
    @Test fun signIn() {
        ZteOldSim().use { s -> val a = open(s); assertEquals(ZteOldFamily.possible, a.caps); assertEquals(1, s.signIns); assertTrue(s.writes.isEmpty()); a.logout(); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns) }
        ZteOldSim(checkToken = false).use { s -> open(s); assertEquals(1, s.signIns) }
    }
    @Test fun wrongPasswordOnce(): Unit = ZteOldSim().use { s ->
        val a = ZteOld(Http(s.base), 5)
        fails(RouterException.Code.WRONG_PASSWORD) { a.login("admin", "nope") }; assertEquals(1, s.signIns)
        fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns)
        s.failures = 2; fails(RouterException.Code.LOCKED) { a.login("admin", "nope") }; assertEquals(2, s.signIns)
    }
    @Test fun reads(): Unit = ZteOldSim().use { s ->
        val a = open(s); assertEquals(RouterInfo("ZTE", "F609", "V5.2.10P4T26", "V5.2"), a.info())
        assertEquals(WanInfo(true, "PPPoE", "198.51.100.9", 63132, listOf("203.0.113.1", "203.0.113.2")), a.wan())
        val d = a.devices().associateBy { it.mac }; assertEquals(4, d.size)
        assertEquals(Device(phone, "تليفون", "192.168.1.10", true, false, "2.4", "بيت 'سامي'", -61, blocked = false), d[phone])
        d["DA:A1:19:00:00:11"]!!.let { assertEquals("laptop", it.name); assertEquals("192.168.1.11", it.ip); assertEquals("Garden", it.ssid); assertTrue(it.online) }
        d["00:1A:2B:00:00:20"]!!.let { assertEquals(true, it.wired); assertEquals("192.168.1.20", it.ip); assertTrue(it.online) }
        d["00:1A:2B:00:00:21"]!!.let { assertFalse(it.online); assertNull(it.name) }
        assertTrue(s.writes.isEmpty())
        val n = a.networks(); assertEquals(4, n.size); assertEquals("home's pass+1", n[0].password); assertEquals("wpa+wpa2", n[0].security); assertEquals("open", n[1].security); assertNull(n[1].password); assertEquals("5", n[3].band); assertEquals("wpa2", n[3].security)
    }
    @Test fun withoutTheAddressTables(): Unit = ZteOldSim().use { s ->
        s.lacks += "manager_diag_macTable_t.gch"; val a = open(s); assertEquals(1, s.signIns)
        assertEquals(setOf(phone, "DA:A1:19:00:00:11", "00:1A:2B:00:00:20", "00:1A:2B:00:00:21"), a.devices().map { it.mac }.toSet()) // not the provider's side
        assertEquals(1, s.signIns)
    }
    @Test fun blockAndUnblock(): Unit = ZteOldSim().use { s ->
        val a = open(s); assertEquals(listOf("3C:5A:B4:00:00:99"), a.blocked().map { it.mac })
        a.block(phone, "x"); assertEquals(listOf("3C:5A:B4:00:00:99", phone), a.blocked().map { it.mac }); assertEquals(true, a.devices().first { it.mac == phone }.blocked)
        a.block(phone, "x"); assertEquals(1, s.writes.size)
        a.unblock("3C:5A:B4:00:00:99"); assertEquals(listOf(phone), a.blocked().map { it.mac }); assertEquals("3c:5a:b4:00:00:77", s.rules[0]["SrcMAC"])
        a.unblock(phone); assertTrue(a.blocked().isEmpty()); a.unblock(phone); assertEquals(3, s.writes.size)
    }
    @Test fun otherFieldNamesMeanNoBlocking(): Unit = ZteOldSim(realNames = false).use { s -> val a = open(s); assertFalse(Cap.BLOCK in a.caps); assertFalse(Cap.BLOCKED_LIST in a.caps); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; assertTrue(s.writes.isEmpty()) }
    @Test fun wifiChanges(): Unit = ZteOldSim().use { s ->
        val a = open(s)
        a.updateNetwork("1.0", WifiChange(ssid = "New & name", password = "it's new+pass 1")); a.networks()[0].let { assertEquals("New & name", it.ssid); assertEquals("it's new+pass 1", it.password) }
        a.radios()[0].let { assertEquals(Radio("1", "2.4", true, 11, true, 20, false), it) }
        a.updateRadio("1", RadioChange(6)); a.radios()[0].let { assertEquals(6, it.channel); assertEquals(false, it.autoChannel) }; assertEquals("EGI", s.basic["CountryCode"])
        a.updateRadio("1", RadioChange(0)); assertEquals("Auto", s.basic["Channel"])
        val w = s.writes.size
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("1.2", WifiChange(ssid = "x")) }; fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("1.0", WifiChange(ssid = "x", enabled = false)) }; fails(RouterException.Code.OTHER) { a.updateRadio("1", RadioChange(14)) }
        assertEquals(w, s.writes.size)
    }
    @Test fun acceptedButNotApplied(): Unit = ZteOldSim().use { s ->
        val a = open(s); s.ignoreWrites = true
        fails(RouterException.Code.NOT_APPLIED) { a.block(phone, "x") }; fails(RouterException.Code.NOT_APPLIED) { a.unblock("3C:5A:B4:00:00:99") }
        fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("1.0", WifiChange(ssid = "x")) }; fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("1.0", WifiChange(password = "longenough")) }; fails(RouterException.Code.NOT_APPLIED) { a.updateRadio("1", RadioChange(3)) }
    }
    @Test fun sessionTakenOver(): Unit = ZteOldSim().use { s ->
        val a = open(s); s.takeOver(); assertEquals("F609", a.info().model); assertEquals(2, s.signIns)
        s.takeOver(); s.password = "changed"; fails(RouterException.Code.SESSION) { a.devices() }; fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(3, s.signIns)
    }
    @Test fun restart(): Unit = ZteOldSim().use { s -> val a = open(s); a.reboot(); assertEquals(1, s.restarts); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns) }
}
