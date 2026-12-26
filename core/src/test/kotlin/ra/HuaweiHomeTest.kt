package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import kotlin.test.*

class HuaweiHomeTest {
    private fun signedIn(sim: HuaweiHomeSim) = HuaweiHomeFamily.create(Http(sim.base)).also { it.login("admin", "test-pass-1") }
    private fun code(f: () -> Unit) = assertFailsWith<RouterException> { f() }.code

    @Test fun passwordHashMatchesTheSource(): Unit = assertEquals("e71937a7bfcf970ad7172a3c0702c0d3f68b7c85c60309804d567354fc431222",
        HuaweiHome.passwordHash("admin", "admin", "cAMCImb7xhEn6T8eL9cGjIiB4FsfzK0", "cl3pAw9VujxiX392oWWObKxqNqVxaOd"))

    @Test fun detects(): Unit = HuaweiHomeSim().use { sim ->
        val m = assertNotNull(HuaweiHomeFamily.detect(Http(sim.base)))
        assertEquals("HG630 V2", m.model); assertTrue(m.confidence > 90)
        assertTrue(sim.seen.all { it.startsWith("GET ") }); assertEquals(0, sim.signIns)
        assertNull(HuaweiMobileFamily.detect(Http(sim.base)))
    }

    @Test fun signsInAndReads(): Unit = HuaweiHomeSim().use { sim ->
        val a = signedIn(sim)
        assertEquals(1, sim.signIns)
        assertEquals(setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.WIFI, Cap.REBOOT), a.caps)
        assertTrue(HuaweiHomeFamily.possible.containsAll(a.caps))
        assertEquals("HG630 V2", a.info().model); assertEquals(3600, a.info().uptimeSec)
        sim.advance(100); assertEquals(3700, a.info().uptimeSec)
        val w = a.wan()
        assertEquals(true, w.connected); assertEquals("41.33.10.20", w.ip); assertEquals(listOf("163.121.128.134", "163.121.128.135"), w.dns)
        assertEquals(31200, w.lineDownKbps); assertEquals(5110, w.lineUpKbps); assertNull(w.lastError); assertNull(w.rxBytes)
        val d = a.devices().associateBy { it.mac }
        assertEquals(4, d.size)
        assertEquals("هاتف أحمد", d["AA:BB:CC:00:00:01"]!!.name); assertEquals(false, d["AA:BB:CC:00:00:01"]!!.wired)
        assertNull(d["AA:BB:CC:00:00:02"]!!.name); assertEquals(true, d["AA:BB:CC:00:00:02"]!!.wired)
        assertFalse(d["AA:BB:CC:00:00:03"]!!.online); assertNull(d["AA:BB:CC:00:00:03"]!!.ip)
        assertTrue(privateMac(d["DA:A1:19:00:00:04"]!!.mac)); assertTrue(d.values.all { it.rxBytes == null && it.blocked == null })
        val n = a.networks()
        assertEquals(listOf("بيت أحمد" to "2.4", "Home-5G" to "5"), n.map { it.ssid to it.band }); assertEquals(listOf(true, false), n.map { it.enabled })
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.block("AA:BB:CC:00:00:01", null) })
        assertEquals(1, sim.signIns)
    }

    @Test fun ethernetLineSpeedAndMissingPages(): Unit = HuaweiHomeSim(model = "HG659", dsl = false).use { sim ->
        sim.hiddenPages = setOf("/api/system/wizard_wifi")
        val a = signedIn(sim)
        assertFalse(Cap.WIFI in a.caps); assertEquals(1_000_000, a.wan().lineDownKbps)
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.networks() }); assertEquals(1, sim.signIns)
    }

    @Test fun wrongPasswordIsTriedOnce(): Unit = HuaweiHomeSim().use { sim ->
        val a = HuaweiHomeFamily.create(Http(sim.base))
        val e = assertFailsWith<RouterException> { a.login("admin", "not-the-one") }
        assertEquals(RouterException.Code.WRONG_PASSWORD, e.code); assertFalse("not-the-one" in e.message!!)
        assertEquals(1, sim.signIns)
        assertEquals(RouterException.Code.SESSION, code { a.devices() }); assertEquals(1, sim.signIns)
        sim.wrong = 3; assertEquals(RouterException.Code.LOCKED, code { a.login("admin", "test-pass-1") }); assertEquals(2, sim.signIns)
    }

    @Test fun signsInAgainOnceAfterTakeover(): Unit = HuaweiHomeSim().use { sim ->
        val a = signedIn(sim)
        sim.takeOver(); assertEquals(4, a.devices().size); assertEquals(2, sim.signIns)
        sim.takeOver(); sim.password = "changed-by-someone"
        assertEquals(RouterException.Code.WRONG_PASSWORD, code { a.devices() }); assertEquals(3, sim.signIns)
        assertEquals(RouterException.Code.SESSION, code { a.devices() }); assertEquals(3, sim.signIns)
    }

    @Test fun restarts(): Unit = HuaweiHomeSim().use { sim ->
        val a = signedIn(sim)
        sim.refuseRestart = true; assertEquals(RouterException.Code.NOT_APPLIED, code { a.reboot() })
        sim.refuseRestart = false; sim.takeOver(); a.reboot(); assertEquals(1, sim.restarts)
        assertEquals(4, a.devices().size) // signs in again after the restart
        a.logout(); assertEquals(RouterException.Code.SESSION, code { a.devices() })
    }

    @Test fun newerSignIn(): Unit = HuaweiHomeSim(newer = true).use { sim ->
        sim.hosts += HuaweiHomeSim.Host("AA:BB:CC:00:00:09", "mesh", "192.168.1.2", true, "LAN1", router = true)
        assertNull(HuaweiHomeFamily.detect(Http(sim.base))!!.model?.takeIf { it == "-" })
        sim.staleOnce = true
        val a = signedIn(sim)
        assertEquals(1, sim.signIns); assertEquals(setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.DEVICE_SIGNAL), a.caps)
        assertEquals("WS7200", a.info().model); assertEquals("41.33.10.21", a.wan().ip)
        val d = a.devices().associateBy { it.mac }
        assertEquals(4, d.size); assertEquals("5", d["AA:BB:CC:00:00:01"]!!.band); assertEquals(-55, d["AA:BB:CC:00:00:01"]!!.signalDbm); assertNull(d["AA:BB:CC:00:00:02"]!!.band)
        sim.takeOver(); assertEquals("41.33.10.21", a.wan().ip); assertEquals(2, sim.signIns)
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.reboot() })
        assertEquals(RouterException.Code.WRONG_PASSWORD, code { a.login("admin", "nope") }); assertEquals(3, sim.signIns)
    }
}
