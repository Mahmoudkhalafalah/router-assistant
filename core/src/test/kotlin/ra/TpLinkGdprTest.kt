package ra

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import ra.net.Http
import ra.router.*
import ra.router.RouterException.Code
import ra.sim.GdprSimKind
import ra.sim.TpLinkArcherSim
import ra.sim.TpLinkGdprSim
import kotlin.test.*

class TpLinkGdprTest {
    private fun enter(sim: TpLinkGdprSim) = TpLinkGdpr(Http(sim.base)).apply { settleMs = 1; login("", "test-pass-1") }
    private fun fails(code: Code, f: () -> Unit) = assertThrows<RouterException> { f() }.also { assertEquals(code, it.code, it.message); assertFalse("test-pass" in it.message!!) }
    private val phone = "F4:AA:BB:CC:DD:EE"
    private val old = listOf(GdprSimKind.MR, GdprSimKind.VR)
    private val new = listOf(GdprSimKind.EX, GdprSimKind.EX_GCM, GdprSimKind.EX_OAEP, GdprSimKind.VR1200)

    @Test fun `detect recognises each kind and never signs in`() = steady {
        for (k in GdprSimKind.values()) TpLinkGdprSim(k).use { sim ->
            val m = TpLinkGdprFamily.detect(Http(sim.base))!!
            assertEquals(k == GdprSimKind.C50 || k == GdprSimKind.ECC, m.confidence == 60, "$k")
            if (k == GdprSimKind.VR) assertEquals("Archer VR600", m.model)
            assertEquals(0, sim.logins); assertTrue(sim.seen.none { "login" in it || "cgi_gdpr" in it })
        }
        TpLinkArcherSim().use { sim -> assertNull(TpLinkGdprFamily.detect(Http(sim.base))) }
        TpLinkGdprSim(GdprSimKind.MR).use { sim -> assertNull(TpLinkArcherFamily.detect(Http(sim.base))) }
        assertNull(TpLinkGdprFamily.detect(Http("http://127.0.0.1:9")))
    }

    @Test fun `a kind that is only recognised never gets the password`() = steady {
        for (k in listOf(GdprSimKind.C50, GdprSimKind.ECC)) TpLinkGdprSim(k).use { sim -> fails(Code.UNSUPPORTED) { enter(sim) }; assertTrue(sim.seen.none { "login" in it || "cgi_gdpr" in it }) }
    }

    @Test fun `MR and VR read everything`() = steady {
        for (k in old) TpLinkGdprSim(k).use { sim ->
            val r = enter(sim)
            assertEquals(TpLinkGdprFamily.possible - Cap.DEVICE_SIGNAL, r.caps)
            assertEquals(RouterInfo("TP-Link", "Archer VR600", "1.1", "Archer VR600 v3", null, 12, 75), r.info())
            val w = r.wan()
            assertEquals(true, w.connected); assertEquals("41.33.1.2", w.ip); assertEquals("pppoe", w.type); assertEquals(listOf("8.8.8.8"), w.dns)
            assertEquals(if (k == GdprSimKind.VR) 40000L else null, w.lineDownKbps)
            sim.advance(10)
            val d = r.devices().associateBy { it.mac }
            assertEquals(6, d.size)
            val p = d[phone]!!
            assertEquals("هاتف أحمد", p.name); assertEquals("5", p.band); assertEquals(110_000_000L, p.rxBytes); assertEquals(2_200_000L, p.txBytes); assertEquals(8000, p.downKbps); assertEquals(160, p.upKbps)
            assertNull(d["DA:12:34:56:78:9A"]!!.name); assertEquals(false, d["9C:5C:8E:00:11:22"]!!.online); assertNull(d["9C:5C:8E:00:11:22"]!!.rxBytes)
            assertEquals(true, d["3C:24:25:24:30:79"]!!.wired); assertEquals(false, d["1C:7A:BD:F7:20:0D"]!!.wired)
            val n = r.networks()
            assertEquals(listOf("Home=1", "بيت", "", ""), n.map { it.ssid }); assertEquals(listOf(false, false, true, true), n.map { it.guest }); assertEquals(listOf("2.4", "5", "2.4", "5"), n.map { it.band })
            assertEquals(1, sim.logins)
        }
    }

    @Test fun `EX reads everything with each kind of seal`() = steady {
        for (k in new) TpLinkGdprSim(k).use { sim ->
            val r = enter(sim)
            assertEquals(TpLinkGdprFamily.possible - Cap.DEVICE_USAGE - Cap.DEVICE_RATE, r.caps)
            assertEquals(RouterInfo("TP-Link", "EX511", "0.7.0", "EX511 v2.0 00000000", null, 47, 59), r.info())
            val w = r.wan(); assertEquals("41.33.1.2", w.ip); assertEquals(true, w.connected); assertEquals(2228311, w.uptimeSec); assertEquals(2, w.dns.size)
            val d = r.devices().associateBy { it.mac }
            assertEquals(5, d.size)
            assertEquals(-53, d[phone]!!.signalDbm); assertEquals(866, d[phone]!!.linkMbps); assertEquals("5", d[phone]!!.band); assertEquals("هاتف أحمد", d[phone]!!.name)
            assertTrue(d["3C:24:25:24:30:79"]!!.connectedSec!! > 100_000_000); assertEquals(false, d["9C:5C:8E:00:11:22"]!!.online)
            assertEquals(listOf("wpa2", null, "wpa3", null), r.networks().map { it.security }); assertEquals(true, r.networks()[2].hidden)
            assertEquals(listOf(1, 44), r.radios().map { it.channel }); assertEquals(listOf(true, false), r.radios().map { it.autoChannel }); assertEquals(80, r.radios()[1].widthMhz)
        }
    }

    @Test fun `EX models that fill tables after a page or only in the mesh list`() = steady {
        TpLinkGdprSim(GdprSimKind.EX).use { sim -> sim.needsPages = true; val r = enter(sim); assertEquals(5, r.devices().size); assertEquals(47, r.info().cpuPct); assertEquals(5, r.devices().size); assertEquals(4, r.networks().size) }
        TpLinkGdprSim(GdprSimKind.EX).use { sim ->
            sim.meshOnly = true; val r = enter(sim)
            val d = r.devices().associateBy { it.mac }
            assertEquals(4, d.size); assertEquals("5", d[phone]!!.band); assertNull(d["A4:77:33:01:02:03"]!!.band)
            assertFalse(Cap.OFFLINE_DEVICES in r.caps)
        }
    }

    @Test fun `wrong password is tried once`() = steady {
        for (k in old + new) TpLinkGdprSim(k).use { sim ->
            val r = TpLinkGdpr(Http(sim.base))
            assertTrue("1 of 5" in fails(Code.WRONG_PASSWORD) { r.login("", "nope") }.message!!)
            fails(Code.SESSION) { r.devices() }
            assertEquals(1, sim.logins)
        }
        TpLinkGdprSim(GdprSimKind.MR).use { sim -> sim.forbidTime = 60; fails(Code.LOCKED) { enter(sim) }; assertEquals(1, sim.logins) }
        TpLinkGdprSim(GdprSimKind.EX).use { sim -> fails(Code.WRONG_PASSWORD) { TpLinkGdpr(Http(sim.base)).login("admin", "test-pass-1") }; assertEquals(1, sim.logins) }
    }

    @Test fun `Wi-Fi and guest on and off`() = steady {
        for (k in old + new) TpLinkGdprSim(k).use { sim ->
            val r = enter(sim)
            for (n in r.networks()) {
                r.updateNetwork(n.id, WifiChange(enabled = !n.enabled))
                assertEquals(!n.enabled, r.networks().first { it.id == n.id }.enabled)
            }
            assertEquals(listOf(false, false, true, true), sim.wifi)
            fails(Code.UNSUPPORTED) { r.updateNetwork(r.networks()[0].id, WifiChange(ssid = "x")) }
            fails(Code.UNSUPPORTED) { r.block(phone, null) }
            sim.ignoreWrites = true
            fails(Code.NOT_APPLIED) { r.updateNetwork(r.networks()[0].id, WifiChange(enabled = true)) }
            assertEquals(1, sim.logins)
        }
    }

    @Test fun `a hiccup of the router is asked again`() = steady {
        for (k in listOf(GdprSimKind.MR, GdprSimKind.EX)) TpLinkGdprSim(k).use { sim -> sim.hiccup = true; val r = enter(sim); assertTrue(r.devices().size >= 5); assertEquals(1, sim.logins) }
    }

    @Test fun `a session that someone took over is renewed once`() = steady {
        for (k in old + new) TpLinkGdprSim(k).use { sim ->
            val r = enter(sim); val n = r.devices().size
            sim.takeover(); assertEquals(n, r.devices().size); assertEquals(2, sim.logins)
            sim.takeover(); sim.forbidTime = 60 // now the router refuses
            assertThrows<RouterException> { r.devices() }; assertEquals(3, sim.logins)
            fails(Code.SESSION) { r.devices() }; assertEquals(3, sim.logins)
        }
    }

    @Test fun `restart and sign out`() = steady {
        for (k in old + new) TpLinkGdprSim(k).use { sim ->
            val r = enter(sim); val n = r.devices().size
            r.reboot(); assertEquals(1, sim.reboots); assertEquals(n, r.devices().size)
            r.logout(); fails(Code.SESSION) { r.devices() }; assertEquals(2, sim.logins)
        }
    }
}
