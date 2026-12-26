package ra

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import ra.net.Http
import ra.router.*
import ra.router.RouterException.Code
import ra.sim.LuciKind
import ra.sim.TpLinkArcherSim
import kotlin.test.*

/** The JDK's small web server drops about one connection in a thousand before it reads the request, so such a run is repeated from the start. */
fun steady(f: () -> Unit) {
    fun lost(e: Throwable?): Boolean = e != null && ("didn't answer" in (e.message ?: "") || e is java.net.SocketException || lost(e.cause))
    repeat(3) { try { return f() } catch (e: Throwable) { if (!lost(e)) throw e } }
    f()
}

class TpLinkArcherTest {
    private fun enter(sim: TpLinkArcherSim) = TpLinkArcher(Http(sim.base)).apply { settleMs = 1; login("admin", "test-pass-1") }
    private fun fails(code: Code, f: () -> Unit) = assertThrows<RouterException> { f() }.also { assertEquals(code, it.code, it.message); assertFalse("test-pass" in it.message!!) }
    private val phone = "F4:AA:BB:CC:DD:EE"
    private val kinds = listOf(LuciKind.CLASSIC, LuciKind.RSA_ONLY, LuciKind.SG)

    @Test fun `detect recognises each kind and never signs in`() = steady {
        for (k in LuciKind.values()) TpLinkArcherSim(k).use { sim ->
            val m = TpLinkArcherFamily.detect(Http(sim.base))!!
            assertTrue(m.confidence >= 60)
            assertEquals(0, sim.logins); assertTrue(sim.writes.isEmpty())
            assertTrue(sim.seen.all { "operation=read" in it || "device_config" in it }, sim.seen.toString())
        }
        object : Sim() { override fun handle(r: SimRequest) = SimReply("<html>hello</html>") }.use { assertNull(TpLinkArcherFamily.detect(Http(it.base))) }
        assertNull(TpLinkArcherFamily.detect(Http("http://127.0.0.1:9")))
    }

    @Test fun `an unclear kind never gets the password`() = steady { TpLinkArcherSim(LuciKind.UNCLEAR).use { sim ->
        fails(Code.UNSUPPORTED) { enter(sim) }; assertEquals(0, sim.logins)
    } }

    @Test fun `reads everything on every kind`() = steady {
        for (k in kinds) TpLinkArcherSim(k).use { sim ->
            val r = enter(sim)
            assertEquals(1, sim.logins)
            val want = TpLinkArcherFamily.possible - if (k == LuciKind.SG) emptySet() else setOf(Cap.WIFI_PASSWORD)
            assertEquals(want, r.caps, "$k")
            assertEquals(RouterInfo("TP-Link", "Archer AX23", "1.1.2 Build 20230101", "Archer AX23 v1.0", null, 28, 43), r.info())
            val w = r.wan()
            assertEquals(true, w.connected); assertEquals("41.33.1.2", w.ip); assertEquals(86400, w.uptimeSec); assertEquals(listOf("8.8.8.8"), w.dns)

            val d = r.devices().associateBy { it.mac }
            assertEquals(6, d.size)
            val p = d[phone]!!
            assertEquals("هاتف أحمد", p.name); assertEquals("5", p.band); assertEquals("Home_5G", p.ssid); assertEquals(false, p.wired)
            assertEquals(8000, p.downKbps); assertEquals(160, p.upKbps); assertEquals(-55, p.signalDbm); assertEquals(866, p.linkMbps); assertEquals(100, p.connectedSec); assertEquals(false, p.blocked)
            assertNull(p.rxBytes)
            assertEquals(102_000_000L, r.devices().first { it.mac == phone }.totalBytes)
            assertNull(d["DA:12:34:56:78:9A"]!!.name)
            assertEquals("Home_Guest", d["A4:77:33:01:02:03"]!!.ssid)
            assertEquals(true, d["3C:24:25:24:30:79"]!!.wired)
            assertEquals(false, d["9C:5C:8E:00:11:22"]!!.online)
            assertEquals("5", d["1C:7A:BD:F7:20:0D"]!!.band) // only on the Wi-Fi statistics page
            sim.advance(10); r.devices()
            assertEquals(112_200_000L, r.devices().first { it.mac == phone }.totalBytes)
            assertEquals(1, sim.logins)
        }
    }

    @Test fun `a plain model shows only what it has, and missing pages are asked for once`() = steady { TpLinkArcherSim(LuciKind.SG, extras = false).use { sim ->
        val r = enter(sim)
        assertFalse(Cap.OFFLINE_DEVICES in r.caps); assertFalse(Cap.DEVICE_RATE in r.caps)
        assertEquals(5, r.devices().size); r.devices()
        assertEquals(1, sim.asked.count { "game_accelerator" in it })
        assertEquals(10, r.info().cpuPct)
        assertEquals("Home", r.networks()[0].ssid) // fields with the network's name in front
        assertEquals(true, r.wan().connected)
    } }

    @Test fun `wrong password is tried once`() = steady {
        for (k in kinds) TpLinkArcherSim(k).use { sim ->
            val r = TpLinkArcher(Http(sim.base))
            val e = fails(Code.WRONG_PASSWORD) { r.login("", "nope") }
            assertTrue("1 wrong try" in e.message!!)
            assertEquals(1, sim.logins)
            fails(Code.SESSION) { r.devices() }
            assertEquals(1, sim.logins)
        }
        TpLinkArcherSim().use { sim -> sim.refuse403 = true; fails(Code.WRONG_PASSWORD) { TpLinkArcher(Http(sim.base)).login("admin", "nope") }; assertEquals(1, sim.logins) }
        TpLinkArcherSim(LuciKind.SG).use { sim -> sim.attemptsLeft = 1; fails(Code.LOCKED) { TpLinkArcher(Http(sim.base)).login("admin", "nope") }; assertEquals(1, sim.logins) }
    }

    @Test fun `block, list and unblock`() = steady {
        for (k in kinds) TpLinkArcherSim(k).use { sim ->
            val r = enter(sim)
            assertEquals(emptyList(), r.blocked())
            r.block(phone.lowercase(), "هاتف أحمد")
            assertTrue(sim.acOn)
            assertEquals(listOf(Blocked(phone, "هاتف أحمد")), r.blocked())
            r.block(phone, null); assertEquals(1, sim.black.size)
            r.block("3C:24:25:24:30:79", null)
            assertEquals(listOf(Blocked("3C:24:25:24:30:79", null), Blocked(phone, "هاتف أحمد")), r.blocked())
            r.unblock(phone); r.unblock(phone)
            assertEquals(listOf("3C:24:25:24:30:79"), r.blocked().map { it.mac })
            assertTrue(sim.writes.all { it.startsWith("access_control") })
        }
    }

    @Test fun `blocking stops where it would cut off others`() = steady { TpLinkArcherSim().use { sim ->
        val r = enter(sim)
        sim.black += "9C-5C-8E-00-11-22" to "old"
        assertTrue("1 other device" in fails(Code.OTHER) { r.block(phone, null) }.message!!)
        assertEquals(false, r.devices().first { it.mac == "9C:5C:8E:00:11:22" }.blocked) // listed, but blocking is off
        sim.acMode = "white"; sim.acOn = true
        assertTrue("allowed list" in fails(Code.OTHER) { r.block(phone, null) }.message!!)
        assertNull(r.devices()[0].blocked)
        sim.acMode = "black"; sim.maxRules = 1
        assertTrue("full" in fails(Code.OTHER) { r.block(phone, null) }.message!!)
        assertTrue(sim.writes.isEmpty())
    } }

    @Test fun `Wi-Fi changes`() = steady {
        for (k in kinds) TpLinkArcherSim(k).use { sim ->
            val r = enter(sim)
            val n = r.networks()
            assertEquals(listOf("2.4", "5", "2.4"), n.map { it.band }); assertEquals(listOf("wpa2", null, "open"), n.map { it.security }); assertTrue(n[2].guest); assertEquals("wifi-pass-1", n[0].password)
            r.updateNetwork("guest_2g", WifiChange(enabled = true)); assertEquals("on", sim.wifi["guest_2g"]!!["enable"])
            r.updateNetwork("wireless_5g", WifiChange(ssid = "بيت & Co=1", hidden = true)); assertEquals("بيت & Co=1", r.networks()[1].ssid); assertEquals(true, r.networks()[1].hidden)
            val radio = r.radios()
            assertEquals(Radio("wireless_2g", "2.4", true, 6, true, 40, false), radio[0]); assertEquals(48, radio[1].channel); assertEquals(false, radio[1].autoChannel)
            r.updateRadio("wireless_2g", RadioChange(11, 20)); assertEquals(11, r.radios()[0].channel); assertEquals(20, r.radios()[0].widthMhz)
            r.updateRadio("wireless_2g", RadioChange(0)); assertEquals(true, r.radios()[0].autoChannel)
            fails(Code.OTHER) { r.updateRadio("wireless_2g", RadioChange(48)) }
            if (k == LuciKind.SG) { r.updateNetwork("wireless_2g", WifiChange(password = "new-wifi-pass")); assertEquals("new-wifi-pass", r.networks()[0].password); assertFalse(sim.seen.any { "new-wifi" in it }) }
            else { fails(Code.UNSUPPORTED) { r.updateNetwork("wireless_2g", WifiChange(password = "new-wifi-pass")) }; assertEquals("wifi-pass-1", sim.wifi["wireless_2g"]!!["psk_key"]) }
        }
    }

    @Test fun `a change that the router ignores is reported`() = steady { TpLinkArcherSim().use { sim ->
        val r = enter(sim); sim.ignoreWrites = true
        fails(Code.NOT_APPLIED) { r.block(phone, null) }
        fails(Code.NOT_APPLIED) { r.updateNetwork("wireless_2g", WifiChange(enabled = false)) }
        fails(Code.NOT_APPLIED) { r.updateRadio("wireless_2g", RadioChange(1)) }
        sim.ignoreWrites = false; r.block(phone, null); sim.ignoreWrites = true
        fails(Code.NOT_APPLIED) { r.unblock(phone) }
        assertEquals(1, sim.logins)
    } }

    @Test fun `a session that someone took over is renewed once`() = steady {
        for (k in kinds) for (page in listOf(true, false)) TpLinkArcherSim(k).use { sim ->
            val r = enter(sim); sim.endWith403 = page
            sim.takeover(); assertEquals(6, r.devices().size); assertEquals(2, sim.logins)
            sim.takeover(); sim.attemptsLeft = 0 // now the router refuses
            assertThrows<RouterException> { r.devices() }; assertEquals(3, sim.logins)
            fails(Code.SESSION) { r.devices() }; assertEquals(3, sim.logins)
        }
    }

    @Test fun `restart and sign out`() = steady {
        for (k in kinds) TpLinkArcherSim(k).use { sim ->
            val r = enter(sim); r.reboot(); assertEquals(1, sim.reboots)
            assertEquals(6, r.devices().size) // signs in again after the restart
            r.logout(); fails(Code.SESSION) { r.devices() }; assertEquals(2, sim.logins)
        }
    }
}
