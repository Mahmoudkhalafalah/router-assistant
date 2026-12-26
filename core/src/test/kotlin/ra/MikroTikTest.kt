package ra

import ra.router.*
import ra.sim.MikroTikSim
import ra.sim.calmHttp
import kotlin.test.*

class MikroTikTest {
    private fun on(sim: MikroTikSim) = (MikroTikFamily.create(calmHttp(sim.base)) as MikroTik).apply { pauseMs = 5 }
    private fun signedIn(sim: MikroTikSim) = on(sim).apply { login("admin", "test-pass-1") }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertEquals(code, assertFailsWith<RouterException> { f() }.code)
    private val phone = "A4:5E:60:11:22:33"

    @Test fun detects(): Unit = MikroTikSim().use { s ->
        assertTrue(MikroTikFamily.detect(calmHttp(s.base))!!.confidence > 90); assertEquals(0, s.refusals); assertTrue(s.seen.all { it.startsWith("GET") })
        val other = object : Sim() { override fun handle(r: SimRequest) = SimReply("", 401) }
        other.use { assertNull(MikroTikFamily.detect(calmHttp(it.base))) }
    }
    @Test fun wrongPasswordOnce(): Unit = MikroTikSim().use { s ->
        val a = on(s); fails(RouterException.Code.WRONG_PASSWORD) { a.login("admin", "nope") }; assertEquals(1, s.refusals)
        fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(1, s.refusals)
    }
    @Test fun reads(): Unit = MikroTikSim().use { s ->
        s.advance(10); val a = signedIn(s); assertEquals(MikroTikFamily.possible, a.caps)
        a.info().let { assertEquals("hAP ax^2", it.model); assertEquals(788645L, it.uptimeSec); assertEquals(7, it.cpuPct); assertEquals(40, it.memPct) }
        a.wan().let { assertEquals(true, it.connected); assertEquals("pppoe", it.type); assertEquals("100.64.1.9", it.ip); assertEquals(9_000_000_000L, it.rxBytes); assertEquals(800_000_000L, it.txBytes) }
        val d = a.devices().associateBy { it.mac }; assertEquals(4, d.size)
        d[phone]!!.let { assertEquals("هاتف سارة", it.name); assertEquals("5", it.band); assertEquals("Home5", it.ssid); assertEquals(-52, it.signalDbm); assertEquals(866, it.linkMbps); assertEquals(3723L, it.connectedSec); assertEquals(10_000L, it.rxBytes); assertEquals(1_000L, it.txBytes); assertEquals(2000L, it.downKbps); assertEquals(false, it.wired) }
        d["00:11:32:AA:BB:CC"]!!.let { assertEquals(true, it.wired); assertTrue(it.online); assertEquals(false, it.blocked) } // the owner's own rule is not ours
        assertFalse(d["DA:A1:19:00:00:01"]!!.online); assertNull(d["DA:A1:19:00:00:01"]!!.name); assertFalse(d["3C:52:82:01:02:03"]!!.online)
    }
    @Test fun blocks(): Unit = MikroTikSim().use { s ->
        val a = signedIn(s); assertEquals(emptyList(), a.blocked())
        a.block("a4-5e-60-11-22-33", null); assertEquals(listOf(Blocked(phone, "هاتف سارة")), a.blocked())
        val f = s.menus["ip/firewall/filter"]!!; assertEquals(phone, f[1]["src-mac-address"]); assertEquals("drop", f[1]["action"]); assertEquals(phone, s.menus["ipv6/firewall/filter"]!![0]["src-mac-address"])
        assertEquals(listOf("*A2"), s.menus["ip/firewall/connection"]!!.map { it[".id"] })
        a.block("DA:A1:19:00:00:01", null); assertEquals(2, a.blocked().size); a.block(phone, null); assertEquals(2, a.blocked().size)
        a.unblock(phone); a.unblock("DA:A1:19:00:00:01"); assertEquals(emptyList(), a.blocked()); assertEquals(4, f.size); assertEquals(1, s.menus["ipv6/firewall/filter"]!!.size)
        s.ignoreChanges = true; fails(RouterException.Code.NOT_APPLIED) { a.block(phone, null) }
    }
    @Test fun wifi(): Unit = MikroTikSim().use { s ->
        val a = signedIn(s); val n = a.networks().associateBy { it.id }; assertEquals(3, n.size)
        n["wifi:*5"]!!.let { assertEquals("بيت أحمد", it.ssid); assertEquals("2.4", it.band); assertEquals("wpa2+wpa3", it.security); assertEquals("old-wifi-pass", it.password) }
        n["wifi:*7"]!!.let { assertEquals("open", it.security); assertEquals("2.4", it.band); assertFalse(it.enabled); assertEquals("wifi:*5", it.radioId) }; assertEquals(1, n["wifi:*6"]!!.clients)
        a.updateNetwork("wifi:*6", WifiChange(ssid = "بيتنا", password = "new pass & <1>", hidden = true))
        s.menus["interface/wifi"]!![1].let { assertEquals("بيتنا", it["configuration.ssid"]); assertEquals("new pass & <1>", it["security.passphrase"]); assertEquals("true", it["configuration.hide-ssid"]) }
        a.updateNetwork("wifi:*7", WifiChange(enabled = true)); assertTrue(a.networks()[2].enabled)
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("wifi:*7", WifiChange(password = "long-enough")) }
        s.ignoreChanges = true; fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("wifi:*5", WifiChange(ssid = "X")) }
    }
    @Test fun radios(): Unit = MikroTikSim().use { s ->
        val a = signedIn(s); val r = a.radios(); assertEquals(2, r.size)
        r[0].let { assertEquals("2.4", it.band); assertEquals(6, it.channel); assertEquals(true, it.autoChannel); assertEquals((1..13).toList(), it.channels) }
        r[1].let { assertEquals(36, it.channel); assertEquals(false, it.autoChannel); assertEquals(80, it.widthMhz); assertEquals(149, it.channels.last()) }
        a.updateRadio("wifi:*6", RadioChange(149, 40)); assertEquals("5745", s.menus["interface/wifi"]!![1]["channel.frequency"]); assertEquals("20/40mhz", s.menus["interface/wifi"]!![1]["channel.width"])
        a.updateRadio("wifi:*6", RadioChange(0)); assertNull(s.menus["interface/wifi"]!![1]["channel.frequency"]); assertEquals(true, a.radios()[1].autoChannel)
        assertFailsWith<RouterException> { a.updateRadio("wifi:*5", RadioChange(14)) }
    }
    @Test fun olderWifi(): Unit = MikroTikSim(classic = true).use { s ->
        s.advance(10); val a = signedIn(s); assertFalse(Cap.DEVICE_RATE in a.caps)
        a.devices().first { it.mac == phone }.let { assertEquals("Home5", it.ssid); assertEquals("5", it.band); assertEquals(-52, it.signalDbm); assertEquals(10_000L, it.rxBytes); assertEquals(866, it.linkMbps) }
        a.updateNetwork("wireless:*6", WifiChange(password = "new-pass-22", ssid = "Fast")) // both bands share one profile
        val n = a.networks(); assertEquals("new-pass-22", n[1].password); assertEquals("Fast", n[1].ssid); assertEquals("old-wifi-pass", n[0].password); assertEquals("5m", s.menus["interface/wireless/security-profiles"]!![1]["group-key-update"])
        a.updateNetwork("wireless:*6", WifiChange(password = "new-pass-33")); assertEquals(2, s.menus["interface/wireless/security-profiles"]!!.size); assertEquals("new-pass-33", a.networks()[1].password)
        a.updateRadio("wireless:*5", RadioChange(11, 40)); s.menus["interface/wireless"]!![0].let { assertEquals("2462", it["frequency"]); assertEquals("20/40mhz-XX", it["channel-width"]) }
        a.updateRadio("wireless:*5", RadioChange(0)); assertEquals("auto", s.menus["interface/wireless"]!![0]["frequency"])
    }
    @Test fun passwordChangedMeanwhile(): Unit = MikroTikSim().use { s ->
        val a = signedIn(s); s.password = "another"; fails(RouterException.Code.SESSION) { a.devices() }; fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(1, s.refusals)
    }
    @Test fun restartAndLimits(): Unit {
        MikroTikSim().use { s -> signedIn(s).reboot(); assertEquals(1, s.reboots) }
        MikroTikSim(readOnly = true).use { s -> val a = signedIn(s); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; assertFalse(Cap.BLOCK in a.caps); assertTrue(Cap.BLOCKED_LIST in a.caps) }
    }
}
