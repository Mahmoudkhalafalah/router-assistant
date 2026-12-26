package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import kotlin.test.*

class ZteNewTest {
    private fun open(sim: ZteNewSim, pass: String = sim.password) = ZteNew(Http(sim.base), 5).also { it.login("admin", pass) }
    private fun fails(code: RouterException.Code, f: () -> Unit): RouterException = assertFailsWith<RouterException> { f() }.also { assertEquals(code, it.code, it.message); assertFalse("test-pass" in it.message!!) }
    private val phone = "3C:5A:B4:00:00:10"; private val hidden = "DA:A1:19:00:00:11"; private val tv = "00:1A:2B:00:00:20"

    @Test fun detectOnlyLooks(): Unit = ZteNewSim().use { s ->
        val m = ZteNewFamily.detect(Http(s.base))!!
        assertTrue(m.confidence >= 80); assertEquals("F8748Q", m.model)
        assertTrue(s.seen.all { it.startsWith("GET") }); assertEquals(0, s.signIns)
        ZteOldSim().use { assertNull(ZteNewFamily.detect(Http(it.base))) }
        ZteVueSim().use { assertNull(ZteNewFamily.detect(Http(it.base))) }
    }
    @Test fun signInAndCaps(): Unit = ZteNewSim().use { s ->
        val a = open(s)
        assertEquals(ZteNewFamily.possible, a.caps); assertEquals(1, s.signIns)
        assertTrue(s.writes.isEmpty())
        a.logout(); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns)
    }
    @Test fun wrongPasswordOnce(): Unit = ZteNewSim().use { s ->
        val a = ZteNew(Http(s.base), 5)
        fails(RouterException.Code.WRONG_PASSWORD) { a.login("admin", "test-pass-x") }
        assertEquals(1, s.signIns)
        fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns)
        s.locked = 42
        assertTrue("42" in fails(RouterException.Code.LOCKED) { a.login("admin", s.password) }.message!!); assertEquals(1, s.signIns)
    }
    @Test fun infoAndWan(): Unit = ZteNewSim().use { s ->
        val a = open(s)
        assertEquals(RouterInfo("ZTE", "F8748Q", "V2.0.10P1N6B", "V2.0", 90061, 3, 36), a.info())
        val w = a.wan()
        assertEquals("198.51.100.7", w.ip); assertEquals(true, w.connected); assertEquals("PPPoE", w.type); assertEquals(listOf("203.0.113.1"), w.dns)
        assertEquals(1047570029, w.rxBytes); assertEquals(421251352, w.txBytes); assertNull(w.lastError); assertNull(w.lineDownKbps)
        s.advance(10); assertEquals(1047570029 + 90000, a.wan().rxBytes)
    }
    @Test fun devices(): Unit = ZteNewSim().use { s ->
        val a = open(s); val d = a.devices().associateBy { it.mac }
        assertEquals(5, d.size)
        assertEquals(Device(phone, "تليفون ماما", "192.168.1.10", true, false, "2.4", "بيت & Home", -59, 144, 600, 4294960000, 1000, blocked = false), d[phone])
        assertEquals("laptop-lease", d[hidden]!!.name); assertEquals("5", d[hidden]!!.band); assertTrue(privateMac(hidden))
        assertEquals(true, d[tv]!!.wired); assertTrue(d[tv]!!.online)
        assertEquals(false, d["00:1A:2B:00:00:21"]!!.online); assertEquals(true, d["00:1A:2B:00:00:21"]!!.wired)
        d["3C:5A:B4:00:00:12"]!!.let { assertFalse(it.online); assertEquals("2.4", it.band); assertEquals("tablet", it.name) }
        s.advance(10); assertEquals(11000, a.devices().first { it.mac == phone }.txBytes) // the other counter started again from zero
        assertTrue(a.devices().first { it.mac == phone }.rxBytes!! < 4294960000)
    }
    @Test fun oneBrokenPartKeepsTheList(): Unit = ZteNewSim().use { s ->
        val a = open(s)
        s.broken += listOf("wlan_wlanstatus_lua.lua", "Localnet_LanMgrIpv4_DHCPHostInfo_lua.lua", "accessdev_landevs_lua.lua", "wlan_macfilterrule_lua.lua")
        assertEquals(2, a.devices().size); assertNull(a.devices()[0].blocked)
        s.broken += "wlan_client_stat_lua.lua"; fails(RouterException.Code.OTHER) { a.devices() }
        assertEquals(1, s.signIns)
    }
    @Test fun blockAndUnblock(): Unit = ZteNewSim().use { s ->
        val a = open(s)
        assertEquals(listOf(Blocked("3C:5A:B4:00:00:99", "جار")), a.blocked())
        a.block(phone, "تليفون ماما الجديد في البيت")
        assertEquals(listOf("Ban", "Disabled", "Ban"), s.modes.map { it["ACLPolicy"] }) // the network that is off stays as it was
        assertEquals(setOf("DEV.WIFI.AP1", "DEV.WIFI.AP5"), s.rules.filter { it["MACAddress"] == phone.lowercase() }.map { it["Interface"] }.toSet())
        assertEquals(setOf(phone, "3C:5A:B4:00:00:99"), a.blocked().map { it.mac }.toSet())
        assertEquals(true, a.devices().first { it.mac == phone }.blocked)
        val n = s.writes.size; a.block(phone, null); assertEquals(n, s.writes.size)
        a.unblock(phone); assertEquals(listOf("3C:5A:B4:00:00:99"), a.blocked().map { it.mac })
        a.unblock(phone); assertEquals(n + 2, s.writes.size)
    }
    @Test fun blockRefusals(): Unit = ZteNewSim().use { s ->
        val a = open(s)
        assertTrue("cable" in fails(RouterException.Code.UNSUPPORTED) { a.block(tv, "tv") }.message!!)
        fails(RouterException.Code.UNSUPPORTED) { a.block("00:1A:2B:00:00:21", null) } // away, but it was on a cable
        s.modes[0]["ACLPolicy"] = "Allow"; s.rules += fields("_InstID" to "DEV.ACL7", "Name" to "mum", "Interface" to "DEV.WIFI.AP1", "MACAddress" to phone.lowercase())
        assertTrue("only lets listed" in fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }.message!!)
        a.unblock(phone); assertEquals(2, s.rules.size) // that rule lets the device in
        assertTrue(s.writes.isEmpty())
        a.block(hidden, null); assertEquals("Allow", s.modes[0]["ACLPolicy"]); assertEquals(1, s.writes.size); assertEquals("Device 000011", s.rules.last()["Name"])
        s.modes[0]["ACLPolicy"] = "Disabled"; s.writes.clear()
        assertTrue("mum" in fails(RouterException.Code.UNSUPPORTED) { a.block(hidden, null) }.message!!); assertTrue(s.writes.isEmpty())
    }
    @Test fun networks(): Unit = ZteNewSim().use { s ->
        val a = open(s); val n = a.networks()
        assertEquals(WifiNet("DEV.WIFI.AP1", "بيت & Home", "2.4", true, false, false, "wpa2", "DEV.WIFI.RD1", 1, true, "home <pass>+1"), n[0])
        assertEquals("open", n[1].security); assertNull(n[1].password); assertFalse(n[1].enabled); assertEquals(false, n[2].wps)
    }
    @Test fun changeNetwork(): Unit = ZteNewSim().use { s ->
        val a = open(s); val id = "DEV.WIFI.AP1"
        a.updateNetwork(id, WifiChange(enabled = false)); assertEquals(setOf("IF_ACTION", "Enable", "_InstID", "_sessionTOKEN"), s.writes.last().second.keys)
        a.updateNetwork(id, WifiChange(enabled = true, ssid = "New & name+1", password = "p@ss w+rd %1", hidden = true, security = "wpa2+wpa3"))
        val n = a.networks()[0]; assertEquals("New & name+1", n.ssid); assertEquals("p@ss w+rd %1", n.password); assertEquals(true, n.hidden); assertEquals("wpa2+wpa3", n.security); assertTrue(n.enabled)
        a.updateNetwork(id, WifiChange(hidden = false)); assertEquals("p@ss w+rd %1", s.passwords["AP1"])
        val w = s.writes.size; a.updateNetwork(id, WifiChange(hidden = false)); assertEquals(w, s.writes.size)
        fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork(id, WifiChange(security = "open")) }
        fails(RouterException.Code.OTHER) { a.updateNetwork(id, WifiChange(password = "short")) }
        fails(RouterException.Code.OTHER) { a.updateNetwork("DEV.WIFI.AP2", WifiChange(security = "wpa2")) } // has no password yet
        s.steering = true; fails(RouterException.Code.UNSUPPORTED) { a.updateNetwork("DEV.WIFI.AP5", WifiChange(ssid = "x")) }
        assertEquals(w, s.writes.size)
        a.updateNetwork("DEV.WIFI.AP2", WifiChange(security = "wpa2", password = "a new password")); assertEquals("a new password", s.passwords["AP2"])
    }
    @Test fun changeRadio(): Unit = ZteNewSim().use { s ->
        val a = open(s); val r = a.radios()
        assertEquals(Radio("DEV.WIFI.RD1", "2.4", true, 11, true, 20, false, (1..13).toList(), listOf(20, 40)), r[0]); assertEquals(listOf(20, 40, 80, 160), r[1].widths)
        a.updateRadio(r[0].id, RadioChange(12, 40)); assertEquals("BelowControlChannel", s.radios[0]["SideBand"])
        a.radios()[0].let { assertEquals(12, it.channel); assertEquals(false, it.autoChannel); assertEquals(40, it.widthMhz) }
        a.updateRadio(r[0].id, RadioChange(0)); assertEquals(true, a.radios()[0].autoChannel)
        a.updateRadio(r[1].id, RadioChange(widthMhz = 0)); assertEquals(true, a.radios()[1].autoWidth)
        val w = s.writes.size
        fails(RouterException.Code.OTHER) { a.updateRadio(r[0].id, RadioChange(14)) }; fails(RouterException.Code.OTHER) { a.updateRadio(r[0].id, RadioChange(widthMhz = 80)) }
        assertEquals(w, s.writes.size)
    }
    @Test fun acceptedButNotApplied(): Unit = ZteNewSim().use { s ->
        val a = open(s); s.ignoreWrites = true
        fails(RouterException.Code.NOT_APPLIED) { a.block(phone, "x") }
        fails(RouterException.Code.NOT_APPLIED) { a.unblock("3C:5A:B4:00:00:99") }
        fails(RouterException.Code.NOT_APPLIED) { a.updateNetwork("DEV.WIFI.AP1", WifiChange(ssid = "x")) }
        fails(RouterException.Code.NOT_APPLIED) { a.updateRadio("DEV.WIFI.RD1", RadioChange(6)) }
    }
    @Test fun sessionTakenOver(): Unit = ZteNewSim().use { s ->
        val a = open(s)
        s.takeOver(); assertEquals("F8748Q", a.info().model); assertEquals(2, s.signIns)
        s.takeOver(); a.block(phone, "x"); assertEquals(3, s.signIns); assertTrue(phone in a.blocked().map { it.mac })
        s.takeOver(); s.password = "changed"
        fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(4, s.signIns)
        fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(4, s.signIns)
    }
    @Test fun restart(): Unit = ZteNewSim().use { s -> val a = open(s); a.reboot(); assertEquals(1, s.restarts); fails(RouterException.Code.SESSION) { a.info() }; assertEquals(1, s.signIns) }

    @Test fun olderModel(): Unit = ZteNewSim(cousin = true).use { s ->
        val a = open(s)
        assertEquals(setOf(Cap.INFO, Cap.WAN, Cap.DEVICES, Cap.BLOCKED_LIST, Cap.BLOCK, Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_SECURITY, Cap.WIFI_HIDE, Cap.REBOOT), a.caps)
        assertEquals(1, s.signIns) // pages that it lacks are not an ended session
        val w = a.wan(); assertEquals(61440, w.lineDownKbps); assertEquals(10240, w.lineUpKbps); assertNull(w.rxBytes); assertEquals("198.51.100.7", w.ip)
        val d = a.devices(); assertEquals(3, d.size); assertNull(d[0].rxBytes); assertEquals("بيت & Home", d[0].ssid); assertNull(d[1].name)
        assertEquals("home <pass>+1", a.networks()[0].password); assertNull(a.networks()[0].clients)
        a.block(phone, "x"); assertEquals(true, a.devices().first { it.mac == phone }.blocked)
        s.takeOver(); assertEquals(3, a.devices().size); assertEquals(2, s.signIns)
    }
    @Test fun withoutKeyOrPageToken() {
        ZteNewSim(cousin = true, showsKey = false, signed = false, pageTokens = false).use { s ->
            val a = open(s); assertTrue(Cap.BLOCK in a.caps); assertFalse(Cap.WIFI_NAME in a.caps); assertEquals(1, s.signIns)
            a.block(phone, "x"); assertTrue(phone in a.blocked().map { it.mac }); a.updateNetwork("DEV.WIFI.AP5", WifiChange(enabled = false))
            assertNull(a.networks()[0].password)
            s.takeOver(); assertEquals(3, a.devices().size); assertEquals(2, s.signIns)
        }
        ZteNewSim(showsKey = false).use { s -> val a = open(s); assertTrue("signed" in fails(RouterException.Code.UNSUPPORTED) { a.block(phone, "x") }.message!!); assertEquals(1, s.rules.size) }
    }
    @Test fun readsOddXml() {
        val r = ZteReply.parse("\n<?xml version=\"1.0\"?>\n<r><IF_ERRORSTR>SUCC</IF_ERRORSTR><A><Instance><ParaName>n</ParaName><ParaValue>a\u0001&#x639;&amp;lt;&bad;</ParaValue><ParaName>e</ParaName><ParaValue></ParaValue></Instance></A><B></B><encode>n,e</encode></r>")!!
        assertEquals("a\u0001ع&lt;&bad;", r["A"][0]["n"]); assertEquals("", r["A"][0]["e"]); assertTrue("B" in r.objects); assertEquals(listOf("n", "e"), r.encrypted["B"]); assertNull(r.error)
        assertNull(ZteReply.parse("<!DOCTYPE html><html></html>")); assertNull(ZteReply.parse("{}"))
    }
}
