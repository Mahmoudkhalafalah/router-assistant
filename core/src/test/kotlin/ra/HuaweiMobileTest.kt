package ra

import ra.net.Http
import ra.net.Resp
import ra.router.*
import ra.sim.*
import kotlin.test.*

class HuaweiMobileTest {
    private fun signedIn(sim: HuaweiMobileSim) = (HuaweiMobileFamily.create(Http(sim.base)) as HuaweiMobile).also { it.settleMs = 10; it.login("", "test-pass-1") }
    private fun code(f: () -> Unit) = assertFailsWith<RouterException> { f() }.code
    private val phone = "AA:BB:CC:00:00:01"

    @Test fun detects() {
        for (from in listOf("home", "token", "SesTokInfo")) HuaweiMobileSim(tokensFrom = from).use { sim ->
            val m = assertNotNull(HuaweiMobileFamily.detect(Http(sim.base)))
            assertEquals("B535-232", m.model); assertTrue(m.confidence > 90)
            assertTrue(sim.seen.all { it.startsWith("GET ") }); assertEquals(0, sim.signIns)
            assertNull(HuaweiHomeFamily.detect(Http(sim.base)))
        }
    }

    @Test fun everyKindOfSignIn() {
        for (kind in listOf("plain", "after-change", "hash", "scram", "b310")) for (from in listOf("home", "token", "SesTokInfo")) HuaweiMobileSim(signIn = kind, tokensFrom = from).use { sim ->
            val a = signedIn(sim)
            assertEquals(1, sim.signIns, "$kind $from"); assertEquals("B535-232", a.info().model, "$kind $from")
            val b = HuaweiMobileFamily.create(Http(sim.base))
            assertEquals(RouterException.Code.WRONG_PASSWORD, code { b.login("admin", "wrong") }, "$kind $from"); assertEquals(2, sim.signIns, "$kind $from")
            assertEquals(RouterException.Code.SESSION, code { b.devices() }); assertEquals(2, sim.signIns)
            sim.wrong = 3; assertEquals(RouterException.Code.LOCKED, code { b.login("admin", "test-pass-1") }); assertEquals(3, sim.signIns)
        }
    }

    @Test fun reads(): Unit = HuaweiMobileSim().use { sim ->
        val a = signedIn(sim)
        assertEquals(setOf(Cap.INFO, Cap.WAN, Cap.WAN_TRAFFIC, Cap.DEVICES, Cap.OFFLINE_DEVICES, Cap.BLOCKED_LIST, Cap.BLOCK, Cap.WIFI, Cap.WIFI_SWITCH, Cap.WIFI_NAME, Cap.WIFI_SECURITY, Cap.GUEST, Cap.REBOOT), a.caps)
        assertTrue(HuaweiMobileFamily.possible.containsAll(a.caps))
        assertEquals("11.0.2.2", a.info().firmware); assertEquals(150, a.info().uptimeSec)
        val w = a.wan()
        assertEquals(true, w.connected); assertEquals("LTE", w.type); assertEquals("10.20.30.40", w.ip); assertEquals(1_000_000, w.rxBytes); assertEquals(244020, w.txBytes); assertEquals(2000, w.downKbps); assertEquals(8, w.upKbps); assertEquals(2, w.dns.size)
        sim.advance(10); assertEquals(3_500_000, a.wan().rxBytes); assertEquals(110, a.wan().uptimeSec)
        val u = a.usage(); assertEquals(5_003_500_000, u.monthDown); assertEquals(90688300183, u.totalUp); assertEquals(300_000_000, u.today)
        sim.connection = "902"; assertEquals(false, a.wan().connected)
        val d = a.devices().associateBy { it.mac }
        assertEquals("هاتف سارة", d[phone]!!.name); assertEquals("192.168.8.100", d[phone]!!.ip); assertEquals(false, d[phone]!!.wired); assertNull(d[phone]!!.ssid)
        assertNull(d["AA:BB:CC:00:00:02"]!!.name); assertEquals(true, d["AA:BB:CC:00:00:02"]!!.wired); assertFalse(d["AA:BB:CC:00:00:03"]!!.online)
        assertTrue(d.values.all { it.blocked == false && it.rxBytes == null })
        val r = a.radios().single(); assertEquals(9, r.channel); assertEquals("2.4", r.band); assertEquals(false, r.autoChannel); assertFalse(Cap.CHANNEL in a.caps)
        assertEquals(0, sim.writes); assertEquals(1, sim.signIns)
    }

    @Test fun wifiOnlyDeviceList(): Unit = HuaweiMobileSim(lanHosts = false, filterEx = true).use { sim ->
        val a = signedIn(sim)
        assertFalse(Cap.OFFLINE_DEVICES in a.caps); assertFalse(Cap.BLOCK in a.caps); assertTrue(Cap.BLOCKED_LIST in a.caps)
        assertEquals(2, a.devices().size); assertEquals(listOf(Blocked("AA:BB:CC:00:00:03", "Old-Laptop")), a.blocked())
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.block(phone, null) })
    }

    @Test fun blocksAndUnblocks(): Unit = HuaweiMobileSim().use { sim ->
        val a = signedIn(sim)
        a.block("aa-bb-cc-00-00-01", null)
        assertEquals(listOf(Blocked(phone, "هاتف سارة")), a.blocked()); assertTrue(sim.filters.all { it.mode == "2" && it.macs[0] == phone })
        assertEquals(true, a.devices().first { it.mac == phone }.blocked)
        val w = sim.writes; a.block(phone, null); assertEquals(w, sim.writes)
        a.block("DA:A1:19:00:00:04", "iPad"); assertEquals(2, a.blocked().size)
        a.unblock(phone); assertEquals(listOf(Blocked("DA:A1:19:00:00:04", "iPad")), a.blocked()); assertTrue(sim.filters.all { it.macs.toList() == listOf("DA:A1:19:00:00:04", "", "", "") })
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.block("AA:BB:CC:00:00:02", null) }) // by cable
        sim.ignoreChanges = true
        assertEquals(RouterException.Code.NOT_APPLIED, code { a.block(phone, null) }); assertEquals(RouterException.Code.NOT_APPLIED, code { a.unblock("DA:A1:19:00:00:04") })
        sim.ignoreChanges = false
        for (i in 5..7) a.block("AA:BB:CC:00:00:0$i", null)
        assertTrue("full" in assertFailsWith<RouterException> { a.block(phone, null) }.message!!)
        assertEquals(1, sim.signIns)
    }

    @Test fun leavesOtherListsAlone(): Unit = HuaweiMobileSim().use { sim ->
        val a = signedIn(sim)
        sim.filters[1].mode = "1"; sim.filters[1].macs[0] = phone
        assertEquals(emptyList(), a.blocked()); assertEquals(RouterException.Code.UNSUPPORTED, code { a.block("DA:A1:19:00:00:04", null) })
        sim.filters[1].mode = "0"; assertEquals(RouterException.Code.UNSUPPORTED, code { a.block("DA:A1:19:00:00:04", null) })
        assertEquals(0, sim.writes)
    }

    @Test fun changesOneOfManyNetworks(): Unit = HuaweiMobileSim().use { sim ->
        val a = signedIn(sim)
        val n = a.networks()
        assertEquals(listOf("بيت & سارة ", "Home-5G", "Guests"), n.map { it.ssid }); assertTrue(n[2].guest); assertFalse(n[2].enabled); assertNull(n[0].password); assertNull(n[0].hidden)
        a.updateNetwork("2", WifiChange(enabled = true)); assertTrue(sim.nets[2].on)
        a.updateNetwork("1", WifiChange(ssid = "شبكة <5>", security = "wpa2"))
        assertEquals("شبكة <5>", sim.nets[1].ssid); assertEquals("WPA2-PSK", sim.nets[1].auth); assertEquals("بيت & سارة ", sim.nets[0].ssid); assertEquals("1", sim.nets[0].broadcast)
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.updateNetwork("1", WifiChange(password = "new-pass-123")) })
        assertEquals(RouterException.Code.UNSUPPORTED, code { a.updateNetwork("1", WifiChange(security = "open")) })
        sim.ignoreChanges = true; assertEquals(RouterException.Code.NOT_APPLIED, code { a.updateNetwork("0", WifiChange(ssid = "x")) })
    }

    @Test fun changesTheOnlyNetwork(): Unit = HuaweiMobileSim(signIn = "plain", multi = false).use { sim ->
        val a = signedIn(sim)
        assertTrue(a.caps.containsAll(setOf(Cap.WIFI_NAME, Cap.WIFI_PASSWORD, Cap.WIFI_HIDE, Cap.WIFI_SECURITY))); assertFalse(Cap.WIFI_SWITCH in a.caps); assertFalse(Cap.GUEST in a.caps)
        val n = a.networks().single(); assertEquals("wifi-pass-9", n.password); assertEquals("2.4", n.band); assertEquals(false, n.hidden)
        a.updateNetwork("0", WifiChange(hidden = true)); assertEquals("1", sim.hide); assertEquals("بيت & سارة ", sim.nets[0].ssid)
        a.updateNetwork("0", WifiChange(ssid = "New", password = "new-pass-123")); assertEquals(2, sim.wifiRestarts)
        assertEquals("New", sim.nets[0].ssid); assertEquals("new-pass-123", sim.nets[0].psk); assertEquals("WPA2-PSK", sim.nets[0].auth); assertEquals("1", sim.hide)
        a.updateNetwork("0", WifiChange(security = "wpa")); assertEquals("new-pass-123", sim.nets[0].psk)
        assertFailsWith<RouterException> { a.updateNetwork("0", WifiChange(password = "short")) }
        sim.ignoreChanges = true
        assertEquals(RouterException.Code.NOT_APPLIED, code { a.updateNetwork("0", WifiChange(hidden = false)) }); assertEquals(RouterException.Code.NOT_APPLIED, code { a.updateNetwork("0", WifiChange(password = "other-pass-1")) })
    }

    @Test fun signsInAgainOnceAfterTakeover() {
        for (from in listOf("home", "SesTokInfo")) HuaweiMobileSim(tokensFrom = from).use { sim ->
            val a = signedIn(sim)
            sim.takeOver(); assertEquals(4, a.devices().size); assertEquals(2, sim.signIns)
            sim.takeOver(); a.block(phone, null); assertEquals(1, a.blocked().size); assertEquals(3, sim.signIns)
            sim.takeOver(); sim.password = "changed-by-someone"
            assertEquals(RouterException.Code.WRONG_PASSWORD, code { a.devices() }); assertEquals(RouterException.Code.SESSION, code { a.devices() }); assertEquals(4, sim.signIns)
        }
    }

    @Test fun answerLostInTheWifiRestart(): Unit = HuaweiMobileSim().use { sim ->
        val a = signedIn(sim)
        sim.loseAnswer = true; a.updateNetwork("1", WifiChange(ssid = "Later")); assertEquals("Later", sim.nets[1].ssid); assertFalse(sim.loseAnswer)
        sim.loseAnswer = true; a.reboot(); assertEquals(1, sim.restarts)
        sim.close(); assertEquals(RouterException.Code.NETWORK, code { a.devices() })
    }

    @Test fun restartsAndSignsOut(): Unit = HuaweiMobileSim().use { sim ->
        val a = signedIn(sim)
        a.reboot(); assertEquals(1, sim.restarts); assertEquals(4, a.devices().size); assertEquals(2, sim.signIns)
        a.logout(); assertEquals(RouterException.Code.SESSION, code { a.devices() })
    }

    @Test fun emojiAndBrokenXml() {
        fun xml(b: ByteArray) = HuaweiXml.read(Resp(200, b, emptyMap(), ""))
        val emoji = HuaweiXml.encode("<response><HostName>بيت 🏠</HostName></response>")
        assertTrue(emoji.toList().windowed(3).any { it == listOf(0xED.toByte(), 0xA0.toByte(), 0xBC.toByte()) })
        assertEquals("بيت 🏠", xml(emoji)!!.s("HostName")); assertEquals("🏠", xml("<r><a>🏠</a></r>".toByteArray())!!.s("a"))
        assertNull(xml("<!DOCTYPE x [<!ENTITY y SYSTEM 'file:///etc/passwd'>]><x>&y;</x>".toByteArray())); assertNull(xml("<a><b></a>".toByteArray())); assertNull(xml(ByteArray(0)))
    }

    @Test fun scramMatchesAnIndependentServer() {
        val salt = "6b1e6a6c3b0f4a2e9d8c7b6a5f4e3d2c1b0a99887766554433221100ffeeddcc"
        val p = HuaweiScram.proof("كلمة-s3cret", salt, 100, "a".repeat(64), "a".repeat(64) + "bcdef")
        assertEquals(ScramServer.check("كلمة-s3cret", salt, 100, "a".repeat(64), "a".repeat(64) + "bcdef", p.client), p.server)
    }
}
