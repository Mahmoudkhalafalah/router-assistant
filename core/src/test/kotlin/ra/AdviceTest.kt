package ra
import kotlin.test.*
class AdviceTest {
    private fun s(n: String, r: Int, f: Int, w: Int = 20, c: Int = f) = Seen(n, "10:00:00:00:00:%02x".format(f % 200), r, f, w, c, "wpa2")
    private val own: (Seen) -> Boolean = { it.ssid == "Me" }
    @Test fun channelMath() {
        assertEquals(6, Channels.of(2437)); assertEquals(36, Channels.of(5180)); assertEquals("6", Channels.band(5975)); assertEquals(5170..5250, Channels.block("5", 44, 80)); assertEquals(5735..5815, Channels.block("5", 157, 80)); assertEquals(5490..5570, Channels.block("5", 108, 80))
    }
    @Test fun picksTheQuietChannel() {
        val l = listOf(s("Me", -40, 2437), s("a", -50, 2437), s("b", -55, 2437), s("c", -60, 2437), s("d", -80, 2412), s("e", -58, 2462))
        val p = Channels.pick("2.4", 6, l, own); assertEquals(1, p.best); assertTrue(p.clear)
        assertNull(Channels.pick("2.4", 1, l, own).best) // already good
        assertNull(Channels.pick("2.4", 6, listOf(s("Me", -40, 2437)), own).best) // own network alone is no crowd
        assertEquals(36, Channels.pick("5", 44, listOf(s("x", -50, 5220), s("y", -50, 5220)), own, 20, listOf(36, 44)).best) // only what the router offers
        assertNull(Channels.pick("5", 36, listOf(s("x", -50, 5180)), own, 20, listOf(36)).best)
    }
    private fun facts(w: WifiNow = WifiNow(true, "Me", null, -50, 5180), r: List<Double?> = listOf(3.0, 4.0), n: List<Double?>? = listOf(30.0, 31.0), d: Double? = 20.0, busy: Pair<String, Long>? = null, line: Long? = null, down: Boolean? = null) = Advisor.Facts(w, r, n, d, null, null, busy, line, down)
    private fun v(f: Advisor.Facts) = Advisor.verdict(f, Advisor.steps(f)).s("title")!!
    @Test fun verdicts() {
        assertContains(v(facts()), "normally"); assertContains(v(facts(WifiNow(true, "Me", null, -82, 2437))), "too weak"); assertContains(v(facts(n = listOf(null, null), d = null, down = true)), "line is down"); assertContains(v(facts(n = listOf(null, null), d = null)), "Nothing comes back")
        assertContains(v(facts(d = null)), "can't be found"); assertContains(v(facts(busy = "TV" to 28_000L, line = 30_000)), "TV is using"); assertContains(v(facts(r = listOf(90.0, 120.0, null))), "unsteady"); assertContains(v(facts(n = listOf(400.0, 420.0))), "slow to answer")
        assertContains(v(facts(r = listOf(null, null))), "normally") // some routers never answer, which isn't a fault
    }
    @Test fun netbiosAndWake() {
        val b = ByteArray(57 + 18 * 2); b[56] = 2; "WORKGROUP      ".toByteArray().copyInto(b, 57); b[57 + 15] = 0; b[57 + 16] = 0x80.toByte(); "OFFICE-PC      ".toByteArray().copyInto(b, 75); assertEquals("OFFICE-PC", Local.parseNetbios(b)); assertNull(Local.parseNetbios(ByteArray(10)))
        val m = Local.magic("AA:BB:CC:DD:EE:FF"); assertEquals(102, m.size); assertEquals(-1, m[5].toInt()); assertEquals(0xAA.toByte(), m[96])
    }
    @Test fun speedAgainstALocalServer() {
        val sim = object : Sim() { override fun handle(r: SimRequest) = if (r.path == "/__down") { Thread.sleep(300); SimReply("x".repeat(r.query["bytes"]!!.toInt())) } else SimReply("ok") }
        sim.use { val r = Speed(FakePhone(), it.base).run(40_000_000, 8_000_000, 4, null) { _, _ -> }; assertNull(r.error); assertTrue(r.downMbps!! > 1, "${r.downMbps}"); assertTrue(r.usedBytes in 40_000_000..48_000_000, "${r.usedBytes}") }
        assertNotNull(Speed(FakePhone(), "http://127.0.0.1:9").run(1_000_000, 1_000_000, 2, null) { _, _ -> }.error)
    }
    @Test fun igdCounters() {
        val sim = object : Sim() { override fun handle(r: SimRequest): SimReply {
            if (r.path == "/desc.xml") return SimReply("<root><device><friendlyName>Home GW</friendlyName><manufacturer>ACME</manufacturer><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType><controlURL>/c1</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/c2</controlURL></service></serviceList></device></root>")
            val a = r.header("SOAPAction")!!.substringAfter('#').trim('"'); val o = mapOf("GetStatusInfo" to "<NewConnectionStatus>Connected</NewConnectionStatus><NewUptime>500</NewUptime>", "GetTotalBytesReceived" to "<NewTotalBytesReceived>12345</NewTotalBytesReceived>", "GetExternalIPAddress" to "<NewExternalIPAddress>41.1.2.3</NewExternalIPAddress>")[a] ?: return SimReply("<fault/>", 500); return SimReply("<e>$o</e>") } }
        sim.use { val i = ra.net.Igd.open(it.base + "/desc.xml", "127.0.0.1") { u -> u.openConnection() as java.net.HttpURLConnection }!!; val s = i.status(); assertEquals(12345L, s.rx); assertNull(s.tx); assertEquals(true, s.connected); assertEquals(500L, s.uptimeSec); assertNull(ra.net.Igd.open(it.base + "/desc.xml", "192.168.1.1") { u -> u.openConnection() as java.net.HttpURLConnection }) }
    }
}
