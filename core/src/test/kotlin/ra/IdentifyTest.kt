package ra

import kotlin.test.*
import ra.Identify.Clue

class IdentifyTest {
    private fun g(vararg c: Triple<String, String, Int>) = Identify.guess(c.map { Clue(it.first, it.second, it.third) })
    private fun ie(vararg v: Pair<Int, String>) = byteArrayOf(0, 0x50, 0xF2.toByte(), 4) + v.flatMap { (t, s) -> val b = s.toByteArray(); listOf((t shr 8).toByte(), t.toByte(), (b.size shr 8).toByte(), b.size.toByte()) + b.toList() }.toByteArray()

    /** As the third router's check had it: only the maker of the chip. */
    @Test fun aChipIsNoBrand() {
        val a = g(Triple("Its open network service (maker)", "REALTEK SEMICONDUCTOR CORP.", 65), Triple("Its open network service (model)", "ADSL Modem", 65), Triple("The name of its web server", "Virtual Web 0.9", 30)); assertNull(a.brand); assertNull(a.model); assertEquals("Realtek", a.chip); assertEquals("none", a.sure)
        val b = g(Triple("Its open network service (maker)", "REALTEK SEMICONDUCTOR CORP.", 65), Triple("The maker of its Wi-Fi address", "TP-LINK TECHNOLOGIES", 55)); assertEquals("TP-Link", b.brand); assertEquals("Realtek", b.chip); assertEquals("maybe", b.sure)
        val c = g(Triple("The title of its page", "TD-W8961N", 60), Triple("The maker of its Wi-Fi address", "TP-LINK TECHNOLOGIES", 55)); assertEquals("TP-Link" to "TD-W8961N", c.brand to c.model); assertEquals("sure", c.sure)
    }
    @Test fun oneSourceCountsOnce() { val a = g(Triple("A heading on its page", "Huawei", 50), Triple("A heading on its page", "Huawei HG8145V5", 50)); assertEquals("maybe", a.sure); assertEquals("HG8145V5", a.model) }
    @Test fun cluesThatDisagree() { val a = g(Triple("The title of its page", "ZTE", 60), Triple("The maker of its Wi-Fi address", "Huawei Technologies", 55)); assertEquals("ZTE", a.brand); assertEquals("maybe", a.sure) }
    @Test fun knowsModelNames() {
        for ((t, w) in listOf("ZXHN H168N V3.5" to "ZTE ZXHN H168N", "D-Link DSL-2750U" to "D-Link DSL-2750U", "EchoLife HG8145V5" to "Huawei HG8145V5", "HG6145F3" to "FiberHome HG6145F3", "HG630 V2 Home Gateway" to "Huawei HG630", "Archer VR300" to "TP-Link Archer VR300", "TD-W9960" to "TP-Link TD-W9960", "G-140W-C" to "Nokia G-140W-C", "DSL-AC51" to "ASUS DSL-AC51")) g(Triple("The title of its page", t, 60)).let { assertEquals(w, "${it.brand} ${it.model}", t) }
        for (t in listOf("Router", "ADSL Modem", "Home Gateway", "Login", "Welcome", "Wireless Router 11n")) g(Triple("Its open network service (model)", t, 65)).let { assertNull(it.brand, t); assertNull(it.model, t) }
        g(Triple("Its open network service (model)", "QX-900", 65)).let { assertNull(it.brand); assertEquals("QX-900", it.model); assertEquals("none", it.sure) }
    }
    @Test fun readsAPage() {
        val c = Identify.page("<title>Router</title><h2>Welcome to <b>TD-W8960N</b></h2><a href='https://example.com/HG8145V5'></a><img src=/img/tp-link_logo.png><p>Copyright © 2015 TP-LINK Technologies</p>", "Basic realm=\"TP-LINK Modem\"")
        val a = Identify.guess(c); assertEquals("TP-Link" to "TD-W8960N", a.brand to a.model); assertEquals("sure", a.sure); assertTrue(c.none { "HG8145V5" in it.text }); assertTrue(Identify.page("<html></html>", null).isEmpty())
    }
    @Test fun readsTheWifiSignal() {
        val m = Identify.wps(ie(0x104A to "\u0010", 0x1021 to "TP-LINK", 0x1042 to "SERIAL999", 0x1023 to "TD-W8961N", 0x1024 to "5.0")); assertEquals(mapOf("maker" to "TP-LINK", "model" to "TD-W8961N", "number" to "5.0"), m)
        assertTrue(Identify.wps(byteArrayOf(0, 0x50, 0xF2.toByte(), 1, 0, 0, 0, 0)).isEmpty()); assertTrue(Identify.wps(ByteArray(3)).isEmpty()); assertTrue(Identify.wps(byteArrayOf(0, 0x50, 0xF2.toByte(), 4, 0x10, 0x21, 0x7F, 0x7F, 65)).isEmpty()) // cut short
    }
    @Test fun inTheApp(): Unit = ra.sim.RealtekDslSim().use { s ->
        val p = object : FakePhone(s.base.removePrefix("http://")) { override fun vendors() = "TP-LINK|54BBCC"; override fun says(bssid: String) = if (bssid == "54:BB:CC:00:11:22") mapOf("maker" to "Realtek", "model" to "RTL8xxx") else emptyMap() }
        p.now = p.now.copy(bssid = "54:BB:CC:00:11:22"); val e = Engine(p); @Suppress("UNCHECKED_CAST") val f = (e.call("router.find", emptyMap()) as Map<String, Any?>)["guess"] as Map<String, Any?>; assertEquals("TP-Link", f["brand"]); assertEquals("Realtek", f["chip"]); assertNull(f["model"]); assertEquals("maybe", f["sure"])
        val t = (e.call("report.make", emptyMap()) as Map<*, *>)["text"] as String; val top = t.lines().take(8).joinToString("\n"); assertTrue("Best guess: TP-Link, only a hint" in top && "from: Realtek, which isn't the brand" in top && "Wi-Fi address: TP-LINK" in top, t); assertFalse("54:BB:CC" in t || "00:11:22" in t, t)
        p.now = p.now.copy(bssid = "00:99:88:00:11:22"); ((e.call("report.make", emptyMap()) as Map<*, *>)["text"] as String).let { assertTrue("starts with 00:99:88" in it, it); assertFalse("00:11:22" in it, it) }
        p.now = p.now.copy(bssid = "56:BB:CC:00:11:22"); assertTrue("Wi-Fi address: TP-LINK" in (e.call("report.make", emptyMap()) as Map<*, *>)["text"] as String); p.now = p.now.copy(bssid = null); assertTrue("Android hid the Wi-Fi's address" in (e.call("report.make", emptyMap()) as Map<*, *>)["text"] as String); e.close()
    }
}
