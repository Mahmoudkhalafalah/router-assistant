package ra

import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.test.*

class PhoneTest {
    @Test fun knockCountsAnAnswerAndARefusal() {
        val k = Knock(400) {}
        ServerSocket(0, 5, InetAddress.getByName("127.0.0.1")).use { assertNotNull(k.once("127.0.0.1", it.localPort)) }
        val closed = ServerSocket(0).use { it.localPort }; assertNotNull(k.once("127.0.0.1", closed), "a refusal is an answer")
        val t = System.nanoTime(); assertNull(Knock(200, { InetAddress.getByName("192.0.2.1") }) { throw java.io.IOException("no Wi-Fi") }.once("x", 80)); assertTrue(System.nanoTime() - t < 1e9)
        val r = k.ping("127.0.0.1", 4); assertEquals(4, r.size); assertTrue(r.all { it != null && it < 300 })
    }
    @Test fun filesKeepWhatTheyHold() {
        val d = File.createTempFile("router", "").apply { delete() }; val f = Files(d); assertNull(f.read("settings")); assertEquals(emptyList(), f.keys(""))
        f.write("settings", "{\"a\":\"بيت\"}"); f.write("ui/plan-1", "1"); f.write("ui/plan-1", "2"); assertEquals("{\"a\":\"بيت\"}", f.read("settings")); assertEquals("2", Files(d).read("ui/plan-1")); assertEquals(setOf("settings", "ui/plan-1"), f.keys("").toSet()); assertEquals(listOf("ui/plan-1"), f.keys("ui/"))
        f.write("ui/plan-1", null); assertEquals(emptyList(), f.keys("ui/")); assertFails { f.write("../x", "1") }; assertFails { f.read("a.b") }; d.deleteRecursively()
    }
}
