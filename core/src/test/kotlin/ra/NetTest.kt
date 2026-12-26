package ra
import ra.net.*
import kotlin.test.*
class NetTest {
    @Test fun base64AndHash() {
        for (n in 0..40) { val b = ByteArray(n) { (it * 37).toByte() }; assertEquals(java.util.Base64.getEncoder().encodeToString(b), Crypto.b64(b)); assertContentEquals(b, Crypto.unb64(Crypto.b64(b))) }
        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", Crypto.sha256Hex("hello"))
    }
    @Test fun refusesOtherHosts() {
        val sim = object : Sim() { override fun handle(r: SimRequest) = SimReply("", 302, headers = listOf("Location" to "http://example.com/steal")) }
        sim.use { assertFailsWith<java.io.IOException> { Http(it.base).get("/") } }
    }
    @Test fun keepsCookies() {
        val sim = object : Sim() { override fun handle(r: SimRequest) = SimReply(r.cookies["SID"] ?: "none", headers = listOf("Set-Cookie" to "SID=abc; path=/")) }
        sim.use { val h = Http(it.base); assertEquals("none", h.get("/").text); assertEquals("abc", h.get("/").text) }
    }
}
