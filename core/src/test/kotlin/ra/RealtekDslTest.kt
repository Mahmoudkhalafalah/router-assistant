package ra

import ra.net.Http
import ra.router.*
import ra.sim.*
import java.net.HttpURLConnection
import java.net.URL
import kotlin.test.*

class RealtekDslTest {
    private fun make(s: RealtekDslSim) = RealtekDsl(calmHttp(s.base), 5)
    private fun open(s: RealtekDslSim) = make(s).also { it.login(s.user, s.password) }
    private fun fails(code: RouterException.Code, f: () -> Unit) = assertFailsWith<RouterException> { f() }.also { assertEquals(code, it.code, it.message) }
    private val phone = "3C:5A:B4:00:00:10"; private val other = "DA:A1:19:00:00:11"

    /** As in the check of a real one: the same 151 bytes for every address, from "Virtual Web 0.9". */
    @Test fun behindOneSmallPage(): Unit = RealtekDslSim().use { s ->
        val f = Families.find(s.base.removePrefix("http://")) { it.openConnection() as HttpURLConnection }; assertEquals("realtek-dsl", f.family?.id, f.clues.toString()); assertFalse(f.onePage); assertTrue("page of every address leads to: /login.htm" in f.clues, f.clues.toString()); assertTrue(f.log.any { "151B" in it }); assertEquals(0, s.signIns)
        HuaweiFiberSim().use { assertNull(RealtekDslFamily.detect(Http(it.base))) }; FiberHomeSim().use { assertNull(RealtekDslFamily.detect(Http(it.base))) }
    }
    @Test fun signsInTheWayThePageSays() {
        for (d in listOf(true, false)) RealtekDslSim(d).use { s -> val a = open(s); assertEquals(RealtekDslFamily.possible, a.caps); assertEquals(1, s.signIns); assertTrue(s.posts.isEmpty()); a.logout(); fails(RouterException.Code.SESSION) { a.devices() } }
        RealtekDslSim().use { s -> val a = make(s); fails(RouterException.Code.WRONG_PASSWORD) { a.login("owner", "nope") }; fails(RouterException.Code.OTHER) { a.login("", "x") }; assertEquals(1, s.signIns) }
        assertNull(RealtekDsl.signInForm("<form action=/login.cgi><script>hex_md5</script><input type=password name=password><input name=username>")) // a third way is not guessed
    }
    @Test fun reads(): Unit = RealtekDslSim().use { s ->
        val a = open(s); val d = a.devices().associateBy { it.mac }; assertEquals(3, d.size); assertEquals(Device(phone, "Phone <b>", "192.168.1.101", true, false, linkMbps = 144, blocked = false), d[phone]); assertNull(d[other]!!.name); assertEquals(43, d[other]!!.linkMbps); d["00:1A:2B:00:00:20"]!!.let { assertFalse(it.online); assertNull(it.wired) }
        assertEquals(14607, a.wan().lineDownKbps); assertEquals(1148, a.wan().lineUpKbps); assertNull(a.wan().connected); val f = a.facts().joinToString("\n"); assertTrue("form2WlanBasicSetup.cgi ssid" in f && "menu: status.htm" in f, f); assertFalse("Secret" in f || "3c:5a" in f, f); assertTrue(s.posts.isEmpty())
        s.drop(); fails(RouterException.Code.SESSION) { a.devices() }; assertEquals(1, s.signIns)
    }
    @Test fun blocks(): Unit = RealtekDslSim().use { s ->
        val a = open(s); a.block(phone, "x"); assertEquals(listOf(phone), a.blocked().map { it.mac }); assertEquals(2, s.mode); val n = s.posts.size; a.block(phone, null); assertEquals(n, s.posts.size); a.block(other, null); a.unblock(phone); assertEquals(listOf(other), a.blocked().map { it.mac }); assertEquals(2, s.mode); a.unblock(other); assertEquals(0, s.mode); assertTrue(s.list.isEmpty())
    }
    @Test fun neverCutsOffOthers(): Unit = RealtekDslSim().use { s ->
        val a = open(s); s.list += "020000000001"; assertTrue(a.blocked().isEmpty()); fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; s.mode = 1; fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }; a.unblock("02:00:00:00:00:01"); assertTrue(s.posts.isEmpty())
        s.mode = 0; s.list.clear(); s.full = true; fails(RouterException.Code.NOT_APPLIED) { a.block(phone, null) }; assertEquals(0, s.mode); s.mode = 9; fails(RouterException.Code.UNSUPPORTED) { a.block(phone, null) }
    }
    @Test fun pagesItLacks(): Unit = RealtekDslSim().use { s -> s.gone += "wlactrl.htm"; val a = open(s); assertFalse(Cap.BLOCK in a.caps); assertEquals(3, a.devices().size); assertNull(a.devices()[0].blocked); assertNotNull(a.why(Cap.BLOCK)) }
}
