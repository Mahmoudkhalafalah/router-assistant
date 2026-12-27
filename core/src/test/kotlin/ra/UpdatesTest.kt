package ra

import com.sun.net.httpserver.HttpServer
import java.io.File
import java.net.InetSocketAddress
import java.security.MessageDigest
import kotlin.test.*

/** A page with releases, as the app finds it on the internet, and a phone that can read a made-up kind of app file. */
class UpdatesTest {
    companion object {
        val ME = AppFile("app.routerassistant", 4, VERSION, setOf("key-1"))
        fun read(f: File): AppFile? = f.readText().lineSequence().first().split("|").takeIf { it.size == 4 }?.let { AppFile(it[0], it[1].toLong(), it[2], setOf(it[3]).filter { s -> s.isNotEmpty() }.toSet()) }
        fun app(name: String = "app.routerassistant", code: Int = 5, version: String = "9.0.1", key: String = "key-1") = "$name|$code|$version|$key\n".padEnd(40_000, 'x').toByteArray()
    }
    private class Page(var app: ByteArray = app(), var code: Int = 5, var version: String = "9.0.1") : AutoCloseable {
        val seen = ArrayList<String>(); var info: String? = null; var sha: String? = null; var android = 26; var elsewhere: String? = null; var status = 200; var cut = false; var served: ByteArray? = null; var extra = ByteArray(0)
        private val s = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0); val base = "http://127.0.0.1:${s.address.port}/releases"
        init {
            s.createContext("/") { x ->
                val p = x.requestURI.path; seen += p
                fun send(c: Int, b: ByteArray) { x.sendResponseHeaders(c, if (b.isEmpty()) -1 else b.size.toLong()); if (b.isNotEmpty()) x.responseBody.write(b); x.close() }
                when {
                    status != 200 -> send(status, ByteArray(0))
                    p == "/releases/latest/download/update.json" -> { x.responseHeaders.add("Location", "/releases/download/v$version/update.json"); send(302, ByteArray(0)) }
                    p.endsWith("/update.json") -> send(200, (info ?: Json.str(mapOf("version" to version, "code" to code, "android" to android, "size" to app.size, "sha256" to (sha ?: sum(app)), "notes" to "New.\n\n- One <b>thing</b>\n- Two"))).toByteArray())
                    p == "/releases/download/v$version/router-assistant-$version.apk" -> { x.responseHeaders.add("Location", elsewhere ?: "/files/a.apk"); send(302, ByteArray(0)) }
                    p == "/files/a.apk" -> if (cut) { x.sendResponseHeaders(200, app.size.toLong()); x.responseBody.write(app, 0, 9000); x.responseBody.flush(); x.close() } else send(200, (served ?: app) + extra)
                    else -> send(404, ByteArray(0))
                }
            }
            s.start()
        }
        private fun sum(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
        override fun close() = s.stop(0)
    }
    private class Phone(override var android: Int = 34) : FakePhone() { var me: AppFile? = ME; val file = File.createTempFile("update", ".apk").apply { delete(); deleteOnExit() }; override fun installed() = me; override fun inspect(f: File) = read(f); override fun updateFile() = file }
    private fun bad(part: String, f: () -> Unit) = assertFailsWith<Updates.Problem> { f() }.let { assertTrue(part in it.message!!, it.message) }
    private val quiet: (String, Double?) -> Unit = { _, _ -> }

    @Test fun findsFetchesAndChecks(): Unit = Page().use { g ->
        val p = Phone(); val u = Updates(p, g.base); assertEquals(false, u.state()["show"]); val s = u.check(false); assertEquals(true, s["show"]); assertEquals("9.0.1", s.o("offer")!!["version"]); assertFalse(p.file.exists()) // nothing is fetched unasked
        val said = ArrayList<Double>(); assertEquals(true, u.download { _, v -> v?.let { said += it } }["ready"]); assertEquals(1.0, said.last()); assertContentEquals(g.app, u.ready().readBytes())
        val n = g.seen.size; u.download(quiet); assertEquals(n, g.seen.size) // still there, so no second download
        p.me = ME.copy(code = 5); u.tidy(); assertFalse(p.file.exists()); assertEquals(false, u.state()["show"]); bad("no newer") { u.ready() }
    }
    @Test fun looksOnceADay(): Unit = Page().use { g ->
        val p = Phone(); val u = Updates(p, g.base); u.check(false); val n = g.seen.size; u.check(false); p.time += 3600_000; u.check(false); assertEquals(n, g.seen.size); u.check(true); assertEquals(2 * n, g.seen.size); p.time += 25 * 3600_000; u.check(false); assertEquals(3 * n, g.seen.size)
        u.set(mapOf("on" to false)); p.time += 25 * 3600_000; assertEquals(false, u.check(false)["show"]); assertEquals(3 * n, g.seen.size); u.check(true); assertEquals(4 * n, g.seen.size)
    }
    @Test fun skipsOneVersion(): Unit = Page().use { g ->
        val p = Phone(); val u = Updates(p, g.base); u.look(); assertEquals(1, p.told.size); u.look(); assertEquals(1, p.told.size); u.set(mapOf("skip" to true)); assertEquals(false, u.state()["show"]); assertEquals(true, u.state().o("offer")!!["skipped"])
        g.version = "9.1"; g.code = 6; g.app = app(code = 6, version = "9.1"); p.time += 25 * 3600_000; u.look(); assertEquals(true, u.state()["show"]); assertEquals(2, p.told.size)
    }
    @Test fun neverOlderOrTheSame() { for (c in listOf(3, 4)) Page(app(code = c), c).use { g -> val u = Updates(Phone(), g.base); assertNull(u.check(true)["offer"]); bad("no newer") { u.download(quiet) } } }
    @Test fun notForAnOlderAndroid(): Unit = Page().use { g -> g.android = 30; assertNull(Updates(Phone(28), g.base).check(true)["offer"]); assertNotNull(Updates(Phone(30), g.base).check(true)["offer"]) }

    /** Each of these is thrown away, and nothing reaches the installer. */
    @Test fun refusesWhatIsNotRight() {
        fun no(part: String, app: ByteArray = app(), change: (Page) -> Unit = {}): Unit = Page(app).use { g -> change(g); val p = Phone(); val u = Updates(p, g.base); u.check(true); bad(part) { u.download(quiet) }; assertFalse(p.file.exists()); assertFailsWith<Updates.Problem> { u.ready() } }
        no("isn't signed with this app's key", app(key = "key-2")); no("isn't signed", app(key = "")); no("another app", app(name = "app.other")); no("isn't a newer", app(code = 3)); no("isn't a newer", app(code = 9)); no("can't read the file", "nonsense".padEnd(40_000).toByteArray())
        no("isn't the one that was published") { it.sha = "0".repeat(64) }; no("isn't the one that was published") { g -> g.served = g.app.clone().also { it[30_000] = 0 } }; no("larger than it should") { it.extra = ByteArray(10) }; no("not complete") { g -> g.served = g.app.copyOf(20_000) }; no("") { it.cut = true }
        no("points somewhere else") { it.elsewhere = "http://example.com/a.apk" }; no("points somewhere else") { it.elsewhere = "ftp://127.0.0.1/a.apk" }
    }
    @Test fun aFileChangedAfterwardsIsRefused(): Unit = Page().use { g -> val p = Phone(); val u = Updates(p, g.base); u.check(true); u.download(quiet); p.file.writeBytes(app(key = "key-2")); bad("isn't the one") { u.ready() }; assertFalse(p.file.exists()) }
    @Test fun oddAnswers(): Unit = Page().use { g ->
        val p = Phone(); val u = Updates(p, g.base)
        for (t in listOf("<html>", "[]", "{}", """{"version":"../../x","code":9,"size":40000,"sha256":"${"a".repeat(64)}"}""", """{"version":"9.0","code":9,"size":999999999,"sha256":"${"a".repeat(64)}"}""", """{"version":"9.0","code":"9","size":40000,"sha256":"zz"}""")) { g.info = t; bad("doesn't understand") { u.check(true) }; p.time += 25 * 3600_000; assertEquals(false, u.check(false)["show"]) }
        g.info = "x".repeat(70_000); bad("larger") { u.check(true) }; g.info = null; g.status = 404; bad("No update was found") { u.check(true) }; g.status = 503; bad("didn't answer") { u.check(true) }; assertNull(u.state()["offer"])
    }
    @Test fun noInternet() { val p = Phone(); val u = Updates(p, "http://127.0.0.1:1"); bad("couldn't reach") { u.check(true) }; p.time += 25 * 3600_000; assertEquals(false, u.check(false)["show"]) }
    @Test fun throughTheEngine(): Unit = Page().use { g ->
        val p = Phone(); val e = Engine(p, updateBase = g.base); fun o(m: String, vararg a: Pair<String, Any?>) = e.call(m, mapOf(*a)) as Map<*, *>
        assertEquals(true, o("update.check")["show"]); o("update.start"); val t = System.nanoTime(); while (o("job.get", "name" to "update")["running"] == true && System.nanoTime() - t < 5e9) Thread.sleep(20); assertNull(o("job.get", "name" to "update")["error"]); assertEquals(p.file, e.updateReady())
        assertFalse("update\"" in Json.str(o("backup.make"))); assertEquals(false, o("update.set", "on" to false)["show"]); assertEquals("UPDATE", assertFailsWith<Engine.Problem> { p.me = ME.copy(code = 5); e.updateReady() }.code)
        val d = Engine(DemoPlatform { "" }, true, updateBase = g.base); val n = g.seen.size; d.call("update.check", mapOf("asked" to true)); assertEquals(n, g.seen.size)
    }
    @Test fun thePublishedAddressIsEncrypted() { assertTrue(UPDATES.startsWith("https://github.com/")) }
}
