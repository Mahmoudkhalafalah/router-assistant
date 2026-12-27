package ra

import java.io.File
import java.io.IOException
import java.net.URL
import java.security.MessageDigest

/** Where new versions are published. The only place to change when that moves. */
const val UPDATES = "https://github.com/Mahmoudkhalafalah/router-assistant/releases"

/** What Android says about an app file, or about this app as it is installed. */
data class AppFile(val name: String, val code: Long, val version: String, val signers: Set<String>)

/**
 * Looks for a newer version, fetches it and checks it. Android's own installer does the rest, and asks the person.
 * A file is handed over only when its size and checksum are the published ones, it is this app, it is newer than the installed one,
 * and it is signed with the same key as the installed one.
 */
class Updates(private val p: Platform, private val base: String = UPDATES) {
    class Problem(message: String) : Exception(message)
    private data class Offer(val version: String, val code: Long, val file: String, val size: Long, val sha: String, val android: Int, val notes: String)

    private fun saved(): Obj = p.read(KEY)?.let { try { Json.obj(it) } catch (e: JsonException) { null } } ?: emptyMap()
    @Synchronized private fun save(vararg v: Pair<String, Any?>) = p.write(KEY, Json.str(LinkedHashMap(saved()).apply { putAll(v) }))

    /** Everything here comes from the internet, so each part has to look right. */
    private fun offer(o: Obj?): Offer? {
        val version = o?.s("version") ?: return null; val sha = o.s("sha256")?.lowercase() ?: return null; val size = o.l("size") ?: return null; val code = o.l("code") ?: return null
        if (!Regex("\\d{1,4}(\\.\\d{1,4}){1,3}").matches(version) || !Regex("[0-9a-f]{64}").matches(sha) || size !in 10_000..MAX || code !in 1..Int.MAX_VALUE.toLong()) return null
        return Offer(version, code, "router-assistant-$version.apk", size, sha, (o.l("android") ?: 0).toInt(), (o.s("notes") ?: "").take(4000))
    }
    private fun newer(): Offer? = offer(saved().o("offer"))?.takeIf { o -> p.installed()?.let { o.code > it.code } == true && o.android <= p.android }

    fun state(): Obj {
        val s = saved(); val o = newer(); val skipped = o != null && s.l("skip") == o.code
        return mapOf("on" to (s.b("on") != false), "checked" to s.l("checked"), "offer" to o?.let { mapOf("version" to it.version, "size" to it.size, "notes" to it.notes, "skipped" to skipped) }, "show" to (o != null && !skipped && s.b("on") != false))
    }
    fun set(a: Obj) { a.b("on")?.let { save("on" to it) }; a.b("skip")?.let { save("skip" to if (it) newer()?.code else null) } }

    /** Asks at most once a day by itself, and at once when the person asks. */
    fun check(asked: Boolean): Obj {
        val s = saved(); val now = p.now()
        if (!asked && (s.b("on") == false || now - (s.l("tried") ?: 0) in 0 until DAY)) return state()
        save("tried" to now)
        val text = try { String(fetch("$base/latest/download/update.json", 64_000, null) {}, Charsets.UTF_8) } catch (e: Problem) { if (asked) throw e else return state() }
        val o = try { Json.obj(text) } catch (e: JsonException) { null }
        if (offer(o) == null) { if (asked) throw Problem("The update page gave an answer that the app doesn't understand."); return state() }
        save("offer" to o, "checked" to now); return state()
    }
    /** For the background watch: a message once for each new version. */
    fun look() { check(false); val o = newer() ?: return; if (state().b("show") == true && saved().l("told") != o.code) { save("told" to o.code); p.notify("update", "Router Assistant ${o.version} is ready", "Open the app to see what's new and install it.") } }

    fun download(say: (String, Double?) -> Unit): Obj {
        val o = newer() ?: throw Problem("There is no newer version."); val f = p.updateFile() ?: throw Problem("This phone can't keep the file.")
        if (fault(f, o) != null) {
            f.delete(); say("Downloading", 0.0)
            try { f.outputStream().use { out -> fetch("$base/download/v${o.version}/${o.file}", o.size, out) { say("Downloading", it.toDouble() / o.size) } } } catch (e: Exception) { f.delete(); throw e }
            say("Checking the file", null)
            fault(f, o)?.let { f.delete(); throw Problem(it) }
        }
        return mapOf("ready" to true, "version" to o.version)
    }
    /** The file to install, checked once more. */
    fun ready(): File { val o = newer() ?: throw Problem("There is no newer version."); val f = p.updateFile(); if (f == null || !f.isFile) throw Problem("Download it first."); fault(f, o)?.let { f.delete(); throw Problem(it) }; return f }
    /** After an update the old file is only in the way. */
    fun tidy() { if (newer() == null) p.updateFile()?.delete() }

    private fun fault(f: File, o: Offer): String? {
        if (!f.isFile || f.length() != o.size) return "The download is not complete. Try again."
        val d = MessageDigest.getInstance("SHA-256"); f.inputStream().use { i -> val b = ByteArray(65536); while (true) { val n = i.read(b); if (n < 0) break; d.update(b, 0, n) } }
        if (d.digest().joinToString("") { "%02x".format(it) } != o.sha) return "The file isn't the one that was published, so the app didn't install it."
        val me = p.installed() ?: return "The app can't read its own version."; val it = p.inspect(f) ?: return "Android can't read the file, so the app didn't install it."
        return when {
            it.name != me.name -> "The file is another app, so the app didn't install it."
            it.signers.isEmpty() || it.signers != me.signers -> "The file isn't signed with this app's key, so the app didn't install it."
            it.code != o.code || it.code <= me.code -> "The file isn't a newer version, so the app didn't install it."
            else -> null
        }
    }

    /** Follows a move only to an encrypted address of the same service. With [out], the answer goes there and nothing is returned. */
    private fun fetch(from: String, max: Long, out: java.io.OutputStream?, step: (Long) -> Unit): ByteArray {
        var u = URL(from); val home = u.host; val plain = u.protocol
        try {
            repeat(6) {
                val c = p.open(u); c.connectTimeout = 10_000; c.readTimeout = 20_000; c.useCaches = false; c.instanceFollowRedirects = false; c.setRequestProperty("User-Agent", "RouterAssistant")
                try {
                    val code = c.responseCode
                    if (code in 300..399) {
                        val to = URL(u, c.getHeaderField("Location") ?: throw IOException("no address")); if (to.protocol != plain || !(to.host == home || to.host.endsWith(".githubusercontent.com"))) throw Problem("The update page points somewhere else, so the app stopped.")
                        u = to; return@repeat
                    }
                    if (code == 404) throw Problem("No update was found on the update page."); if (code != 200) throw Problem("The update page didn't answer. Try again later.")
                    val keep = java.io.ByteArrayOutputStream(); var n = 0L
                    c.inputStream.use { i -> val b = ByteArray(32768); while (true) { val r = i.read(b); if (r < 0) break; n += r; if (n > max) throw Problem("The file is larger than it should be, so the app stopped."); (out ?: keep).write(b, 0, r); step(n) } }
                    return keep.toByteArray()
                } finally { c.disconnect() }
            }
            throw Problem("The update page didn't answer. Try again later.")
        } catch (e: IOException) { throw Problem("The app couldn't reach the update page. Check that your Wi-Fi has internet.") }
    }

    companion object { const val KEY = "update"; private const val DAY = 24 * 3600_000L; private const val MAX = 60_000_000L }
}
