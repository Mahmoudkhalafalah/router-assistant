package ra.net

import ra.Json
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

class Resp(val code: Int, val bytes: ByteArray, val headers: Map<String, List<String>>, val url: String) {
    val text: String by lazy { String(bytes, Charsets.UTF_8) }
    fun header(name: String): String? = headers.entries.firstOrNull { it.key.equals(name, true) }?.value?.firstOrNull()
}

/**
 * One conversation with one router. It keeps cookies, and it refuses to talk to any other host, so a
 * redirect or a wrong link can never carry the router password somewhere else.
 *
 * [open] lets Android bind the connection to the Wi-Fi network, even while mobile data is on.
 */
class Http(val base: String, private val open: (URL) -> HttpURLConnection = { it.openConnection() as HttpURLConnection }, var timeoutMs: Int = 8000) {
    val host: String = URL(base).host
    val secure = base.startsWith("https")
    val cookies = LinkedHashMap<String, String>()
    /** Method, path, status and shape of each answer, never what is in it: used by the router check report. */
    val log = ArrayList<String>()

    fun get(path: String, headers: Map<String, String> = emptyMap(), follow: Boolean = true) = send("GET", path, null, null, headers, follow)
    fun post(path: String, body: String, type: String = "application/x-www-form-urlencoded; charset=UTF-8", headers: Map<String, String> = emptyMap(), follow: Boolean = false) =
        send("POST", path, body.toByteArray(Charsets.UTF_8), type, headers, follow)

    fun send(method: String, path: String, body: ByteArray?, type: String?, headers: Map<String, String>, follow: Boolean, hops: Int = 0): Resp {
        val url = if (path.startsWith("http://") || path.startsWith("https://")) URL(path) else URL(URL(base.trimEnd('/') + "/"), path)
        if (!url.host.equals(host, true)) throw IOException("The router pointed to another address, so the app stopped")
        val c = open(url)
        if (c is HttpsURLConnection) { c.sslSocketFactory = selfSigned.socketFactory; c.hostnameVerifier = HostnameVerifier { h, _ -> h.equals(host, true) } }
        try {
            c.requestMethod = method
            c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs
            c.instanceFollowRedirects = false; c.useCaches = false
            c.setRequestProperty("User-Agent", "Mozilla/5.0 (Linux; Android) RouterAssistant")
            c.setRequestProperty("Accept", "*/*")
            c.setRequestProperty("Connection", "close") // many small routers mishandle connections that stay open
            if (cookies.isNotEmpty() && headers.keys.none { it.equals("Cookie", true) }) c.setRequestProperty("Cookie", cookies.entries.joinToString("; ") { it.key + "=" + it.value })
            if (type != null) c.setRequestProperty("Content-Type", type)
            for ((k, v) in headers) c.setRequestProperty(k, v)
            if (body != null) { c.doOutput = true; c.setFixedLengthStreamingMode(body.size); c.outputStream.use { it.write(body) } }
            val code = c.responseCode
            val h = LinkedHashMap<String, List<String>>()
            for ((k, v) in c.headerFields) if (k != null) h[k] = v
            h.entries.filter { it.key.equals("Set-Cookie", true) }.flatMap { it.value }.forEach(::cookie)
            val stream = try { if (code >= 400) c.errorStream else c.inputStream } catch (e: IOException) { c.errorStream }
            val bytes = stream?.use { readLimited(it) } ?: ByteArray(0)
            if (log.size < 400) log += "$method ${url.path.replace(Regex(";stok=[^/]*"), ";stok=***")}${tagOf(url.query)} $code ${bytes.size}B ${shape(bytes)}".trim()
            val loc = h.entries.firstOrNull { it.key.equals("Location", true) }?.value?.firstOrNull()
            if (follow && code in 300..399 && loc != null && hops < 4) return send("GET", URL(url, loc).toString(), null, null, headers, true, hops + 1)
            return Resp(code, bytes, h, url.toString())
        } finally { c.disconnect() }
    }

    /** What kind of answer it is. Of JSON only the names of the fields, and none that could be an address or a number of a device. */
    private fun shape(b: ByteArray): String {
        val t = String(b, 0, minOf(b.size, 200_000), Charsets.UTF_8).trim()
        if (t.isEmpty()) return ""
        val j = t.indexOf('{').takeIf { it in 0..60 && !t.startsWith("<") }?.let { try { Json.obj(t.substring(it)) } catch (e: Exception) { null } }
        if (j != null) return j.keys.filter { Regex("[A-Za-z_][A-Za-z0-9_]{0,30}").matches(it) && !Regex("[0-9A-Fa-f]{8,}").containsMatchIn(it) }.let { k -> "{" + k.take(8).joinToString(" ") + (if (j.size > 8) " …" else "") + "}" }
        return when { t.startsWith("[") -> "list"; t.startsWith("<?xml") -> "xml"; Regex("^(<!--.*?-->\\s*)?<(!doctype|html)", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).containsMatchIn(t) -> "page"; t.startsWith("<") -> "markup"; else -> "text" }
    }

    private fun readLimited(s: java.io.InputStream): ByteArray {
        val out = ByteArrayOutputStream(); val buf = ByteArray(16384)
        try { while (out.size() < 6_000_000) { val n = s.read(buf); if (n < 0) break; out.write(buf, 0, n) } } catch (e: IOException) { if (out.size() == 0) throw e } // some routers cut the last byte
        return out.toByteArray()
    }

    private fun tagOf(q: String?): String = Regex("(?:^|&)(_tag|form|nextpage|ajaxmethod)=([A-Za-z0-9_./-]+)").find(q ?: "")?.let { "?${it.groupValues[1]}=${it.groupValues[2]}" } ?: ""

    private fun cookie(raw: String) {
        val parts = raw.split(";"); val i = parts[0].indexOf('='); if (i <= 0) return
        val k = parts[0].substring(0, i).trim(); val v = parts[0].substring(i + 1).trim()
        if (v.isEmpty() || parts.drop(1).any { Regex("^\\s*max-age\\s*=\\s*(0|-\\d+)\\s*$", RegexOption.IGNORE_CASE).matches(it) }) cookies.remove(k) else cookies[k] = v
    }

    companion object {
        /** Home routers have self-signed certificates, so the app can only check that it talks to the chosen address. */
        private val selfSigned: SSLContext by lazy {
            SSLContext.getInstance("TLS").apply {
                init(null, arrayOf(object : X509TrustManager {
                    override fun checkClientTrusted(c: Array<X509Certificate>?, a: String?) {}
                    override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}
                    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
                }), SecureRandom())
            }
        }
        fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")
        fun form(vararg f: Pair<String, String>): String = form(f.toList())
        fun form(f: List<Pair<String, String>>): String = f.joinToString("&") { enc(it.first) + "=" + enc(it.second) }
    }
}
