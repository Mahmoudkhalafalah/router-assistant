package ra

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.net.InetSocketAddress
import java.net.URLDecoder

/** A small web server on this machine that behaves like a router. Handlers return the reply. */
class SimReply(val body: String, val code: Int = 200, val type: String = "text/html", val headers: List<Pair<String, String>> = emptyList())
class SimRequest(val method: String, val path: String, val query: Map<String, String>, val body: String, val x: HttpExchange) {
    val form: Map<String, String> by lazy { decode(body) }
    fun header(n: String): String? = x.requestHeaders.getFirst(n)
    val cookies: Map<String, String> get() = (header("Cookie") ?: "").split(";").mapNotNull { val i = it.indexOf('='); if (i < 0) null else it.substring(0, i).trim() to it.substring(i + 1).trim() }.toMap()
    companion object {
        fun decode(q: String): Map<String, String> = q.split("&").filter { it.isNotEmpty() }.associate { val i = it.indexOf('='); if (i < 0) dec(it) to "" else dec(it.substring(0, i)) to dec(it.substring(i + 1)) }
        private fun dec(s: String) = URLDecoder.decode(s, "UTF-8")
    }
}

abstract class Sim(port: Int = 0) : AutoCloseable {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", port), 0)
    val base: String get() = "http://127.0.0.1:${server.address.port}"
    /** Every request, for tests that count sign-ins or check that nothing was written. */
    val seen = java.util.Collections.synchronizedList(ArrayList<String>())
    /** The same router over HTTPS, with a certificate that nobody vouches for, as home routers have. */
    val secure: HttpsServer by lazy {
        val dir = java.nio.file.Files.createTempDirectory("sim").toFile(); val f = java.io.File(dir, "k.p12")
        val made = ProcessBuilder(System.getProperty("java.home") + "/bin/keytool", "-genkeypair", "-alias", "s", "-keyalg", "RSA", "-dname", "CN=router", "-storetype", "PKCS12", "-keystore", f.path, "-storepass", "simulator").redirectErrorStream(true).start().let { it.inputStream.readBytes(); it.waitFor() }
        check(made == 0)
        val c = "simulator".toCharArray(); val ks = java.security.KeyStore.getInstance("PKCS12").apply { f.inputStream().use { load(it, c) } }; dir.deleteRecursively()
        val tls = javax.net.ssl.SSLContext.getInstance("TLS").apply { init(javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, c) }.keyManagers, null, null) }
        HttpsServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { httpsConfigurator = HttpsConfigurator(tls); createContext("/", ::serve); executor = server.executor; start() }
    }
    /** Opens http://localhost and https://localhost as this router. Its plain page only sends on to HTTPS. */
    fun viaHttps(u: java.net.URL): java.net.HttpURLConnection = java.net.URL(u.protocol, u.host, if (u.protocol == "https") secure.address.port else server.address.port, u.file).openConnection().also { if (u.protocol == "http") it.setRequestProperty("X-Sim-Plain", "1") } as java.net.HttpURLConnection
    init {
        server.createContext("/", ::serve)
        server.executor = java.util.concurrent.Executors.newCachedThreadPool { t -> Thread(t).apply { isDaemon = true } }
        server.start()
    }
    private fun serve(x: HttpExchange) {
        val body = x.requestBody.readBytes().toString(Charsets.UTF_8)
        val r = SimRequest(x.requestMethod, x.requestURI.path, SimRequest.decode(x.requestURI.rawQuery ?: ""), body, x)
        seen += "${r.method} ${x.requestURI}"
        val reply = if (r.header("X-Sim-Plain") != null) SimReply("", 302, headers = listOf("Location" to "https://localhost/")) else try { synchronized(this) { handle(r) } } catch (e: Throwable) { e.printStackTrace(); SimReply("simulator failed: $e", 500) }
        val b = reply.body.toByteArray()
        x.responseHeaders.add("Content-Type", reply.type)
        reply.headers.forEach { x.responseHeaders.add(it.first, it.second) }
        x.responseHeaders.set("Connection", "close") // otherwise this server now and then drops the next POST
        x.sendResponseHeaders(reply.code, if (b.isEmpty()) -1 else b.size.toLong())
        if (b.isNotEmpty()) x.responseBody.write(b)
        x.close()
    }
    abstract fun handle(r: SimRequest): SimReply
    override fun close() = server.stop(0)
}
