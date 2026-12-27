package ra

import com.sun.net.httpserver.HttpServer
import ra.router.*
import ra.sim.*
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.Executors

/** Serves the screens on a desktop, with the demo and with a simulated router behind them: `./gradlew :core:dev`. For trying things out, never part of the app. */
object DevServer {
    @JvmStatic fun main(a: Array<String>) {
        val port = a.getOrNull(0)?.toInt() ?: 8123; val web = File(a.getOrNull(1) ?: "app/src/main/assets/web"); val vendors = File(web.parentFile, "vendors.txt").readText()
        val sim: Sim = when (a.getOrNull(2)) { "realtek" -> RealtekDslSim(); "unknown" -> UnknownSim(); "huaweifiber" -> HuaweiFiberSim(); "huawei" -> HuaweiHomeSim(); "vue" -> ZteVueSim(); "archer" -> TpLinkArcherSim(); "openwrt" -> OpenWrtSim(); "mobile" -> HuaweiMobileSim(); "gdpr" -> TpLinkGdprSim(GdprSimKind.values().first()); "mikrotik" -> MikroTikSim(); "xiaomi" -> XiaomiSim(); "zteold" -> ZteOldSim(); "fiberhome" -> FiberHomeSim(); "fiberadmin" -> FiberHomeSim(account = 2); else -> ZteNewSim() }
        val p = FakePhone(sim.base.removePrefix("http://")).apply { time = System.currentTimeMillis() }; val phone = object : FakePhone(p.gateway) { override fun now() = System.currentTimeMillis(); override fun vendors() = vendors; override fun installed() = UpdatesTest.ME; override fun inspect(f: File) = UpdatesTest.read(f); override fun updateFile() = File(System.getProperty("java.io.tmpdir"), "router-assistant-dev-update.apk") }
        val real = Engine(phone, find = { h -> Families.find(h, phone::open) }, updateBase = System.getProperty("updates") ?: "http://127.0.0.1:1", gate = (sim as? UnknownSim)?.gate(phone::open)); val demo = Engine(DemoPlatform { vendors }, true)
        val s = HttpServer.create(InetSocketAddress("127.0.0.1", port), 0); s.executor = Executors.newCachedThreadPool()
        s.createContext("/") { x ->
            val path = x.requestURI.path; var type = "application/json"
            val out = if (path.startsWith("/api/")) (if (x.requestURI.query == "demo=1") demo else real).json(path.removePrefix("/api/"), x.requestBody.readBytes().toString(Charsets.UTF_8)).toByteArray()
            else { val f = File(web, if (path == "/") "index.html" else path.substring(1)); type = when (f.extension) { "html" -> "text/html"; "css" -> "text/css"; "js" -> "text/javascript"; else -> "font/woff2" }; if (f.isFile && f.canonicalPath.startsWith(web.canonicalPath)) f.readBytes() else ByteArray(0) }
            x.responseHeaders.add("Content-Type", type); x.responseHeaders.add("Connection", "close"); x.sendResponseHeaders(if (out.isEmpty()) 404 else 200, if (out.isEmpty()) -1 else out.size.toLong()); if (out.isNotEmpty()) x.responseBody.write(out); x.close()
        }
        s.start(); println("http://127.0.0.1:$port router ${sim.base}")
    }
}
