package ra

import java.io.File
import java.io.FileOutputStream
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Measures how quickly a host answers. An app may not send real pings over a chosen network, so it times the start of a connection: a refusal is an answer too. */
class Knock(private val timeoutMs: Int = 1000, private val address: (String) -> InetAddress = { InetAddress.getByName(it) }, private val bind: (Socket) -> Unit) {
    private val doors = ConcurrentHashMap<String, Int>()

    /** Null when nothing came back in time. */
    fun once(host: String, port: Int): Double? = try {
        val a = InetSocketAddress(address(host), port)
        Socket().use { s -> bind(s); val t = System.nanoTime(); try { s.connect(a, timeoutMs) } catch (e: ConnectException) { if (e.message?.contains("refused", true) != true) return null }; (System.nanoTime() - t) / 1e6 }
    } catch (e: Exception) { null }

    /** The first of a few common doors that answers is used for all the tries that follow. */
    private fun door(host: String): Pair<Int, Double>? {
        doors[host]?.let { p -> once(host, p)?.let { return p to it }; doors.remove(host) }
        val ports = if (host == "1.1.1.1" || host == "8.8.8.8") listOf(53, 443) else listOf(80, 443, 53); val q = LinkedBlockingQueue<Pair<Int, Double>>()
        ports.forEach { p -> thread(isDaemon = true) { once(host, p)?.let { q.offer(p to it) } } }
        return q.poll(timeoutMs + 100L, TimeUnit.MILLISECONDS)?.also { doors[host] = it.first }
    }

    fun ping(host: String, count: Int): List<Double?> {
        val d = door(host) ?: return List(count) { null }
        return List(count) { i -> if (i == 0) d.second else { Thread.sleep(60); once(host, d.first) } }
    }
}

/** One small file for each key. A write that is cut off never harms the old content. */
class Files(private val dir: File) {
    private fun f(key: String): File { require(Regex("[A-Za-z0-9_/-]{1,80}").matches(key)) { "Wrong key" }; return File(dir, key.replace("/", "~") + ".json") }
    @Synchronized fun read(key: String): String? = f(key).let { if (it.isFile) it.readText() else null }
    @Synchronized fun write(key: String, text: String?) {
        val to = f(key); if (text == null) { to.delete(); return }
        dir.mkdirs(); val tmp = File(dir, to.name + ".tmp"); FileOutputStream(tmp).use { it.write(text.toByteArray()); it.fd.sync() }
        if (!tmp.renameTo(to)) { to.delete(); if (!tmp.renameTo(to)) throw java.io.IOException("Couldn't save ${to.name}") }
    }
    fun keys(prefix: String): List<String> = dir.list()?.filter { it.endsWith(".json") }?.map { it.removeSuffix(".json").replace("~", "/") }?.filter { it.startsWith(prefix) } ?: emptyList()
}
