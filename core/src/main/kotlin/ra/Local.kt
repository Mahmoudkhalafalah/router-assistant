package ra

import ra.net.Igd
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** What the phone can find by itself: addresses that answer, with a name where the device gives one. */
class Local(private val p: Platform) {
    fun port(host: String, port: Int, ms: Int = 700): Boolean = try { Socket().use { p.bind(it); it.connect(InetSocketAddress(host, port), ms) }; true } catch (e: java.io.IOException) { false }

    /** A refused connection also shows that something is there. */
    private fun alive(host: String): Boolean {
        for (port in intArrayOf(80, 443, 445, 62078, 8008, 22)) try { Socket().use { p.bind(it); it.connect(InetSocketAddress(host, port), 350) }; return true } catch (e: java.net.ConnectException) { if ("refused" in (e.message ?: "").lowercase()) return true } catch (e: java.io.IOException) { }
        return p.ping(host, 1).any { it != null }
    }

    fun discover(ip: String, prefix: Int, progress: (Int) -> Unit = {}): List<Obj> {
        val base = ip.substringBeforeLast('.')
        val names = ConcurrentHashMap<String, String>()
        p.multicastLock(true)
        try {
            val pool = Executors.newFixedThreadPool(40); val found = ConcurrentHashMap.newKeySet<String>(); val done = java.util.concurrent.atomic.AtomicInteger()
            pool.execute { Igd.search("ssdp:all", 2500, p::bind).distinctBy { it.first }.take(40).forEach { (host, url) -> found += host; upnpName(host, url)?.let { names[host] = it } } }
            for (i in 1..254) pool.execute { val h = "$base.$i"; try { if (h == ip || alive(h)) { found += h; if (names[h] == null) netbios(h)?.let { names.putIfAbsent(h, it) } } } finally { synchronized(done) { progress(done.incrementAndGet() * 100 / 254) } } }
            pool.shutdown(); pool.awaitTermination(40, TimeUnit.SECONDS); pool.shutdownNow()
            return found.filter { it.startsWith("$base.") }.sortedBy { it.substringAfterLast('.').toInt() }.map { mapOf("ip" to it, "name" to names[it], "self" to (it == ip), "partial" to (prefix < 24)) }
        } finally { p.multicastLock(false) }
    }

    private fun upnpName(host: String, url: String): String? = try {
        val u = java.net.URL(url)
        if (u.host != host) null else ra.net.Http("${u.protocol}://${u.host}:${if (u.port > 0) u.port else u.defaultPort}", p::open, 2000).get(u.file).text.let { Regex("<friendlyName>([^<]{1,60})").find(it)?.groupValues?.get(1)?.trim() }
    } catch (e: Exception) { null }

    /** Windows computers and many network disks give their name to anyone who asks. */
    private fun netbios(host: String): String? = try {
        DatagramSocket().use { s ->
            p.bind(s); s.soTimeout = 500
            val q = byteArrayOf(0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32) + "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".toByteArray() + byteArrayOf(0, 0, 33, 0, 1)
            s.send(DatagramPacket(q, q.size, InetAddress.getByName(host), 137))
            val b = ByteArray(1024); val r = DatagramPacket(b, b.size); s.receive(r); parseNetbios(b.copyOf(r.length))
        }
    } catch (e: java.io.IOException) { null }

    companion object {
        fun parseNetbios(b: ByteArray): String? {
            if (b.size < 57) return null
            val n = b[56].toInt() and 255
            for (i in 0 until n) { val o = 57 + i * 18; if (o + 18 > b.size) break; if (b[o + 15].toInt() == 0 && (b[o + 16].toInt() and 0x80) == 0) return String(b, o, 15, Charsets.ISO_8859_1).trim().takeIf { it.isNotEmpty() } }
            return null
        }
        fun magic(mac: String): ByteArray { val m = ra.net.Crypto.unhex(mac.replace(":", "")); return ByteArray(6) { -1 } + (1..16).flatMap { m.toList() }.toByteArray() }
    }

    fun wake(mac: String, broadcast: String) = DatagramSocket().use { s -> p.bind(s); s.broadcast = true; val d = magic(mac); for (port in intArrayOf(9, 7)) repeat(2) { s.send(DatagramPacket(d, d.size, InetAddress.getByName(broadcast), port)) } }
}
