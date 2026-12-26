package ra

import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/** Moves data to and from Cloudflare's public speed test service. It stops at the data limit or after a few seconds. */
class Speed(private val p: Platform, private val base: String = "https://speed.cloudflare.com") {
    class Result(val downMbps: Double?, val upMbps: Double?, val idle: List<Double?>, val loaded: List<Double?>, val usedBytes: Long, val error: String?)

    fun run(maxDown: Long, maxUp: Long, seconds: Int = 8, gateway: String?, say: (String, Double?) -> Unit): Result {
        val target = "1.1.1.1"
        say("Measuring the response time", null)
        val idle = p.ping(target, 8)
        var error: String? = null; var loaded: List<Double?> = emptyList(); var used = 0L
        fun flow(up: Boolean, max: Long): Double? {
            val moved = AtomicLong(); val stop = AtomicBoolean(); val start = System.nanoTime(); val streams = 4
            val marks = java.util.concurrent.ConcurrentLinkedQueue<Pair<Long, Long>>(); val chunk = max / streams
            val ts = (1..streams).map {
                thread(isDaemon = true) {
                    try {
                        val c = p.open(URL(if (up) "$base/__up" else "$base/__down?bytes=$chunk")); c.connectTimeout = 6000; c.readTimeout = 6000; c.useCaches = false
                        c.setRequestProperty("User-Agent", "Mozilla/5.0")
                        val b = ByteArray(32768)
                        if (up) {
                            c.requestMethod = "POST"; c.doOutput = true; c.setChunkedStreamingMode(32768); c.setRequestProperty("Content-Type", "application/octet-stream")
                            c.outputStream.use { o -> var left = chunk; while (left > 0 && !stop.get()) { val n = minOf(left, b.size.toLong()).toInt(); o.write(b, 0, n); left -= n; moved.addAndGet(n.toLong()) } }
                            c.responseCode
                        } else { if (c.responseCode != 200) throw java.io.IOException("answer ${c.responseCode}"); c.inputStream.use { i -> while (!stop.get()) { val n = i.read(b); if (n < 0) break; moved.addAndGet(n.toLong()) } } }
                        c.disconnect()
                    } catch (e: Exception) { if (!stop.get()) error = "The speed test service didn't answer" }
                }
            }
            val ping = if (!up) thread(isDaemon = true) { Thread.sleep(700); loaded = p.ping(target, 8) } else null
            while (ts.any { it.isAlive } && System.nanoTime() - start < seconds * 1_000_000_000L) {
                Thread.sleep(150); val t = System.nanoTime(); marks += t to moved.get()
                say(if (up) "Measuring upload" else "Measuring download", rate(marks.toList()))
            }
            val end = System.nanoTime(); stop.set(true); ts.forEach { it.join(1500) }; ping?.join(4000)
            used += moved.get()
            if (moved.get() < 50_000) return null
            marks += end to moved.get()
            return rate(marks.toList()) ?: (moved.get() * 8.0 / ((end - start) / 1e9) / 1e6)
        }
        val d = flow(false, maxDown)
        val u = if (d == null) null else flow(true, maxUp)
        return Result(d, u, idle, loaded, used, if (d == null) error ?: "The speed test service didn't answer" else null)
    }

    /** The first moments are slow by nature, so the first third is left out. */
    private fun rate(m: List<Pair<Long, Long>>): Double? { if (m.size < 4) return null; val a = m[m.size / 3]; val b = m.last(); val s = (b.first - a.first) / 1e9; return if (s < 0.2) null else (b.second - a.second) * 8 / s / 1e6 }
}
