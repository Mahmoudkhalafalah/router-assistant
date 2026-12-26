package ra

import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

object Channels {
    fun band(freq: Int?): String? = when { freq == null -> null; freq in 2400..2500 -> "2.4"; freq in 4900..5900 -> "5"; freq in 5925..7125 -> "6"; else -> null }
    fun of(freq: Int): Int = when { freq == 2484 -> 14; freq in 2412..2472 -> (freq - 2407) / 5; freq in 4900..5900 -> (freq - 5000) / 5; freq in 5925..7125 -> (freq - 5950) / 5; else -> 0 }
    fun freq(band: String, ch: Int): Int = when (band) { "2.4" -> if (ch == 14) 2484 else 2407 + ch * 5; "5" -> 5000 + ch * 5; else -> 5950 + ch * 5 }
    fun dfs(ch: Int) = ch in 52..144

    /** The part of the band that a network fills, in MHz. */
    fun span(s: Seen): IntRange { val c = if (s.center > 0) s.center else s.freq; return c - s.width / 2..c + s.width / 2 }
    /** The block that a router on this 5 GHz channel fills at this width. */
    fun block(band: String, ch: Int, width: Int): IntRange {
        val f = freq(band, ch)
        if (band == "2.4" || width <= 20) return f - 10..f + 10
        val first = if (band == "5") (if (ch >= 149) 149 else 36) else 1
        val n = width / 20; val i = (ch - first) / 4 / n * n
        val low = freq(band, first + i * 4) - 10
        return low..low + width
    }

    /** 0 for a network that is too faint to matter, 1 for a strong one. */
    fun weight(rssi: Int): Double = min(1.0, max(0.0, (rssi + 92) / 42.0))

    data class Load(val channel: Int, val score: Double, val networks: Int, val strongest: Int?, val dfs: Boolean)

    /** How much other networks disturb each channel. Own networks are left out: they move together with the router. */
    fun loads(band: String, seen: List<Seen>, own: (Seen) -> Boolean, width: Int = 20, offered: List<Int> = emptyList()): List<Load> {
        val list = offered.ifEmpty { if (band == "2.4") listOf(1, 6, 11) else if (band == "5") listOf(36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 149, 153, 157, 161) else (1..93 step 16).toList() }
        val others = seen.filter { band(it.freq) == band && !own(it) }
        return list.map { ch ->
            val b = block(band, ch, width)
            val hit = others.mapNotNull { s -> val r = span(s); val o = min(b.last, r.last) - max(b.first, r.first); if (o > 0) s to o.toDouble() / (b.last - b.first) else null }
            Load(ch, hit.sumOf { (s, part) -> weight(s.rssi) * min(1.0, part) * (if (band == "2.4" && abs(of(s.freq) - ch) in 1..3) 1.3 else 1.0) }, hit.size, hit.maxOfOrNull { it.first.rssi }, band == "5" && dfs(ch))
        }
    }

    data class Pick(val band: String, val current: Int, val best: Int?, val loads: List<Load>, val clear: Boolean, val why: String)

    /** Suggests a move only when the difference is clear, because a channel changes from hour to hour. */
    fun pick(band: String, current: Int, seen: List<Seen>, own: (Seen) -> Boolean, width: Int = 20, offered: List<Int> = emptyList()): Pick {
        val candidates = if (band == "2.4") offered.filter { it in setOf(1, 6, 11) } else offered
        val all = loads(band, seen, own, width, candidates)
        val now = loads(band, seen, own, width, listOf(current)).first()
        // A channel that radar also uses can go silent for a minute, so an ordinary one wins unless it is clearly busier.
        val best = all.minByOrNull { it.score + if (it.dfs) 0.4 else 0.0 }!!
        val clear = best.channel != current && now.score - best.score > 0.5 && best.score < now.score * 0.6
        val odd = band == "2.4" && current !in setOf(1, 6, 11) && now.networks > 0
        val move = clear || odd && best.score <= now.score
        val why = when {
            move && odd && !clear -> "Channel $current overlaps two of the three clean channels, so it hears more neighbours than it needs to."
            move -> "Channel $current shares the air with ${count(now.networks)}. Channel ${best.channel} has ${if (best.networks == 0) "none" else "less traffic nearby"}."
            now.networks == 0 -> "No other network was heard on channel $current."
            else -> "Channel $current is about as good as the others here."
        }
        return Pick(band, current, if (move) best.channel else null, (all + now).distinctBy { it.channel }.sortedBy { it.channel }, move, why)
    }
    private fun count(n: Int) = if (n == 1) "1 other network" else "$n other networks"
}
