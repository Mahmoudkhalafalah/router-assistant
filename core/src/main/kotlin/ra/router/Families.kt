package ra.router

import ra.net.Http
import java.io.IOException

object Families {
    val all: List<Family> = listOf(ZteNewFamily, ZteVueFamily, ZteOldFamily, HuaweiHomeFamily, HuaweiMobileFamily, TpLinkArcherFamily, TpLinkGdprFamily, OpenWrtFamily, MikroTikFamily, XiaomiFamily, FiberHomeFamily)
    fun byId(id: String?): Family? = all.firstOrNull { it.id == id }

    class Found(val base: String, val reachable: Boolean, val family: Family?, val match: Match?, val others: List<Pair<Family, Match>>, val clues: List<String>, val log: List<String>, val error: String? = null)

    /** Looks at the router's open pages only: no sign-in and no change. */
    fun find(host: String, open: (java.net.URL) -> java.net.HttpURLConnection): Found {
        var last: String? = null
        val clues = ArrayList<String>()
        for (base in listOf("http://$host", "https://$host")) {
            val http = Http(base, open, 4000)
            val home = try { http.get("/") } catch (e: IOException) { last = "no answer over " + base.substringBefore(":"); continue }
            // Some routers send every visitor to HTTPS.
            val real = if (home.url.startsWith("https://") && base.startsWith("http://")) "https://$host" else base
            val h = if (real == base) http else Http(real, open, 4000).also { try { it.get("/") } catch (e: IOException) { } }
            home.header("Server")?.let { clues += "server: ${it.take(60)}" }
            Regex("<title>([^<]{1,80})", RegexOption.IGNORE_CASE).find(home.text)?.let { clues += "title: ${it.groupValues[1].trim()}" }
            Regex("(?:src|href)=[\"']([^\"'?]{3,80}\\.(?:js|css))", RegexOption.IGNORE_CASE).findAll(home.text).take(12).forEach { clues += "file: ${it.groupValues[1]}" }
            Regex("<input[^>]+(?:id|name)=[\"']([A-Za-z0-9_.-]{1,40})", RegexOption.IGNORE_CASE).findAll(home.text).take(15).forEach { clues += "field: ${it.groupValues[1]}" }
            val hits = all.mapNotNull { f -> try { f.detect(h)?.let { f to it } } catch (e: Exception) { null } }.sortedByDescending { it.second.confidence }
            return Found(real, true, hits.firstOrNull()?.first, hits.firstOrNull()?.second, hits.drop(1), clues.distinct(), h.log.toList())
        }
        return Found("http://$host", false, null, null, emptyList(), clues, emptyList(), last)
    }
}
