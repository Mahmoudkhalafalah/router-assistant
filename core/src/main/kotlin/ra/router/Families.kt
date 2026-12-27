package ra.router

import ra.net.Http
import java.io.IOException

object Families {
    val all: List<Family> = listOf(ZteNewFamily, ZteVueFamily, ZteOldFamily, HuaweiHomeFamily, HuaweiMobileFamily, TpLinkArcherFamily, TpLinkGdprFamily, OpenWrtFamily, MikroTikFamily, XiaomiFamily, FiberHomeFamily)
    fun byId(id: String?): Family? = all.firstOrNull { it.id == id }

    class Found(val base: String, val reachable: Boolean, val family: Family?, val match: Match?, val others: List<Pair<Family, Match>>, val clues: List<String>, val log: List<String>, val error: String? = null, val onePage: Boolean = false)

    /** Looks at the router's open pages only: no sign-in and no change. */
    fun find(host: String, open: (java.net.URL) -> java.net.HttpURLConnection): Found {
        val plain = look("http://$host", host, open, false)
        if (plain.reachable && !plain.onePage) return plain
        // Nothing, or one page for every address, says nothing about the router. Its encrypted address may.
        val safe = look("https://$host", host, open, false)
        if (safe.reachable && !safe.onePage) return safe
        return if (plain.reachable) look("http://$host", host, open, true) else if (safe.reachable) look("https://$host", host, open, true) else safe
    }

    /** [insist] asks every family even when the router gives one page for everything, since some answer only their own services. */
    private fun look(base: String, host: String, open: (java.net.URL) -> java.net.HttpURLConnection, insist: Boolean): Found {
        val http = Http(base, open, 4000); val clues = ArrayList<String>()
        val home = try { http.get("/") } catch (e: IOException) { return Found("http://$host", false, null, null, emptyList(), clues, emptyList(), "no answer over " + base.substringBefore(":")) }
        // Some routers send every visitor to HTTPS.
        val real = if (home.url.startsWith("https://") && base.startsWith("http://")) "https://$host" else base
        if (real != base) clues += "sends to: https"
        val h = if (real == base) http else Http(real, open, 4000).also { try { it.get("/") } catch (e: IOException) { } }
        val one = home.code == 200 && home.bytes.isNotEmpty() && listOf("/nothing-here", "/cgi-bin/nothing-here?x=1").all { try { h.get(it).let { r -> r.code == 200 && r.bytes.contentEquals(home.bytes) } } catch (e: IOException) { false } }
        home.header("Server")?.let { clues += "server: ${it.take(60)}" }
        Regex("<title>([^<]{1,80})", RegexOption.IGNORE_CASE).find(home.text)?.let { clues += "title: ${it.groupValues[1].trim()}" }
        clues += structure(home.text)
        Regex("<input[^>]+(?:id|name)=[\"']([A-Za-z0-9_.-]{1,40})", RegexOption.IGNORE_CASE).findAll(home.text).take(15).forEach { clues += "field: ${it.groupValues[1]}" }
        val hits = if (one && !insist) emptyList() else all.mapNotNull { f -> try { f.detect(h)?.let { f to it } } catch (e: Exception) { null } }.sortedByDescending { it.second.confidence }
        return Found(real, true, hits.firstOrNull()?.first, hits.firstOrNull()?.second, hits.drop(1), clues.distinct(), h.log.toList(), onePage = one)
    }

    private val NAMES = Regex("ajaxmethod|XHR\\.get|get_operator|sessionid|acsRandom|webpack|vue|react|angular|jquery|_tag=|luci|getinfo|FHNCAPIS|FHAPIS|csrf|nginx|polyfill", RegexOption.IGNORE_CASE)
    private fun all(r: String, t: String, n: Int) = Regex(r, RegexOption.IGNORE_CASE).findAll(t).map { it.groupValues[1] }.distinct().take(n)
    /** How a page is built: names of its files, pages, parts and scripts. None of its words. */
    internal fun structure(t: String): List<String> =
        all("(?:src|href)\\s*=\\s*\\\\?[\"']?([^\"'?\\s<>\\\\]{3,80}\\.(?:js|css|mjs))\\b", t, 14).map { "file: $it" }.toList() +
        all("[\"'/=]([\\w./-]{1,60}\\.(?:html?|asp|lua|php|cgi|jsp))\\b", t, 10).map { "page: $it" } +
        all("\\bid\\s*=\\s*[\"']?([A-Za-z][\\w-]{0,30})", t, 8).map { "part: $it" } +
        listOf("scripts: " + Regex("<script[^>]*>(.*?)</script", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).findAll(t).map { if (it.groupValues[1].isBlank()) "file" else "${it.groupValues[1].length} letters" }.take(12).joinToString(", ").ifEmpty { "none" }) +
        NAMES.findAll(t).map { it.value.lowercase() }.distinct().take(12).joinToString(" ").let { if (it.isEmpty()) emptyList() else listOf("speaks of: $it") }

    /** For a router that no family knows: which services the open script files of its home page name. Looks only, like [find]. */
    fun study(base: String, open: (java.net.URL) -> java.net.HttpURLConnection): List<String> {
        val http = Http(base, open, 4000); val out = LinkedHashSet<String>()
        val home = try { http.get("/").text } catch (e: IOException) { return emptyList() }
        val files = structure(home).filter { it.startsWith("file: ") && !it.endsWith(".css") }.map { it.substring(6) }.filter { f -> !f.startsWith("//") && "://" !in f && listOf("jquery", "polyfill", "babel", "bootstrap").none { it in f.lowercase() } }.take(4)
        for ((n, t) in listOf("home" to home) + files.mapNotNull { f -> try { http.get(f, mapOf("Referer" to "$base/")).takeIf { it.code == 200 }?.let { f to it.text } } catch (e: IOException) { null } }) {
            for (s in all("[\"'`]((?:\\.{0,2}/)?(?:cgi-bin|api|cgi|rest|ubus|goform|boaform|ajax|data|webservice)[\\w./-]{0,50})", t, 25)) out += "${n.substringAfterLast('/')}: $s"
            for (s in all("[\"'`]((?:get|set|do)_[a-z0-9_]{3,40})[\"'`]", t, 25)) out += "${n.substringAfterLast('/')}: $s"
        }
        return out.take(60) + http.log
    }
}
