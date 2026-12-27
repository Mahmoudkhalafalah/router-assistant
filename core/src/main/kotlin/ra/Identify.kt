package ra

/**
 * Works out which router this is, without a sign-in and without its label. Every clue is something the router tells anyone on its
 * Wi-Fi. The maker of a chip is not the brand on the box, so the two are kept apart.
 */
object Identify {
    /** [from] is where it was read, in plain words. [weight] is how much it says about the brand. */
    class Clue(val from: String, val text: String, val weight: Int)
    class Guess(val brand: String?, val model: String?, val chip: String?, val sure: String, val clues: List<Clue>)

    private fun r(s: String) = Regex(s, RegexOption.IGNORE_CASE)
    private val BRANDS = listOf(
        "TP-Link" to r("tp-?\\s?link"), "Huawei" to r("huawei|echolife"), "ZTE" to r("\\bzte\\b|zxhn|zxv10|zte ?corp"), "FiberHome" to r("fiber\\s?home"), "D-Link" to r("d-?link\\b"), "Nokia" to r("nokia|alcatel"),
        "Tenda" to r("\\btenda"), "Mercusys" to r("mercusys"), "Totolink" to r("totolink"), "Zyxel" to r("zyxel"), "Netgear" to r("netgear"), "Linksys" to r("linksys"), "ASUS" to r("\\basus"), "MikroTik" to r("mikrotik|routerboard"),
        "Xiaomi" to r("xiaomi|miwifi|redmi"), "Netis" to r("\\bnetis\\b"), "Edimax" to r("edimax"), "Billion" to r("\\bbillion\\b"), "Ubiquiti" to r("ubiquiti|\\bubnt"), "Cisco" to r("\\bcisco"), "Sagemcom" to r("sagem"), "Technicolor" to r("technicolor|thomson"), "OpenWrt" to r("openwrt"), "GL.iNet" to r("gl\\.?-?inet|gl technologies"), "AVM" to r("\\bavm\\b|fritz!?box"), "Google" to r("\\bgoogle"), "Arcadyan" to r("arcadyan"), "Sercomm" to r("sercomm"))
    private val CHIPS = listOf("Realtek" to r("realtek|\\brtl\\d"), "Broadcom" to r("broadcom"), "MediaTek" to r("mediatek|ralink"), "Qualcomm" to r("qualcomm|atheros"), "Lantiq" to r("lantiq|infineon"), "TrendChip" to r("trendchip|econet"), "Intel" to r("\\bintel\\b"), "Marvell" to r("marvell"))
    /** Names that only one brand gives its routers. */
    private val MODELS = listOf(
        "TP-Link" to r("\\b(TD-?W\\d{4}[A-Z]{0,3}|TL-[A-Z]{1,3}\\d{2,5}[A-Z]{0,3}|Archer[ _-]?[A-Z]{1,3}\\d{1,5}[A-Z]{0,2})\\b"), "FiberHome" to r("\\b(HG6\\d{3}[A-Z]?\\d?|AN5506-\\w{2,8})\\b"), "Huawei" to r("\\b((?:HG|EG|DG|DN|HN|HS)8\\d{3}[A-Z]?\\d?(?:-\\d{2})?|HG[56]\\d{2}[a-z]?|WS\\d{4})\\b"),
        "ZTE" to r("\\b(ZXHN[ _-]?[A-Z]\\d{3,4}[A-Z]{0,2}|ZXV10[ _-]?[A-Z]\\d{3}[A-Z]?)\\b"), "D-Link" to r("\\b(DSL-\\d{3,4}[A-Z]{0,3}|DIR-\\d{3,4}[A-Z]{0,3}|DVA-\\w{3,6})\\b"), "Nokia" to r("\\b(G-\\d{3,4}[A-Z]?-[A-Z])\\b"), "Zyxel" to r("\\b(VMG\\d{4}[\\w-]{0,8})\\b"), "Mercusys" to r("\\b(MW\\d{3}R|Halo H\\d{2}\\w?)\\b"), "ASUS" to r("\\b(RT-[A-Z]{1,2}\\d{2,4}\\w{0,3}|DSL-AC\\d{2,3}\\w?)\\b"))
    /** What a chip maker's sample software calls every router. */
    private val PLAIN = setOf("adsl", "adsl2", "vdsl", "dsl", "wireless", "wifi", "wi", "fi", "home", "internet", "residential", "gpon", "xpon", "broadband", "wlan", "lan", "wan", "11n", "11ac", "11ax", "n", "ac", "ap", "cable", "the", "my", "modem", "router", "gateway", "igd", "ont", "onu", "access", "point", "device", "login", "page", "web", "setup", "management", "v1", "v2", "1", "2", "0", "300m", "150m")
    private fun plain(t: String) = t.lowercase().split(Regex("[^a-z0-9]+")).all { it.isEmpty() || it in PLAIN }

    fun brand(t: String): String? = BRANDS.firstOrNull { it.second.containsMatchIn(t) }?.first
    fun chip(t: String): String? = CHIPS.firstOrNull { it.second.containsMatchIn(t) }?.first
    private fun model(t: String): Pair<String, String>? = MODELS.firstNotNullOfOrNull { (b, x) -> x.find(t)?.let { b to it.groupValues[1].replace('_', ' ') } }

    /** What a page says about its router: title, headings, pictures' names and model names. None of it needs a sign-in. */
    fun page(t: String, realm: String?): List<Clue> {
        val out = ArrayList<Clue>(); val s = t.take(120_000); fun words(x: String) = x.replace(Regex("<[^>]*>"), " ").replace("&nbsp;", " ").replace(Regex("\\s+"), " ").trim().take(50)
        fun each(x: String, n: Int) = Regex(x, setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)).findAll(s).map { words(it.groupValues[1]) }.filter { it.length > 1 }.distinct().take(n)
        each("<title[^>]*>(.{1,200}?)</title", 1).forEach { out += Clue("The title of its page", it, 60) }
        each("<h[1-3][^>]*>(.{1,200}?)</h[1-3]", 3).forEach { out += Clue("A heading on its page", it, 50) }
        realm?.let { Regex("realm=\"([^\"]{1,60})").find(it)?.groupValues?.get(1) }?.let { out += Clue("Its sign-in question", it.trim(), 60) }
        // Of the rest only a brand or a model name counts, because a page is full of other words.
        val rest = s.replace(Regex("https?://[^\"'\\s<>]*"), " ")
        model(rest)?.let { out += Clue("A model name in its page", it.second, 70) }
        each("<img[^>]*?(?:alt|src)=[\"']?([^\"'>]{2,80})", 6).firstOrNull { brand(it) != null }?.let { out += Clue("A picture on its page", it, 45) }
        each("((?:copyright|&copy;|©)[^<\\n]{3,80})", 2).firstOrNull { brand(it) != null }?.let { out += Clue("The copyright line of its page", it, 55) }
        return out
    }

    fun guess(clues: List<Clue>): Guess {
        val score = LinkedHashMap<String, Int>(); var model: Pair<String?, String>? = null; var chip: String? = null
        for ((_, same) in clues.groupBy { it.from }) {
            val seen = HashSet<String>()
            for (c in same) {
                val m = model(c.text); val b = m?.first ?: brand(c.text)
                if (b != null && seen.add(b)) score[b] = (score[b] ?: 0) + c.weight
                if (m != null && model == null) model = m; if (b == null && chip == null) chip = chip(c.text)
            }
        }
        // A brand that isn't in the list, in the router's own words.
        if (score.isEmpty()) clues.firstOrNull { it.from.endsWith("(maker)") && chip(it.text) == null && !plain(it.text) }?.let { score[it.text] = 45 }
        val best = score.maxByOrNull { it.value }; val next = score.filterKeys { it != best?.key }.values.maxOrNull() ?: 0
        val brand = best?.key; if (model?.first != null && model.first != brand) model = null
        // A model name that no list holds, from a place that is meant for it.
        if (model == null) clues.firstOrNull { it.from.endsWith("(model)") && !plain(it.text) && chip(it.text) == null && it.text.any(Char::isDigit) }?.let { model = null to it.text }
        val sum = (best?.value ?: 0) - next / 2
        return Guess(brand, model?.second?.let { m -> if (brand != null) m.replace(Regex("^" + Regex.escape(brand) + "[ -]*", RegexOption.IGNORE_CASE), "") else m }, chip, when { brand == null -> "none"; sum >= 100 -> "sure"; sum >= 60 -> "likely"; else -> "maybe" }, clues)
    }

    /** Reads what a router sends in its Wi-Fi signal for push button setup. [ie] is one such element, from its maker's number on. The serial number in it is never read. */
    fun wps(ie: ByteArray): Map<String, String> {
        if (ie.size < 8 || ie[0].toInt() != 0 || ie[1].toInt() != 0x50 || (ie[2].toInt() and 255) != 0xF2 || ie[3].toInt() != 4) return emptyMap()
        val out = LinkedHashMap<String, String>(); var i = 4; fun n(at: Int) = ((ie[at].toInt() and 255) shl 8) or (ie[at + 1].toInt() and 255)
        while (i + 4 <= ie.size) {
            val type = n(i); val size = n(i + 2); if (i + 4 + size > ie.size) break
            val k = when (type) { 0x1021 -> "maker"; 0x1023 -> "model"; 0x1024 -> "number"; else -> null }
            if (k != null) String(ie, i + 4, size, Charsets.UTF_8).filter { it >= ' ' && it != '\uFFFD' }.trim().take(40).takeIf { it.length > 1 }?.let { out[k] = it }
            i += 4 + size
        }
        return out
    }
}
