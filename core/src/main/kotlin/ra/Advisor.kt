package ra

/** Plain advice from what was measured. It never says more than the numbers show. */
object Advisor {
    data class Tip(val id: String, val level: String, val title: String, val why: String, val steps: List<String> = emptyList(), val action: Obj? = null)
    const val FIX = "fix"; const val BETTER = "better"; const val FINE = "fine"

    class Input(
        val wifi: WifiNow, val scan: Scan?, val pick: Channels.Pick?, val ownWidth: Int?, val networks: List<ra.router.WifiNet>?, val radios: List<ra.router.Radio>?, val caps: Set<ra.router.Cap>,
        /** From the latest heat map: share of weak area, share of good area, number of spots, and the name of the weakest place. */
        val map: Obj?, val openPorts: Map<Int, Boolean>?, val upnp: Boolean?, val secure: Boolean?, val unknown: Int?, val outages7d: Int?, val signedIn: Boolean
    )

    fun tips(i: Input): List<Tip> {
        val out = ArrayList<Tip>(); val w = i.wifi
        val own = i.networks ?: emptyList()

        // Protection first: it matters more than speed.
        val kinds = own.filter { it.enabled }.map { it.security to it.ssid }.ifEmpty { listOf(w.security to w.ssid) }
        kinds.firstOrNull { it.first == "open" }?.let { (_, s) -> out += Tip("open", FIX, "${name(s)} has no password", "Anyone nearby can join it and use your internet.", listOf("Open the router's Wi-Fi security settings.", "Choose WPA2, or WPA2/WPA3 if it is offered.", "Set a password of at least 12 characters.")) }
        kinds.firstOrNull { it.first == "wep" || it.first == "wpa" }?.let { (k, s) -> out += Tip("oldlock", FIX, "${name(s)} uses old protection", "${k!!.uppercase()} can be broken with common tools.", listOf("Open the router's Wi-Fi security settings.", "Choose WPA2, or WPA2/WPA3 if it is offered.", "Join again on each device.")) }
        if (kinds.any { it.first == "wpa+wpa2" }) out += Tip("mixlock", BETTER, "Your Wi-Fi still accepts the old WPA protection", "WPA2 alone is safer, and nearly every device from the last 15 years can use it.", listOf("Open the router's Wi-Fi security settings.", "Change WPA/WPA2 to WPA2 only.", "If an old device can't join afterwards, change it back."))
        if (kinds.isNotEmpty() && kinds.all { it.first in setOf("wpa2", "wpa2+wpa3", "wpa3") }) out += Tip("lock", FINE, "Your Wi-Fi protection is up to date", "It uses ${kinds.mapNotNull { it.first }.distinct().joinToString(" and ") { it.uppercase().replace("+", "/") }}.")
        own.firstOrNull { (it.password?.length ?: 99) < 12 && it.enabled && !it.guest }?.let { out += Tip("short", BETTER, "The Wi-Fi password of ${name(it.ssid)} is short", "A longer one is much harder to guess. Aim for 12 characters or more.", listOf("Choose a new password you haven't used elsewhere.", "Change it in Router, then join again on each device."), mapOf("go" to "router")) }
        val wps = own.any { it.wps == true && it.enabled } || own.none { it.wps != null } && i.scan?.list?.any { it.wps && it.ssid == w.ssid } == true
        if (wps) out += Tip("wps", BETTER, "WPS is on", "Its 8-digit code is a weak way into your Wi-Fi. You only need WPS while adding a device with a button.", listOf("Open the router's page.", "Find WPS under Wi-Fi or Wireless.", "Turn it off."), mapOf("go" to "page"))
        i.openPorts?.let { p ->
            if (p[23] == true) out += Tip("telnet", FIX, "The router accepts Telnet", "Telnet is an old way to control a router, and it sends passwords unprotected.", listOf("Open the router's page.", "Look for Telnet under Remote access, Security or Management.", "Turn it off. If you can't find it, ask your provider."), mapOf("go" to "page"))
            if (p[21] == true) out += Tip("ftp", BETTER, "The router offers file sharing by FTP", "It is only needed if you share a USB disk from the router.", listOf("Open the router's page.", "Look for FTP under USB or Applications.", "Turn it off if you don't use it."), mapOf("go" to "page"))
        }
        if (i.secure == false) out += Tip("http", BETTER, "The router's own page isn't protected", "It uses plain HTTP, so someone already on your Wi-Fi could read the router password while you sign in.", listOf("Sign in to the router only while no strangers are on your Wi-Fi.", "If the router offers HTTPS, turn it on."))
        if (i.upnp == true) out += Tip("upnp", BETTER, "UPnP is on", "It lets any device at home open a way in from the internet. Some games and calls need it.", listOf("If you don't play online games on a console, turn it off on the router's page.", "If something stops working, turn it back on."), mapOf("go" to "page"))
        if ((i.unknown ?: 0) > 0) out += Tip("unknown", BETTER, if (i.unknown == 1) "1 device isn't marked as yours" else "${i.unknown} devices aren't marked as yours", "Check the names, mark the ones you know, and block what you don't recognise.", emptyList(), mapOf("go" to "devices"))

        // Speed and coverage.
        val band = Channels.band(w.freq)
        i.pick?.let { p ->
            if (p.best != null) {
                val radio = i.radios?.firstOrNull { it.band == p.band }
                val can = radio != null && ra.router.Cap.CHANNEL in i.caps
                out += Tip("channel${p.band}", if (p.clear) FIX else BETTER, "Move ${p.band} GHz from channel ${p.current} to ${p.best}", p.why + if (radio?.autoChannel == true) " Your router picks the channel by itself, so a restart may also move it." else "",
                    listOf("Open the router's page and find the ${p.band} GHz Wi-Fi settings.", "Set the channel to ${p.best}. If it isn't in the list, choose the nearest one that is.", "Save. The Wi-Fi drops for a moment."),
                    if (can) mapOf("method" to "radio.update", "args" to mapOf("id" to radio!!.id, "channel" to p.best), "label" to "Change the channel") else mapOf("go" to "page"))
            } else out += Tip("channel${p.band}", FINE, "Channel ${p.current} is a good choice", p.why)
        }
        val width24 = i.radios?.firstOrNull { it.band == "2.4" }?.widthMhz ?: if (band == "2.4") i.ownWidth else null
        val crowd = i.scan?.list?.count { Channels.band(it.freq) == "2.4" && it.ssid != w.ssid && it.rssi > -80 } ?: 0
        if (width24 != null && width24 >= 40 && crowd >= 3) {
            val radio = i.radios?.firstOrNull { it.band == "2.4" }; val can = radio != null && ra.router.Cap.WIDTH in i.caps
            out += Tip("width24", BETTER, "Use 20 MHz width on 2.4 GHz", "The band is small and $crowd neighbours use it, so the wide setting mostly collects their noise.", listOf("Open the router's page and find the 2.4 GHz settings.", "Set the channel width to 20 MHz."), if (can) mapOf("method" to "radio.update", "args" to mapOf("id" to radio!!.id, "width" to 20), "label" to "Change the width") else mapOf("go" to "page"))
        }
        val five = i.scan?.list?.any { Channels.band(it.freq) == "5" && (it.ssid == w.ssid || own.any { n -> n.ssid == it.ssid }) } == true || own.any { it.band == "5" && it.enabled }
        if (band == "2.4" && (w.rssi ?: -99) > -60 && five) out += Tip("use5", BETTER, "This phone is on 2.4 GHz although it is close to the router", "5 GHz is faster here. 2.4 GHz is better for far rooms.", listOf("Choose the 5 GHz network in the phone's Wi-Fi list.", "If both have the same name, turn the phone's Wi-Fi off and on near the router."))
        i.map?.let { m ->
            val weak = m.d("weak"); val spots = m.l("spots") ?: 0
            if (weak != null && spots >= 5) {
                if (weak > 0.15) out += Tip("cover", FIX, "About ${pct(weak)} of the measured area is weak", "Where the router stands makes the biggest difference, more than any setting.",
                    listOf("Move the router towards the middle of the home, raised and in the open.", "Keep it away from metal, the kitchen and thick walls.", "Measure the same spots again and compare.", "If a room stays weak, add a mesh unit or a wired access point there. A plain repeater halves the speed."), mapOf("go" to "map"))
                else out += Tip("cover", FINE, "Coverage is good where you measured", "Only ${pct(weak)} of that area is weak.")
            }
        } ?: run { out += Tip("map", BETTER, "Measure your home to see the weak rooms", "A heat map shows whether moving the router would help. It takes about 10 minutes.", emptyList(), mapOf("go" to "map")) }
        if ((i.outages7d ?: 0) >= 3) out += Tip("outages", FIX, "The internet dropped ${i.outages7d} times in 7 days", "Drops this often usually come from the line or its cables, not from the Wi-Fi.", listOf("Check that the phone cable and the splitter are firmly in place.", "Restart the router once.", "If it goes on, give your provider the times from the outage list."), mapOf("go" to "outages"))
        val order = listOf(FIX, BETTER, FINE)
        return out.distinctBy { it.id }.sortedBy { order.indexOf(it.level) }
    }

    private fun pct(d: Double) = "${Math.round(d * 100)}%"
    private fun name(s: String?) = if (s.isNullOrBlank()) "Your Wi-Fi" else "“$s”"

    data class Step(val id: String, val title: String, val value: String, val level: String, val detail: String)
    class Facts(
        val wifi: WifiNow, val router: List<Double?>, val internet: List<Double?>?, val dns: Double?, val pick: Channels.Pick?, val loaded: List<Double?>?,
        /** Device name to kbit/s now, from the router. */
        val busiest: Pair<String, Long>?, val lineKbps: Long?, val wanDown: Boolean?
    )

    fun steps(f: Facts): List<Step> {
        val out = ArrayList<Step>(); val w = f.wifi
        val r = w.rssi
        out += Step("signal", "Wi-Fi signal", if (r == null) "Not known" else "$r dBm", if (r == null) "none" else if (r >= -65) FINE else if (r >= -75) BETTER else FIX,
            if (r == null) "The phone didn't say." else if (r >= -65) "Strong where you are." else if (r >= -75) "Usable, but not strong." else "Weak where you are.")
        val rt = stats(f.router)
        out += Step("router", "Phone to router", rt.text, if (rt.none) FIX else if (rt.loss > 10 || rt.mid > 60) FIX else if (rt.mid > 20 || rt.loss > 0) BETTER else FINE,
            if (rt.none) "The router didn't answer. Some routers never do." else if (rt.loss > 10) "Some messages get lost on the Wi-Fi." else if (rt.mid > 60) "Slow for such a short way, so the Wi-Fi is struggling." else if (rt.mid > 20) "A little slow." else "Quick.")
        val it = f.internet?.let(::stats)
        if (it != null) out += Step("internet", "Router to internet", it.text, if (it.none) FIX else if (it.loss > 5 || it.mid - (if (rt.none) 0.0 else rt.mid) > 150) FIX else if (it.mid - (if (rt.none) 0.0 else rt.mid) > 90) BETTER else FINE,
            if (it.none) "Nothing came back from the internet." else if (it.loss > 5) "Some messages get lost on the line." else if (it.mid > 150) "Slow to answer." else "Answers normally.")
        out += Step("names", "Finding websites", f.dns?.let { d -> "${Math.round(d)} ms" } ?: "No answer", if (f.dns == null) FIX else if (f.dns > 300) BETTER else FINE, if (f.dns == null) "Names of websites couldn't be looked up." else if (f.dns > 300) "Slow, so pages start late." else "Quick.")
        f.pick?.let { p -> out += Step("air", "Neighbours on your channel", "${p.loads.firstOrNull { it.channel == p.current }?.networks ?: 0} networks", if (p.clear) BETTER else FINE, p.why) }
        f.busiest?.let { (n, k) -> val big = f.lineKbps != null && k > f.lineKbps * 0.5 || f.lineKbps == null && k > 8000; out += Step("busy", "Busiest device now", "$n, ${rate(k)}", if (big) BETTER else FINE, if (big) "It is using a large part of the line." else "Nothing is filling the line.") }
        return out
    }

    /** One plain sentence on the likely cause, then what to do. */
    fun verdict(f: Facts, s: List<Step>): Obj {
        fun bad(id: String, vararg l: String) = s.any { it.id == id && it.level in l }
        val netDead = f.internet != null && f.internet.all { it == null }
        fun v(title: String, text: String, vararg todo: String, go: String? = null) = mapOf("title" to title, "text" to text, "do" to todo.toList(), "go" to go)
        return when {
            !f.wifi.connected -> v("You're not on Wi-Fi", "Join your home Wi-Fi and run the check again.")
            netDead && f.dns == null && f.wanDown == true -> v("The internet line is down", "Your Wi-Fi works, but the router says that it has no connection.", "Check the cable from the wall to the router.", "Restart the router and wait 3 minutes.", "If it stays down, call your provider.")
            netDead && f.dns == null -> v("Nothing comes back from the internet", if (stats(f.router).none) "The router didn't answer either." else "The phone reaches the router, so the trouble is after it.", "Restart the router and wait 3 minutes.", "If it stays like this, call your provider.")
            f.dns == null -> v("Websites can't be found", "The line works, but looking up website names fails.", "Restart the router.", "If it continues, set the DNS server on the router to 1.1.1.1 or 8.8.8.8.", go = "page")
            bad("signal", FIX) -> v("The Wi-Fi signal is too weak here", "The line itself answers, so the distance to the router is the likely cause.", "Move closer to the router and run the check again.", "If this room matters, measure it on the heat map.", go = "map")
            bad("busy", BETTER) -> v("${f.busiest!!.first} is using most of the line", "It is moving ${rate(f.busiest.second)} right now, so the others wait.", "Pause its download or update.", "Or set a limit for it in Devices.", go = "devices")
            bad("router", FIX) && bad("air", BETTER) -> v("Your Wi-Fi channel is crowded", f.pick!!.why, "Change the channel to ${f.pick.best}.", go = "tips")
            bad("router", FIX) && !stats(f.router).none -> v("The Wi-Fi link is unsteady", "Messages between the phone and the router are slow or get lost, although the signal is fine.", "Restart the router.", "Move it away from other electronics.", "Try the 5 GHz network.")
            bad("internet", FIX) -> v("The internet line is slow to answer", "Your Wi-Fi is fine. The delay is after the router.", "Run a speed test and compare it with your plan.", "Restart the router once.", "If it goes on, give your provider these numbers.", go = "speed")
            bad("signal", BETTER) || bad("router", BETTER) -> v("The Wi-Fi is usable but not strong here", "Pages should open, but video calls can stutter.", "Move a little closer to the router.", "Measure this room on the heat map.", go = "map")
            else -> v("Everything answers normally right now", "If it still feels slow, the cause may be one app or website, or a line that is slower than your plan.", "Run a speed test and compare it with your plan.", go = "speed")
        }
    }

    class Stats(val mid: Double, val loss: Int, val none: Boolean) { val text get() = if (none) "No answer" else "${if (mid < 10) Math.round(mid * 10) / 10.0 else Math.round(mid)} ms" + if (loss > 0) ", $loss% lost" else "" }
    fun stats(l: List<Double?>): Stats { val g = l.filterNotNull().sorted(); return Stats(if (g.isEmpty()) 0.0 else g[g.size / 2], if (l.isEmpty()) 0 else (l.size - g.size) * 100 / l.size, g.isEmpty()) }
    fun rate(kbps: Long) = if (kbps >= 1000) "${Math.round(kbps / 100.0) / 10.0} Mbit/s" else "$kbps kbit/s"
}
