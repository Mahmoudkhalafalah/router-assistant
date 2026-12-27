package ra

import ra.net.Http
import ra.net.Igd
import ra.router.*
import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneId
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import kotlin.concurrent.withLock

/** The watch and its messages are for the phone as a whole, whatever home it is in. */
private val SHARED = setOf("monitor", "minutes", "alertNew", "alertOutage", "alertQuota", "lastWatch", "watchNote", "checkedOn")
const val VERSION = "1.4.0"

/** Everything the screens and the background watch can ask for. The answers are plain maps, ready for JSON. */
class Engine(private val phone: Platform, val demo: Boolean = false, private val find: ((String) -> Families.Found)? = if (demo) { h -> Families.Found("http://$h", true, DemoFamily, ra.router.Match(100, "Demo", "Home Router AX"), emptyList(), emptyList(), emptyList()) } else null, private val zone: () -> ZoneId = { ZoneId.systemDefault() }, private val speedBase: String = "https://speed.cloudflare.com", updateBase: String = UPDATES, private val gate: ((String) -> Igd?)? = null) {
    class Problem(message: String, val code: String) : Exception(message)

    private val homes = Homes(phone); val p: Platform = homes
    val tracker = Tracker(p, zone); private val local = Local(p)
    /** For the phone as a whole, whatever home it is in. */
    private val updates = Updates(phone, updateBase)
    private val lock = ReentrantLock()
    private var adapter: RouterAdapter? = null
    private var http: Http? = null
    /** Kept only while the app runs, unless the person chose to save it. */
    private val passwords = java.util.concurrent.ConcurrentHashMap<String, String>()
    private var password: String?
        get() = passwords[homes.now]
        set(v) { if (v == null) passwords.remove(homes.now) else passwords[homes.now] = v }
    private var lastUse = 0L
    private var igd: Igd? = null; private var igdAt = 0L
    private var scan: Scan? = null
    private val clock = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "idle").apply { isDaemon = true } }
    init { clock.scheduleWithFixedDelay({ try { if (adapter != null && p.now() - lastUse > 75_000 && lock.tryLock()) try { release() } finally { lock.unlock() } } catch (e: Exception) { } }, 30, 30, TimeUnit.SECONDS) }

    private fun family(id: String?): Family? = if (demo) DemoFamily.takeIf { it.id == id } else Families.byId(id)

    // Settings

    private fun settings(): Obj = homes.settings(homes.now).let { own -> if (homes.now.isEmpty()) own else own + homes.settings("").filterKeys { it in SHARED } }
    @Synchronized private fun set(vararg v: Pair<String, Any?>) {
        val (all, own) = v.toMap().let { m -> if (homes.now.isEmpty()) emptyMap<String, Any?>() to m else m.filterKeys { it in SHARED } to m.filterKeys { it !in SHARED } }
        if (all.isNotEmpty()) homes.shared(all)
        if (own.isNotEmpty()) p.write("settings", Json.str(LinkedHashMap(homes.settings(homes.now)).apply { putAll(own) }))
    }

    // Homes: which router belongs to the Wi-Fi that the phone is on

    /** 2 for a sure match, 1 when only the router's address fits, 0 for none. */
    private fun fits(s: Obj, w: WifiNow): Int = when {
        s.s("homeGateway") == null || s.s("homeGateway") != w.gateway -> 0
        w.ssid == null || s.s("homeSsid") == null -> 1
        w.ssid == s.s("homeSsid") || (s["netNames"] as? List<*>)?.any { it.toString() == w.ssid } == true -> 2
        else -> 0
    }
    /** A home with a router, or one whose router only counts its data for everyone. */
    private fun used(s: Obj) = s.s("family") != null || s.b("openOnly") == true
    /** Goes to the home of this Wi-Fi, if the app knows it. Many homes share one router address, so without a name only a single fit counts. */
    private fun settle() {
        if (demo) return
        val w = phone.wifi(); if (!w.connected || fits(settings(), w) == 2) return
        val all = homes.all(); if (all.size < 2) return
        val fit = all.map { it to fits(homes.settings(it), w) }.filter { it.second > 0 && homes.settings(it.first).let(::used) }
        val to = fit.firstOrNull { it.second == 2 } ?: fit.singleOrNull() ?: return
        if (to.first != homes.now) go(to.first)
    }
    /** The other router can't be reached from here, so its session is dropped without a word to it. */
    private fun go(home: String) = lock.withLock { adapter = null; http = null; igd = null; igdAt = 0; lastTry = null; lastFound = null; homes.move(home) }

    fun call(method: String, a: Obj): Any? {
        if (!method.startsWith("store.") && method != "job.get") settle()
        return answer(method, a)
    }
    private fun answer(method: String, a: Obj): Any? = when (method) {
        "state" -> state()
        "wifi.now" -> wifi(p.wifi())
        "wifi.ping" -> { val w = needWifi(); mapOf("ms" to w.gateway?.let { g -> p.ping(g, 5).filterNotNull().sorted().let { if (it.isEmpty()) null else it[it.size / 2] } }) }
        "wifi.scan" -> scanAll(a.b("cached") == true)
        "router.find" -> findRouter(a.s("host"))
        "router.login" -> login(a)
        "router.logout" -> lock.withLock { release(); password = null; p.setSecret("router", null); set("remember" to false); mapOf("ok" to true) }
        "router.forget" -> { lock.withLock { release(); password = null; p.setSecret("router", null) }; set("openOnly" to false, "family" to null, "base" to null, "user" to null, "model" to null, "remember" to false, "badPassword" to false); if (homes.all().none { used(homes.settings(it)) }) set("monitor" to false); mapOf("ok" to true) }
        "router.keep" -> keep()
        "router.open" -> open()
        "router.status" -> status()
        "router.reboot" -> { withRouter { it.reboot(); release() }; log("Router restarted", null, null, null); mapOf("ok" to true) }
        "router.families" -> Families.all.map { f -> mapOf("id" to f.id, "label" to f.label, "models" to f.reported, "tested" to f.testedOn, "can" to f.possible.map { it.name }, "user" to f.defaultUser, "asksUser" to f.asksUser) }
        "devices.list" -> devices()
        "device.edit" -> { val m = macArg(a); tracker.edit(m, a.filterKeys { it in setOf("name", "trusted", "note", "kind") } + ("new" to false)); mapOf("ok" to true) }
        "device.forget" -> { tracker.forget(macArg(a)); mapOf("ok" to true) }
        "device.history" -> history(macArg(a), (a.l("days") ?: 7).toInt())
        "device.block" -> { block(macArg(a), a.s("name"), a.b("sure") == true); mapOf("ok" to true) }
        "device.unblock" -> { unblock(macArg(a)); mapOf("ok" to true) }
        "blocked.list" -> withRouter { r -> val known = tracker.known(); r.blocked().map { b -> mapOf("mac" to b.mac, "name" to (known[b.mac]?.s("name") ?: b.name ?: known[b.mac]?.s("host")), "vendor" to tracker.vendor(b.mac), "byRule" to (b.mac in ruleBlocks())) } }
        "networks.list" -> networks()
        "network.update" -> updateNetwork(a)
        "radio.update" -> updateRadio(a)
        "changes.list" -> tracker.list("changes").reversed()
        "change.undo" -> undo(a.s("id") ?: "")
        "usage.get" -> usage((a.l("days") ?: 7).toInt())
        "quota.set" -> { set("quotaGb" to a.d("gb"), "quotaDay" to (a.l("day") ?: 1).coerceIn(1, 31), "quotaLeftGb" to a.d("left"), "quotaLeftAt" to if (a.d("left") != null) p.now() else null, "quotaTold" to null); mapOf("ok" to true) }
        "rules.list" -> tracker.list("rules")
        "rule.save" -> saveRule(a)
        "rule.delete" -> { tracker.replace("rules", tracker.list("rules").filter { it.s("id") != a.s("id") }); thread(isDaemon = true) { try { if (ruleBlocks().isNotEmpty()) watch() } catch (e: Exception) { } }; mapOf("ok" to true) }
        "tips.list" -> tips(a)
        "check.start" -> job("check") { say -> diagnose(say) }
        "speed.start" -> job("speed") { say -> speed(a.b("full") == true, say) }
        "speed.list" -> tracker.list("speed").reversed()
        "find.start" -> job("find") { say -> if (demo) DemoRouter.devices().filter { it.online }.map { mapOf("ip" to it.ip, "name" to it.name, "self" to false) } else { val w = needWifi(); local.discover(w.ip!!, w.prefix ?: 24) { say("Looking for devices", it.toDouble()) } } }
        "job.get" -> jobs[a.s("name")]?.view() ?: mapOf("running" to false)
        "outages.list" -> tracker.list("outages").reversed()
        "watch.get" -> settings().let { mapOf("on" to (it.b("monitor") == true), "minutes" to (it.l("minutes") ?: 5), "last" to it.l("lastWatch"), "note" to it.s("watchNote"), "alertNew" to (it.b("alertNew") != false), "alertOutage" to (it.b("alertOutage") != false), "alertQuota" to (it.b("alertQuota") != false), "canSave" to (p.secret("router") != null)) }
        "watch.set" -> { set(*listOf("monitor" to "on", "minutes" to "minutes", "alertNew" to "alertNew", "alertOutage" to "alertOutage", "alertQuota" to "alertQuota").filter { it.second in a }.map { it.first to a[it.second] }.toTypedArray()); if (a.b("on") == true && (settings().s("family") == null || settings().s("homeGateway") == null)) p.wifi().let { set("homeSsid" to it.ssid, "homeGateway" to it.gateway) }; mapOf("ok" to true) }
        "report.make" -> report()
        "update.get" -> updates.state()
        "update.check" -> tell { if (demo) updates.state() else updates.check(a.b("asked") == true) }
        "update.set" -> { updates.set(a); updates.state() }
        "update.start" -> job("update") { say -> tell { updates.download(say) } }
        "wake" -> { val w = needWifi(); if (!demo) local.wake(macArg(a), w.ip!!.substringBeforeLast('.') + ".255"); mapOf("ok" to true) }
        "demo.stand" -> { (phone as? DemoPlatform)?.spot = a.d("m") ?: 3.0; mapOf("ok" to true) }
        "home.confirm" -> { val w = needWifi(); set("homeSsid" to w.ssid, "homeGateway" to w.gateway); mapOf("ok" to true) }
        "store.get" -> p.read("ui/" + key(a))?.let { Json.parse(it) }
        "store.put" -> { p.write("ui/" + key(a), Json.str(a["value"])); mapOf("ok" to true) }
        "store.delete" -> { p.write("ui/" + key(a), null); mapOf("ok" to true) }
        "store.keys" -> p.keys("ui/" + (a.s("prefix") ?: "")).map { it.removePrefix("ui/") }
        "backup.make" -> mapOf("app" to "Router Assistant", "version" to VERSION, "at" to p.now(), "data" to phone.keys("").filter { it != Homes.NOW && it != Updates.KEY }.associateWith { k -> if (k.endsWith("settings")) phone.read(k)?.let { try { Json.str(Json.obj(it) - setOf("remember", "monitor")) } catch (e: JsonException) { null } } else phone.read(k) })
        "backup.restore" -> restore(a)
        else -> throw Problem("Unknown request $method", "OTHER")
    }

    private fun <T> tell(f: () -> T): T = try { f() } catch (e: Updates.Problem) { throw Problem(e.message!!, "UPDATE") }
    /** The checked file, for Android's installer. */
    fun updateReady(): java.io.File = tell { updates.ready() }
    fun updateTidy() = updates.tidy()

    private fun key(a: Obj) = (a.s("key") ?: "").also { if (!Regex("[A-Za-z0-9_-]{1,60}").matches(it)) throw Problem("Wrong name", "OTHER") }
    private fun macArg(a: Obj) = mac(a.s("mac")) ?: throw Problem("That isn't a device address", "OTHER")
    private fun needWifi(): WifiNow { val w = p.wifi(); if (!w.connected || w.ip == null) throw Problem("Join your home Wi-Fi first", "NO_WIFI"); return w }

    // Wi-Fi

    private fun wifi(w: WifiNow): Obj = mapOf("connected" to w.connected, "ssid" to w.ssid, "bssid" to w.bssid, "rssi" to w.rssi, "freq" to w.freq, "band" to Channels.band(w.freq), "channel" to w.freq?.let(Channels::of), "link" to w.linkMbps, "rxLink" to w.rxMbps, "standard" to w.standard, "security" to w.security, "ip" to w.ip, "gateway" to w.gateway, "dns" to w.dns, "allowed" to w.allowed)

    private fun fresh(): Scan? { val old = scan; if (old != null && p.now() - old.at < 40_000 && old.problem == null) return old; return p.scan().also { scan = it } }
    /** Other bands and guest networks of the same router share most of its address, or its name. */
    private fun mine(w: WifiNow, nets: Set<String> = emptySet()): (Seen) -> Boolean = { s -> s.ssid.isNotEmpty() && (s.ssid == w.ssid || s.ssid in nets) || w.bssid != null && s.bssid.length == 17 && s.bssid.substring(3, 14).equals(w.bssid.substring(3, 14), true) }
    private fun ownNames(): Set<String> = (settings()["netNames"] as? List<*>)?.map { it.toString() }?.toSet() ?: emptySet()

    private fun scanAll(cached: Boolean): Obj {
        val w = p.wifi(); val s = (if (cached) scan else null) ?: fresh() ?: Scan(p.now(), emptyList(), false, "No scan yet"); val own = mine(w, ownNames())
        val bands = listOf("2.4", "5", "6").mapNotNull { b ->
            val here = s.list.filter { Channels.band(it.freq) == b }
            val me = here.filter(own).maxByOrNull { it.rssi }
            val cur = if (Channels.band(w.freq) == b) Channels.of(w.freq!!) else me?.let { Channels.of(it.freq) }
            if (here.isEmpty() && cur == null) null else mapOf("band" to b, "current" to cur, "count" to here.count { !own(it) }, "pick" to cur?.let { pickMap(Channels.pick(b, it, s.list, own, me?.width ?: 20, offered(b))) })
        }
        return mapOf("at" to s.at, "fresh" to s.fresh, "problem" to s.problem, "bands" to bands, "list" to s.list.sortedByDescending { it.rssi }.map { mapOf("ssid" to it.ssid, "bssid" to it.bssid, "rssi" to it.rssi, "band" to Channels.band(it.freq), "channel" to Channels.of(it.freq), "width" to it.width, "center" to (if (it.center > 0) it.center else it.freq), "freq" to it.freq, "security" to it.security, "wps" to it.wps, "own" to own(it)) })
    }
    private fun pickMap(k: Channels.Pick): Obj = mapOf("band" to k.band, "current" to k.current, "best" to k.best, "clear" to k.clear, "why" to k.why, "loads" to k.loads.map { mapOf("channel" to it.channel, "score" to it.score, "networks" to it.networks, "strongest" to it.strongest, "dfs" to it.dfs) })
    @Suppress("UNCHECKED_CAST")
    private fun offered(band: String): List<Int> = ((settings()["channels"] as? Obj)?.get(band) as? List<Number>)?.map { it.toInt() } ?: emptyList()

    // Router session

    private fun findRouter(host: String?): Obj {
        val w = p.wifi(); val h = host?.trim()?.removePrefix("http://")?.removePrefix("https://")?.substringBefore("/")?.takeIf { it.isNotEmpty() } ?: needWifi().gateway ?: throw Problem("The phone doesn't know the router's address. Type it in; it is often 192.168.1.1.", "NO_GATEWAY")
        if (!privateHost(h)) throw Problem("That isn't an address inside your home. The app only signs in to routers at home.", "OTHER")
        val f = find?.invoke(h) ?: Families.find(h, p::open)
        lastFound = f
        val i = openIgd(h)
        return mapOf("host" to h, "base" to f.base, "reachable" to f.reachable, "error" to f.error, "family" to f.family?.id, "label" to f.family?.label, "model" to (f.match?.model ?: i?.model), "confidence" to f.match?.confidence,
            "user" to f.family?.defaultUser, "asksUser" to (f.family?.asksUser ?: true), "can" to f.family?.possible?.map { it.name }, "tested" to f.family?.testedOn, "reported" to f.family?.reported,
            "maker" to i?.maker, "onePage" to f.onePage, "guess" to (if (demo) null else view(guess(f, i, w))), "upnp" to (i != null), "secure" to f.base.startsWith("https"), "hidden" to (!demo && w.bssid == null), "counts" to (i != null && (demo || i.status().rx != null)), "wifi" to w.ssid, "known" to (settings().s("base") == f.base))
    }
    private var lastFound: Families.Found? = null
    /** For the router check, when the last sign-in failed. */
    private var lastTry: List<String>? = null
    private fun privateHost(h: String): Boolean { val b = h.substringBefore(":").split(".").map { it.toIntOrNull() ?: return h.endsWith(".local") || h.endsWith(".home") || h.endsWith(".lan") || '.' !in h }; return b.size == 4 && (b[0] == 10 || b[0] == 127 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] in 16..31 || b[0] == 169 && b[1] == 254 || b[0] == 100 && b[1] in 64..127) }

    /** Everything the router tells without a sign-in, and what that makes of it. */
    private fun guess(f: Families.Found?, i: Igd?, w: WifiNow): Identify.Guess {
        val c = ArrayList<Identify.Clue>(); fun add(from: String, t: String?, n: Int) { if (!t.isNullOrBlank() && t.length > 1) c += Identify.Clue(from, t.trim().take(60), n) }
        if (i != null) { add("Its open network service (maker)", i.maker, 65); add("Its open network service (model)", i.model, 65); add("Its open network service (model)", i.number, 40); add("Its open network service (text)", i.about, 40) }
        w.bssid?.let { b ->
            p.says(b).let { s -> add("Its Wi-Fi signal (maker)", s["maker"], 65); add("Its Wi-Fi signal (model)", s["model"], 65); add("Its Wi-Fi signal (model)", s["number"], 40) }
            // Second networks get an address that differs from the first only in one bit.
            val own = tracker.vendor(b); val base = if (own == null && privateMac(b)) "%02X".format(b.take(2).toInt(16) and 0xFD) + b.drop(2) else b
            (own ?: tracker.vendor(base))?.let { add("The maker of its Wi-Fi address", it, if (own != null) 55 else 40) }
        }
        f?.match?.model?.let { add("Its page, as the app knows it (model)", it, 100) }; c += f?.signs ?: emptyList()
        return Identify.guess(c)
    }
    private fun view(g: Identify.Guess): Obj = mapOf("brand" to g.brand, "model" to g.model, "chip" to g.chip, "sure" to g.sure, "clues" to g.clues.distinctBy { it.from + it.text }.take(10).map { mapOf("from" to it.from.substringBefore(" ("), "text" to it.text) })

    private fun openIgd(host: String): Igd? {
        if (demo) return null
        if (gate != null) return gate.invoke(host)
        if (igd != null && p.now() - igdAt < 600_000) return igd
        if (igdAt != 0L && p.now() - igdAt < 60_000) return null
        igdAt = p.now()
        val h = host.substringBefore(":")
        p.multicastLock(true)
        igd = try { Igd.search("urn:schemas-upnp-org:device:InternetGatewayDevice:1", 1500, p::bind).filter { it.first == h }.firstNotNullOfOrNull { Igd.open(it.second, h, p::open) } } catch (e: Exception) { null } finally { p.multicastLock(false) }
        return igd
    }

    private fun login(a: Obj): Obj = lock.withLock {
        val family = family(a.s("family")) ?: throw Problem("Choose the router's kind first", "OTHER")
        val base = a.s("base") ?: lastFound?.base ?: throw Problem("Find the router first", "OTHER")
        val user = a.s("user")?.takeIf { it.isNotBlank() } ?: family.defaultUser; val pass = a.s("password") ?: ""
        release()
        val h = Http(base, p::open); val r = family.create(h)
        try { r.login(user, pass); lastTry = null } catch (e: RouterException) { lastTry = listOf("Kind chosen: ${family.label}", "Said: ${e.message}", "User name given: ${if (user.isBlank()) "no" else "yes"}") + h.log; if (e.code == RouterException.Code.WRONG_PASSWORD) set("badPassword" to true); throw e }
        val w = p.wifi()
        // A router on another Wi-Fi than this home's is another home, unless it is the same one under its other name.
        if (!demo && used(settings()) && atHome(w) == false && !(settings().s("family") == family.id && settings().s("homeSsid")?.let { old -> try { Cap.WIFI in r.caps && r.networks().any { it.ssid == old } } catch (e: RouterException) { false } } == true)) go(homes.fresh())
        adapter = r; http = h; password = pass; lastUse = p.now()
        val remember = a.b("remember") == true
        p.setSecret("router", if (remember) pass else null)
        val info = try { r.info() } catch (e: RouterException) { RouterInfo(null, null, null) }
        set("openOnly" to false, "family" to family.id, "base" to base, "user" to user, "remember" to remember, "model" to listOfNotNull(info.brand, info.model).joinToString(" ").ifEmpty { try { guess(lastFound?.takeIf { it.base == base }, w.gateway?.let { openIgd(it) }, w).takeIf { it.brand != null }?.let { listOfNotNull(it.brand, it.model).joinToString(" ") } } catch (e: Exception) { null } ?: family.label.substringBefore(" (") }, "badPassword" to false, "homeSsid" to w.ssid, "homeGateway" to w.gateway, "caps" to r.caps.map { it.name })
        status()
    }

    private fun release() { val r = adapter; adapter = null; http = null; if (r != null) try { r.logout() } catch (e: Exception) { } }

    private fun <T> withRouter(f: (RouterAdapter) -> T): T = lock.withLock {
        // The phone can change Wi-Fi while a session is open. What stands at the same address there is another router.
        if (adapter != null && !demo && atHome(p.wifi()) == false) { adapter = null; http = null }
        val r = adapter ?: run {
            val s = settings(); val fam = family(s.s("family")); val base = s.s("base")
            if (fam == null || base == null) throw Problem("Sign in to your router first", "NO_ROUTER")
            if (s.b("badPassword") == true) throw Problem("The router refused the saved password. Sign in again.", "NEED_PASSWORD")
            val pass = password ?: p.secret("router") ?: throw Problem("Enter the router password to go on", "NEED_PASSWORD")
            val w = p.wifi(); if (!demo) {
                if (atHome(w) == false) throw Problem("You're on another Wi-Fi than your router's. The app only sends the router password at home.", "OTHER_WIFI")
                // Without the network's name, at least the router must look like the known one.
                if (w.ssid == null && try { fam.detect(Http(base, p::open, 4000)) } catch (e: Exception) { null } == null) throw Problem("This doesn't look like your router, so the app didn't send the password.", "OTHER_WIFI")
            }
            val h = Http(base, p::open); val n = fam.create(h)
            try { n.login(s.s("user") ?: fam.defaultUser, pass) } catch (e: RouterException) { if (e.code == RouterException.Code.WRONG_PASSWORD) { set("badPassword" to true); password = null }; throw e }
            password = pass; adapter = n; http = h; set("caps" to n.caps.map { it.name }); n
        }
        lastUse = p.now()
        try { f(r) } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) { release() }; throw e } finally { lastUse = p.now() }
    }

    private fun caps(): Set<Cap> = adapter?.caps ?: (settings()["caps"] as? List<*>)?.mapNotNull { n -> Cap.values().firstOrNull { it.name == n } }?.toSet() ?: emptySet()

    private fun state(): Obj {
        val s = settings(); val w = p.wifi(); val today = tracker.day(p.now()); val out = tracker.list("outages")
        return mapOf("version" to VERSION, "demo" to demo, "wifi" to wifi(w), "home" to atHome(w), "homes" to homes.all().mapNotNull { h -> homes.settings(h).let { o -> if (!used(o)) null else mapOf("model" to (o.s("model") ?: family(o.s("family"))?.label), "wifi" to o.s("homeSsid"), "now" to (h == homes.now)) } }, "router" to mapOf("set" to (s.s("family") != null), "open" to (s.b("openOnly") == true), "family" to s.s("family"), "label" to family(s.s("family"))?.label, "model" to s.s("model"), "base" to s.s("base"), "user" to s.s("user"), "ready" to (adapter != null || password != null || p.secret("router") != null && s.b("badPassword") != true), "remember" to (s.b("remember") == true), "caps" to caps().map { it.name }),
            "today" to tracker.used("wan", today)[2].let { wan -> if (wan > 0) wan else tracker.summary(today, today).objs("devices").sumOf { it.l("total") ?: 0 } }, "quota" to quota(), "watch" to (s.b("monitor") == true), "lastWatch" to s.l("lastWatch"), "outage" to out.lastOrNull()?.takeIf { it["end"] == null }, "outages7" to outages7(), "newDevices" to tracker.known().count { it.value.b("new") == true && it.value.b("trusted") != true })
    }
    private fun outages7() = tracker.list("outages").count { (it.l("start") ?: 0) > p.now() - 7 * 86400_000L && ((it.l("end") ?: p.now()) - (it.l("start") ?: 0)) >= 60_000 }
    private fun atHome(w: WifiNow): Boolean? { val s = settings(); val g = s.s("homeGateway") ?: return null; if (!w.connected) return false; return w.gateway == g && (w.ssid == null || s.s("homeSsid") == null || w.ssid == s.s("homeSsid") || w.ssid in ownNames()) }

    private fun status(): Obj = withRouter { r ->
        val i = try { r.info() } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; RouterInfo(null, null, null) }
        val w = line(r)
        mapOf("family" to r.family.id, "label" to r.family.label, "tested" to r.family.testedOn.isNotEmpty(), "brand" to i.brand, "model" to i.model, "firmware" to i.firmware, "uptime" to i.uptimeSec, "cpu" to i.cpuPct, "memory" to i.memPct, "caps" to r.caps.map { it.name },
            "wan" to w?.let { mapOf("connected" to it.connected, "type" to it.type, "ip" to it.ip, "uptime" to it.uptimeSec, "dns" to it.dns, "down" to it.rxBytes, "up" to it.txBytes, "downNow" to it.downKbps, "upNow" to it.upKbps, "lineDown" to it.lineDownKbps, "lineUp" to it.lineUpKbps, "error" to it.lastError) })
    }

    /** The router's own answer, filled up from its open UPnP service where that knows more. */
    private fun line(r: RouterAdapter?): WanInfo? {
        val a = if (r != null && Cap.WAN in r.caps) try { r.wan() } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; null } else null
        if (a?.rxBytes != null) return a
        val host = settings().s("base")?.let { java.net.URL(it).host } ?: p.wifi().gateway ?: return a
        val u = openIgd(host)?.let { try { it.status() } catch (e: Exception) { null } } ?: return a
        return (a ?: WanInfo(u.connected)).let { WanInfo(it.connected ?: u.connected, it.type, it.ip ?: u.ip, it.uptimeSec ?: u.uptimeSec, it.dns, u.rx, u.tx, it.downKbps, it.upKbps, it.lineDownKbps ?: u.lineDownKbps, it.lineUpKbps ?: u.lineUpKbps, it.lastError ?: u.lastError) }
    }

    /** For a router that the app can't sign in to, but that counts the data of the whole home for everyone on its Wi-Fi. */
    private fun keep(): Obj = lock.withLock {
        val w = needWifi(); val i = w.gateway?.let { openIgd(it) }; if (i == null || i.status().rx == null) throw Problem("This router doesn't tell how much data the home uses.", "OTHER")
        if (used(settings()) && atHome(w) == false) go(homes.fresh())
        if (settings().s("family") == null) { set("openOnly" to true, "model" to named(i, w), "homeSsid" to w.ssid, "homeGateway" to w.gateway); countOpen() }
        open()
    }
    private fun named(i: Igd, w: WifiNow) = guess(lastFound?.takeIf { java.net.URL(it.base).host == w.gateway }, i, w).let { g -> if (g.brand != null) listOfNotNull(g.brand, g.model).joinToString(" ") else i.model ?: "" }.ifEmpty { "Router" }.take(60)
    private fun open(): Obj { val w = p.wifi(); val i = w.gateway?.let { openIgd(it) }?.status() ?: return mapOf("answers" to false); return mapOf("answers" to true, "connected" to i.connected, "uptime" to i.uptimeSec, "down" to i.rx, "up" to i.tx, "lineDown" to i.lineDownKbps, "lineUp" to i.lineUpKbps) }
    private fun countOpen() {
        val s = settings(); if (s.b("openOnly") != true || atHome(p.wifi()) != true) return
        val i = p.wifi().gateway?.let { openIgd(it) }?.status() ?: return; if (i.rx != null) tracker.usage(listOf(Triple("wan", listOf(i.rx, i.tx, null), i.uptimeSec)), p.now())
    }

    // Devices

    private fun gap() = ((settings().l("minutes") ?: 5) * 2 + 6) * 60_000

    private fun look(r: RouterAdapter): Pair<List<Device>, List<Device>> {
        val now = p.now(); val list = r.devices(); val fresh = tracker.devices(list, now, gap())
        val wan = line(r)
        val rows = list.filter { it.online }.map { Triple(it.mac, listOf(it.rxBytes, it.txBytes, it.totalBytes), it.connectedSec) } + (if (wan?.rxBytes != null) listOf(Triple("wan", listOf(wan.rxBytes, wan.txBytes, null), wan.uptimeSec)) else emptyList())
        tracker.usage(rows, now)
        return list to fresh
    }

    private fun devices(): Obj = withRouter { r ->
        val (list, _) = look(r); val me = p.wifi().ip; val now = p.now(); val today = tracker.day(now); val known = tracker.known()
        val blocked = if (Cap.BLOCKED_LIST in r.caps) try { r.blocked().map { it.mac }.toSet() } catch (e: RouterException) { if (e.code == RouterException.Code.SESSION) throw e; null } else null
        val used = tracker.summary(today, today).objs("devices").associateBy { it.s("mac") }
        fun row(m: String, d: Device?): Obj {
            val k = known[m] ?: emptyMap(); val host = d?.name ?: k.s("host"); val v = tracker.vendor(m); val kind = k.s("kind") ?: Tracker.kind(host, v)
            return mapOf("mac" to m, "name" to (k.s("name") ?: host), "own" to (k.s("name") != null), "host" to host, "vendor" to v, "kind" to kind, "private" to privateMac(m), "ip" to (d?.ip ?: k.s("ip")), "online" to (d?.online == true), "wired" to (d?.wired ?: k.b("wired")), "band" to (d?.band ?: k.s("band")), "ssid" to d?.ssid, "signal" to d?.signalDbm, "link" to d?.linkMbps, "since" to d?.connectedSec,
                "downNow" to d?.downKbps, "upNow" to d?.upKbps, "today" to used[m]?.l("total"), "blocked" to (d?.blocked ?: blocked?.contains(m)), "self" to (me != null && d?.ip == me), "trusted" to (k.b("trusted") == true), "new" to (k.b("new") == true && k.b("trusted") != true), "first" to k.l("first"), "last" to k.l("last"), "note" to k.s("note"), "rules" to tracker.list("rules").count { it.s("mac") == m && it.b("on") != false })
        }
        val here = list.map { row(it.mac, it) }; val seen = list.map { it.mac }.toSet()
        val gone = known.filter { it.key !in seen && (it.value.l("last") ?: 0) > now - 30L * 86400_000 }.map { row(it.key, null) }
        mapOf("list" to (here + gone), "caps" to r.caps.map { it.name }, "at" to now, "canCount" to (Cap.DEVICE_USAGE in r.caps), "whyNoBlock" to r.why(Cap.BLOCK))
    }

    private fun history(m: String, days: Int): Obj {
        val now = p.now(); val to = tracker.day(now); val from = to.minusDays(days - 1L); val k = tracker.known()[m] ?: emptyMap()
        return mapOf("mac" to m, "first" to k.l("first"), "last" to k.l("last"), "sessions" to tracker.sessions(m, from.atStartOfDay(zone()).toInstant().toEpochMilli()).map { listOf(it.first, it.second) },
            "days" to (0 until days).map { i -> val d = from.plusDays(i.toLong()); val u = tracker.used(m, d); mapOf("day" to d.toString(), "minutes" to tracker.minutes(m, d, now), "down" to u[0], "up" to u[1], "total" to u[2]) })
    }

    private fun block(m: String, name: String?, sure: Boolean) = withRouter { r ->
        if (Cap.BLOCK !in r.caps) throw Problem(r.why(Cap.BLOCK) ?: "This router doesn't let the app block devices. Open the router's own page to do it there.", "UNSUPPORTED")
        val d = r.devices().firstOrNull { it.mac == m }; val w = p.wifi()
        if (d?.ip != null && d.ip == w.ip) throw Problem("That is this phone. Blocking it would lock you out.", "SELF")
        if (d?.ip != null && d.ip == w.gateway) throw Problem("That is the router itself.", "SELF")
        if (d == null && !sure) throw Problem("That device isn't in the router's list now", "ASK")
        val n = tracker.known()[m]?.s("name") ?: name ?: d?.name
        r.block(m, n); log("Blocked ${n ?: m}", null, null, mapOf("method" to "device.unblock", "args" to mapOf("mac" to m)))
    }
    private fun unblock(m: String) = withRouter { r ->
        val listed = tracker.known()[m]?.s("name") ?: tracker.known()[m]?.s("host") ?: if (Cap.BLOCKED_LIST in r.caps) r.blocked().firstOrNull { it.mac == m }?.name else null
        r.unblock(m); val n = listed ?: m
        if (m in ruleBlocks()) { setRuleBlocks(ruleBlocks() - m); set("freed" to (freed() + m).toList()) } // it stays free until that rule's time is over
        log("Unblocked $n", null, null, mapOf("method" to "device.block", "args" to mapOf("mac" to m, "sure" to true)))
    }

    // Wi-Fi settings of the router

    private fun networks(): Obj = withRouter { r ->
        val n = if (Cap.WIFI in r.caps) r.networks() else emptyList(); val ra = try { r.radios() } catch (e: RouterException) { if (e.code == RouterException.Code.UNSUPPORTED) emptyList() else throw e }
        set("netNames" to n.map { it.ssid }.filter { it.isNotEmpty() }, "channels" to ra.filter { it.channels.isNotEmpty() }.associate { it.band to it.channels })
        mapOf("caps" to r.caps.map { it.name }, "networks" to n.map(::net), "radios" to ra.map { mapOf("id" to it.id, "band" to it.band, "enabled" to it.enabled, "channel" to it.channel, "auto" to it.autoChannel, "width" to it.widthMhz, "autoWidth" to it.autoWidth, "channels" to it.channels, "widths" to it.widths) })
    }
    private fun net(n: WifiNet): Obj = mapOf("id" to n.id, "ssid" to n.ssid, "band" to n.band, "enabled" to n.enabled, "guest" to n.guest, "hidden" to n.hidden, "security" to n.security, "clients" to n.clients, "wps" to n.wps, "password" to n.password, "radio" to n.radioId)

    private fun updateNetwork(a: Obj): Obj = withRouter { r ->
        val id = a.s("id") ?: ""; val old = r.networks().firstOrNull { it.id == id } ?: throw Problem("The router no longer has that network", "OTHER")
        val c = WifiChange(a.b("enabled"), a.s("ssid"), a.s("password"), a.b("hidden"), a.s("security"))
        c.ssid?.let { if (it.isBlank() || it.toByteArray().size > 32) throw Problem("A Wi-Fi name has 1 to 32 characters, and fewer in Arabic", "OTHER") }
        c.password?.let { if (it.length !in 8..63 || it.any { ch -> ch.code !in 32..126 }) throw Problem("A Wi-Fi password has 8 to 63 English letters, digits or signs", "OTHER") }
        val on = r.networks().filter { it.enabled && !it.guest }
        if (c.enabled == false && !old.guest && on.size == 1 && on[0].id == id && a.b("sure") != true) throw Problem("This is the only Wi-Fi that is on. Turning it off would disconnect this phone, and you'd need a cable to turn it back on.", "ASK")
        val back = LinkedHashMap<String, Any?>().apply { put("id", id); if (c.enabled != null) put("enabled", old.enabled); if (c.ssid != null) put("ssid", old.ssid); if (c.hidden != null) put("hidden", old.hidden); if (c.security != null) put("security", old.security) }
        val key = newId()
        // Kept before the change: afterwards the phone may be cut off.
        if (c.password != null && old.password != null) { p.setSecret("undo-$key", old.password); back["passwordFrom"] = "undo-$key" }
        val what = listOfNotNull(c.enabled?.let { if (it) "turned on" else "turned off" }, c.ssid?.let { "renamed to “$it”" }, c.password?.let { "new password" }, c.hidden?.let { if (it) "hidden" else "shown again" }, c.security?.let { "protection $it" }).joinToString(", ")
        val undo = if (c.password != null && old.password == null) null else mapOf("method" to "network.update", "args" to back)
        c.ssid?.let { set("netNames" to (ownNames() + it).toList()) } // the phone will come back under this name
        attempt("Wi-Fi “${old.ssid}”: $what", undo, key) { r.updateNetwork(id, c) }
    }

    private fun updateRadio(a: Obj): Obj = withRouter { r ->
        val id = a.s("id") ?: ""; val old = r.radios().firstOrNull { it.id == id } ?: throw Problem("The router no longer has that band", "OTHER")
        val c = RadioChange(a.l("channel")?.toInt(), a.l("width")?.toInt())
        val back = mapOf("id" to id, "channel" to if (c.channel == null) null else if (old.autoChannel == true) 0 else old.channel, "width" to if (c.widthMhz == null) null else if (old.autoWidth == true) 0 else old.widthMhz)
        fun t(n: Int?) = if (n == 0) "automatic" else n.toString()
        val what = listOfNotNull(c.channel?.let { "channel ${t(back["channel"] as Int?)} to ${t(it)}" }, c.widthMhz?.let { "width ${t(back["width"] as Int?)} to ${t(it)}" }).joinToString(", ")
        attempt("${old.band} GHz: $what", mapOf("method" to "radio.update", "args" to back), newId()) { r.updateRadio(id, c) }
    }

    /** Writes the way back down first. A change that can't be checked stays in the list as unsure. */
    private fun attempt(title: String, undo: Obj?, id: String, f: () -> Unit): Obj {
        scan = null
        return try { f(); log(title, "done", id, undo); mapOf("ok" to true) } catch (e: RouterException) {
            if (e.code == RouterException.Code.NETWORK) { log(title, "unsure", id, undo); release(); mapOf("ok" to true, "unsure" to true, "message" to e.message) } else { p.setSecret("undo-$id", null); throw e }
        }
    }
    private val ids = java.util.concurrent.atomic.AtomicInteger()
    private fun newId() = "${p.now()}-${ids.incrementAndGet()}"
    private fun log(title: String, state: String?, id: String?, undo: Obj?) = tracker.append("changes", mapOf("id" to (id ?: newId()), "at" to p.now(), "title" to title, "state" to (state ?: "done"), "undo" to undo), 100)

    private fun undo(id: String): Obj {
        val all = tracker.list("changes"); val c = all.firstOrNull { it.s("id") == id } ?: throw Problem("That change isn't in the list any more", "OTHER"); val u = c.o("undo") ?: throw Problem("The app doesn't know the old value, so it can't put it back", "OTHER")
        var args = u.o("args") ?: emptyMap()
        args.s("passwordFrom")?.let { args = args - "passwordFrom" + ("password" to (p.secret(it) ?: throw Problem("The old password is no longer saved", "OTHER"))) }
        val r = call(u.s("method")!!, args.filterValues { it != null })
        tracker.replace("changes", tracker.list("changes").map { if (it.s("id") == id) it + mapOf("undo" to null, "undone" to true) else it })
        return (r as? Obj) ?: mapOf("ok" to true)
    }

    // Usage and quota

    private fun period(today: LocalDate): Pair<LocalDate, LocalDate> {
        val day = (settings().l("quotaDay") ?: 1).toInt(); fun at(d: LocalDate) = d.withDayOfMonth(minOf(day, d.lengthOfMonth()))
        val s = at(today).let { if (it.isAfter(today)) at(today.minusMonths(1)) else it }; return s to at(s.plusMonths(1))
    }
    private fun quota(): Obj? {
        val s = settings(); val gb = s.d("quotaGb") ?: return null; val now = p.now(); val today = tracker.day(now); val (from, next) = period(today)
        val left0 = s.d("quotaLeftGb"); val at = s.l("quotaLeftAt")?.takeIf { !tracker.day(it).isBefore(from) }
        fun sum(a: LocalDate): Double { val x = tracker.summary(a, today); var t = 0.0; for (d in x.objs("days")) t += (d.l("wan") ?: d.l("devices") ?: 0) / 1e9; return t }
        // The typed figure is the provider's own. What the router counted since that day is taken off it.
        val counted = if (at != null) sum(tracker.day(at)) - (tracker.used("wan", tracker.day(at))[2] / 1e9) * hourPart(at) else sum(from)
        val left = (if (at != null && left0 != null) left0 else gb) - counted.coerceAtLeast(0.0); val days = java.time.temporal.ChronoUnit.DAYS.between(today, next).toInt().coerceAtLeast(1)
        return mapOf("gb" to gb, "left" to left.coerceAtLeast(0.0), "used" to (gb - left).coerceIn(0.0, gb), "from" to from.toString(), "renews" to next.toString(), "daysLeft" to days, "perDay" to left.coerceAtLeast(0.0) / days, "typed" to (at != null), "typedAt" to at, "day" to (s.l("quotaDay") ?: 1))
    }
    private fun hourPart(t: Long) = Instant.ofEpochMilli(t).atZone(zone()).toLocalTime().toSecondOfDay() / 86400.0

    private fun usage(days: Int): Obj {
        if (!demo) try { countOpen() } catch (e: Exception) { }
        val today = tracker.day(p.now()); val from = if (days <= 0) period(today).first else today.minusDays(days - 1L); val s = tracker.summary(from, today); val known = tracker.known()
        return s + mapOf("from" to from.toString(), "to" to today.toString(), "quota" to quota(), "caps" to caps().map { it.name }, "devices" to s.objs("devices").map { d -> val m = d.s("mac")!!; val k = known[m]; d + mapOf("name" to (k?.s("name") ?: k?.s("host")), "vendor" to tracker.vendor(m), "kind" to (k?.s("kind") ?: Tracker.kind(k?.s("host"), tracker.vendor(m)))) })
    }

    // Rules: bedtime, daily time and daily data

    private fun saveRule(a: Obj): Obj {
        val m = macArg(a); val kind = a.s("kind"); val id = a.s("id") ?: "r${p.now()}"
        val r = LinkedHashMap<String, Any?>(mapOf("id" to id, "mac" to m, "kind" to kind, "on" to (a.b("on") != false), "action" to (if (a.s("action") == "alert") "alert" else "block")))
        when (kind) {
            "bedtime" -> { val f = time(a.s("from")); val t = time(a.s("to")); if (f == null || t == null || f == t) throw Problem("Set two different times", "OTHER"); r["from"] = f.toString(); r["to"] = t.toString(); r["days"] = (a.a("days")?.mapNotNull { (it as? Number)?.toInt() } ?: (1..7).toList()).ifEmpty { throw Problem("Choose at least one day", "OTHER") } }
            "minutes" -> r["limit"] = (a.l("limit") ?: 0).also { if (it !in 5..1440) throw Problem("Choose between 5 minutes and 24 hours", "OTHER") }
            "mb" -> r["limit"] = (a.l("limit") ?: 0).also { if (it !in 10..1_000_000) throw Problem("Choose at least 10 MB", "OTHER") }
            else -> throw Problem("Unknown rule", "OTHER")
        }
        tracker.replace("rules", tracker.list("rules").filter { it.s("id") != id } + r); return r
    }
    private fun time(s: String?): LocalTime? = try { s?.let { LocalTime.parse(it) } } catch (e: Exception) { null }
    private fun ruleBlocks(): Set<String> = (settings()["ruleBlocks"] as? List<*>)?.map { it.toString() }?.toSet() ?: emptySet()
    private fun setRuleBlocks(s: Set<String>) = set("ruleBlocks" to s.toList())
    private fun freed(): Set<String> = (settings()["freed"] as? List<*>)?.map { it.toString() }?.toSet() ?: emptySet()

    fun active(r: Obj, now: Long): Boolean {
        if (r.b("on") == false) return false
        val m = r.s("mac")!!; val z = Instant.ofEpochMilli(now).atZone(zone())
        return when (r.s("kind")) {
            "bedtime" -> {
                val f = time(r.s("from"))!!; val t = time(r.s("to"))!!; val n = z.toLocalTime(); val days = r.a("days")?.map { (it as Number).toInt() } ?: (1..7).toList()
                fun on(d: DayOfWeek) = d.value in days
                // A night that began yesterday belongs to yesterday.
                if (f < t) n >= f && n < t && on(z.dayOfWeek) else n >= f && on(z.dayOfWeek) || n < t && on(z.dayOfWeek.minus(1))
            }
            "minutes" -> tracker.minutes(m, z.toLocalDate(), now) >= (r.l("limit") ?: Long.MAX_VALUE)
            "mb" -> tracker.used(m, z.toLocalDate())[2] / 1_000_000 >= (r.l("limit") ?: Long.MAX_VALUE)
            else -> false
        }
    }

    private fun applyRules(r: RouterAdapter, now: Long) {
        val rules = tracker.list("rules"); if (rules.isEmpty() && ruleBlocks().isEmpty()) return
        val on = rules.filter { active(it, now) }; val known = tracker.known(); fun name(m: String) = known[m]?.s("name") ?: known[m]?.s("host") ?: m
        val want = on.filter { it.s("action") != "alert" }.map { it.s("mac")!! }.toSet()
        for (a in on) if (a.s("action") == "alert") { val k = "told-${a.s("id")}"; val d = tracker.day(now).toString(); if (settings().s(k) != d) { set(k to d); p.notify(k, "${name(a.s("mac")!!)} reached its limit", if (a.s("kind") == "mb") "It has used ${(a.l("limit") ?: 0)} MB today." else "It has been online for ${(a.l("limit") ?: 0)} minutes today.") } }
        val free = freed().filter { it in want }.toSet(); if (free != freed()) set("freed" to free.toList())
        if (Cap.BLOCK !in r.caps) return
        val mine = ruleBlocks().toMutableSet(); val now0 = try { r.blocked().map { it.mac }.toSet() } catch (e: RouterException) { if (e.code == RouterException.Code.UNSUPPORTED) emptySet() else throw e }
        for (m in want - free) if (m !in now0) { r.block(m, name(m)); mine += m; setRuleBlocks(mine); p.notify("rule-$m", "${name(m)} is paused", "Its limit or bedtime started.") }
        for (m in mine.toList()) if (m !in want) { if (m in now0) r.unblock(m); mine -= m; setRuleBlocks(mine); p.notify("rule-$m", "${name(m)} is back online", "Its limit or bedtime is over.") }
    }

    // The watch, run every few minutes while the phone is at home

    fun watch(): Obj { val r = watchHome(); if (!demo && phone.wifi().connected) try { updates.look() } catch (e: Exception) { }; return r }
    private fun watchHome(): Obj {
        settle()
        val now = p.now(); val w = p.wifi(); val s = settings()
        // Many homes and cafes share the same router address, so without the name nobody knows where the phone is.
        if (w.connected && w.ssid == null && !demo) { set("watchNote" to "noname"); return mapOf("home" to null) }
        if (atHome(w) != true) { set("watchNote" to "away"); return mapOf("home" to false) }
        val net = p.ping("1.1.1.1", 2).any { it != null } || p.ping("8.8.8.8", 2).any { it != null } || p.resolve("www.google.com") != null
        tracker.internet(net, now, gap())?.let { (k, o) ->
            if (s.b("alertOutage") != false) { val min = ((now - (o.l("start") ?: now)) / 60000); if (k == "up" && min >= 1) p.notify("internet", "The internet is back", if (o.b("about") == true) "It was down for a while." else "It was down for about $min minutes.") else if (k == "down") p.notify("internet", "The internet is down", "Your Wi-Fi works, but nothing comes back from the internet.") }
        }
        var note = "ok"
        if (s.b("openOnly") == true) try { countOpen() } catch (e: Exception) { note = "The router didn't tell its counters" }
        if (s.s("family") != null) try {
            withRouter { r ->
                val (_, fresh) = look(r)
                if (s.b("alertNew") != false) for (d in fresh.take(5)) p.notify("new-${d.mac}", "New device on your Wi-Fi", (d.name ?: tracker.vendor(d.mac) ?: "A device without a name") + (d.ip?.let { " ($it)" } ?: "") + ". Open the app to mark it as yours or block it.")
                applyRules(r, now)
            }
        } catch (e: RouterException) { note = e.message ?: "problem" } catch (e: Problem) { note = e.message ?: "problem" }
        val q = quota()
        if (q != null && s.b("alertQuota") != false) { val left = (q.d("left") ?: 0.0) / (q.d("gb") ?: 1.0); val step = if (left <= 0.02) "0" else if (left <= 0.1) "10" else if (left <= 0.2) "20" else null; val k = "${q.s("from")}-$step"; if (step != null && settings().s("quotaTold") != k) { set("quotaTold" to k); p.notify("quota", if (step == "0") "Your internet quota is almost gone" else "Less than $step% of your quota is left", "About ${Math.round(q.d("left")!!)} GB for ${q.l("daysLeft")} days.") } }
        set("lastWatch" to now, "watchNote" to note)
        return mapOf("home" to true, "internet" to net, "note" to note)
    }

    // Advice, checks and jobs

    private fun tips(a: Obj): Obj {
        val w = p.wifi(); val s = if (w.connected) fresh() else null; val gate = w.gateway
        var nets: List<WifiNet>? = null; var radios: List<Radio>? = null; var unknown: Int? = null
        val ready = settings().let { it.s("family") != null && it.b("badPassword") != true } && (adapter != null || password != null || p.secret("router") != null)
        if (ready) try { withRouter { r -> if (Cap.WIFI in r.caps) nets = r.networks(); radios = try { r.radios() } catch (e: RouterException) { null }; unknown = r.devices().count { it.online && tracker.known()[it.mac]?.b("trusted") != true && it.ip != w.ip } } } catch (e: Exception) { }
        val own = mine(w, ownNames() + (nets?.map { it.ssid } ?: emptyList())); val band = Channels.band(w.freq); val me = s?.list?.filter { own(it) && Channels.band(it.freq) == band }?.maxByOrNull { it.rssi }
        val pick = if (band != null && s != null && s.list.isNotEmpty()) Channels.pick(band, Channels.of(w.freq!!), s.list, own, me?.width ?: 20, radios?.firstOrNull { it.band == band }?.channels?.ifEmpty { null } ?: offered(band)) else null
        val ports = if (demo) mapOf(23 to true, 21 to false, 443 to true) else if (gate != null && w.connected) { val r = java.util.concurrent.ConcurrentHashMap<Int, Boolean>(); listOf(21, 23, 443).map { port -> thread(isDaemon = true) { r[port] = local.port(gate, port) } }.forEach { it.join(1500) }; r } else null
        val upnp = if (demo) true else if (gate != null && w.connected) openIgd(settings().s("base")?.let { java.net.URL(it).host } ?: gate) != null else null
        val list = Advisor.tips(Advisor.Input(w, s, pick, me?.width, nets, radios, caps(), a.o("map"), ports, upnp, ports?.get(443)?.let { it || settings().s("base")?.startsWith("https") == true }, unknown, outages7(), ready))
        return mapOf("tips" to list.map { mapOf("id" to it.id, "level" to it.level, "title" to it.title, "why" to it.why, "steps" to it.steps, "action" to it.action) }, "signedIn" to ready, "scan" to (s != null && s.list.isNotEmpty()), "at" to p.now())
    }

    private class Job { @Volatile var running = true; @Volatile var text = ""; @Volatile var value: Double? = null; @Volatile var result: Any? = null; @Volatile var error: String? = null; fun view(): Obj = mapOf("running" to running, "text" to text, "value" to value, "result" to result, "error" to error) }
    private val jobs = java.util.concurrent.ConcurrentHashMap<String, Job>()
    private fun job(name: String, f: ((String, Double?) -> Unit) -> Any?): Obj {
        if (jobs[name]?.running == true) return mapOf("ok" to true)
        val j = Job(); jobs[name] = j
        thread(isDaemon = true) { try { j.result = f { t, v -> j.text = t; j.value = v } } catch (e: Problem) { j.error = e.message } catch (e: RouterException) { j.error = e.message } catch (e: Exception) { j.error = "That didn't work. Try again." } finally { j.running = false } }
        return mapOf("ok" to true)
    }

    private fun diagnose(say: (String, Double?) -> Unit): Obj {
        val w = needWifi(); say("Checking the Wi-Fi", 10.0)
        val s = fresh(); val own = mine(w, ownNames()); val band = Channels.band(w.freq); val pick = if (band != null && s != null && s.list.isNotEmpty()) Channels.pick(band, Channels.of(w.freq!!), s.list, own, 20, offered(band)) else null
        say("Asking the router", 30.0); val router = w.gateway?.let { p.ping(it, 12) } ?: emptyList()
        say("Asking the internet", 50.0); var net = p.ping("1.1.1.1", 10); if (net.all { it == null }) net = p.ping("8.8.8.8", 5)
        say("Looking up a website", 70.0); val dns = p.resolve("www.wikipedia.org") ?: p.resolve("www.google.com")
        say("Looking for a busy device", 85.0)
        var busy: Pair<String, Long>? = null; var line: Long? = null; var down: Boolean? = null
        if (settings().s("family") != null) try { withRouter { r -> val (l, _) = look(r); val k = tracker.known(); busy = l.filter { it.downKbps != null || it.upKbps != null }.maxByOrNull { (it.downKbps ?: 0) + (it.upKbps ?: 0) }?.let { (k[it.mac]?.s("name") ?: it.name ?: "A device without a name") to (it.downKbps ?: 0) + (it.upKbps ?: 0) }?.takeIf { it.second > 200 }; val wan = line(r); line = wan?.lineDownKbps; down = wan?.connected?.let { !it } } } catch (e: Exception) { }
        val f = Advisor.Facts(w, router, net, dns, pick, null, busy, line, down); val st = Advisor.steps(f)
        return mapOf("at" to p.now(), "steps" to st.map { mapOf("id" to it.id, "title" to it.title, "value" to it.value, "level" to it.level, "detail" to it.detail) }, "verdict" to Advisor.verdict(f, st))
    }

    private fun speed(full: Boolean, say: (String, Double?) -> Unit): Obj {
        val w = needWifi()
        if (demo) { for (i in 1..12) { say(if (i < 8) "Measuring download" else "Measuring upload", if (i < 8) 20.0 + i * 3 else 7.5); Thread.sleep(250) }; return mapOf("at" to p.now(), "down" to 41.2, "up" to 7.6, "ping" to 27.0, "loaded" to 96.0, "bytes" to 24_000_000, "band" to "2.4", "rssi" to w.rssi, "ssid" to w.ssid).also { tracker.append("speed", it, 200) } }
        val r = Speed(p, speedBase).run(if (full) 100_000_000 else 20_000_000, if (full) 40_000_000 else 6_000_000, 8, w.gateway, say)
        if (r.error != null) throw Problem(r.error, "NETWORK")
        val idle = Advisor.stats(r.idle); val load = Advisor.stats(r.loaded)
        val row = mapOf("at" to p.now(), "down" to r.downMbps, "up" to r.upMbps, "ping" to if (idle.none) null else idle.mid, "loaded" to if (load.none) null else load.mid, "bytes" to r.usedBytes, "band" to Channels.band(w.freq), "rssi" to w.rssi, "ssid" to w.ssid)
        tracker.append("speed", row, 200); return row
    }

    // The report for adding support for a router. Only listed facts go in: no names, addresses, passwords or serial numbers.

    private fun report(): Obj {
        if (demo) return mapOf("text" to "This is the demo, so there is no router to check.\n\nJoin your home Wi-Fi and leave the demo to make a real report.", "family" to null)
        val w = p.wifi(); val b = StringBuilder(); fun l(k: String, v: Any?) { b.append(k).append(": ").append(v ?: "not known").append('\n') }
        val f = w.gateway?.let { g -> find?.invoke(g) ?: Families.find(settings().s("base")?.takeIf { atHome(w) != false }?.let { java.net.URL(it).host } ?: g, p::open) }
        b.append("Router check, Router Assistant $VERSION\n\n"); val i = w.gateway?.let { openIgd(it) }
        val g = guess(f, i, w); l("Best guess", if (g.brand == null) "brand not known" + (g.model?.let { ", model $it" } ?: "") else listOfNotNull(g.brand, g.model).joinToString(" ") + ", " + mapOf("sure" to "almost sure", "likely" to "likely", "maybe" to "only a hint")[g.sure])
        if (g.chip != null) l("Its chip or software is from", g.chip + ", which isn't the brand")
        g.clues.distinctBy { it.from + it.text }.take(12).forEach { l("  " + it.from, it.text) }
        if (w.bssid == null) b.append("  Android hid the Wi-Fi's address. With location allowed, the app can name its maker.\n") else if (g.clues.none { it.from.startsWith("The maker of") }) l("  The maker of its Wi-Fi address", "not in the app's list" + if (privateMac(w.bssid)) ", made up by the router" else ", starts with ${w.bssid.take(8)}")
        b.append('\n')
        l("Kind", f?.family?.let { "${it.label} (${f.match!!.confidence}%: ${f.match.evidence})" } ?: if (f?.reachable == true) "not recognised" else "no answer: ${f?.error}")
        f?.others?.forEach { l("Also possible", it.first.label) }
        if (f?.onePage == true && f.family == null) b.append("Every address gave the same page, so the app can't tell which router this is. It may be a notice, a sign-in page of the Wi-Fi, or another box than your router.\n")
        val name = w.ssid; val before = settings().s("checkedOn"); l("Same Wi-Fi as the last check", if (name == null) "can't tell, Android hides its name from the app" else if (before == null) "this is the first" else if (name == before) "yes" else "no"); if (name != null) set("checkedOn" to name)
        l("Page", f?.base?.substringBefore(":")); f?.clues?.forEach { b.append("  ").append(hide(it)).append('\n') }
        l("UPnP", if (i == null) "no answer" else "answers"); if (i != null) i.status().let { l("  counts data", it.rx != null); l("  says connected", it.connected) }
        f?.log?.forEach { b.append("  ").append(it).append('\n') }
        if (f != null && f.reachable && f.family == null) Families.study(f.base, p::open).let { if (it.isNotEmpty()) { b.append("Services its files name\n"); it.forEach { s -> b.append("  ").append(s).append('\n') } } }
        lastTry?.let { b.append("\nLast sign-in failed\n"); it.forEach { s -> b.append("  ").append(s).append('\n') } }
        try {
            withRouter { r ->
                val n = try { r.info() } catch (e: RouterException) { null }; b.append("\nSigned in\n"); l("Model", n?.model); l("Hardware", n?.hardware); l("Firmware", n?.firmware); l("Offers", r.caps.joinToString(", ") { it.name })
                fun tryIt(k: String, g: () -> Any?) = l(k, try { g() } catch (e: RouterException) { "failed (${e.code}): ${e.message}" })
                tryIt("Devices") { val d = r.devices(); "${d.size}, online ${d.count { it.online }}, with counters ${d.count { it.rxBytes != null || it.totalBytes != null }}, with speed ${d.count { it.downKbps != null }}, with signal ${d.count { it.signalDbm != null }}, by cable ${d.count { it.wired == true }}" }
                if (Cap.WAN in r.caps) tryIt("Line") { r.wan().let { "connected ${it.connected}, type ${it.type}, counters ${it.rxBytes != null}, line speed ${it.lineDownKbps}/${it.lineUpKbps}" } }
                if (Cap.WIFI in r.caps) tryIt("Networks") { r.networks().joinToString("; ") { "${it.band} GHz ${if (it.enabled) "on" else "off"} ${it.security} guest ${it.guest} password readable ${it.password != null}" } }
                tryIt("Bands") { r.radios().joinToString("; ") { "${it.band} GHz channel ${it.channel} auto ${it.autoChannel} width ${it.widthMhz} offers ${it.channels}" } }
                if (Cap.BLOCKED_LIST in r.caps) tryIt("Blocked list") { "${r.blocked().size} entries" }
                r.facts().forEach { b.append("  ").append(it).append('\n') }
                b.append("Requests\n"); http?.log?.forEach { b.append("  ").append(it).append('\n') }
            }
        } catch (e: Problem) { l("\nSigned in", "no") } catch (e: RouterException) { l("\nSign-in", "failed (${e.code})") }
        return mapOf("text" to b.toString().lines().joinToString("\n") { if (it.startsWith("Firmware: ")) it else hide(it) }, "family" to f?.family?.label)
    }
    private fun hide(s: String): String {
        var t = s.replace(Regex("(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}"), "<address>").replace(Regex("\\b(?!10\\.|192\\.168\\.|127\\.)(\\d{1,3}\\.){3}\\d{1,3}\\b")) { if (it.value.split(".").all { n -> n.toInt() < 256 } && !Regex("[Vv]\\d*$").containsMatchIn(s.substring(0, it.range.first))) "<ip>" else it.value }
        for (n in ownNames() + listOfNotNull(p.wifi().ssid)) if (n.length > 2) t = t.replace(n, "<wifi name>")
        return t
    }

    private fun restore(a: Obj): Obj {
        val b = a.o("backup") ?: throw Problem("That file isn't a backup of this app", "OTHER"); if (b.s("app") != "Router Assistant") throw Problem("That file isn't a backup of this app", "OTHER")
        val data = b.o("data") ?: emptyMap(); var n = 0
        for ((k, v) in data) if (v is String && Regex("[A-Za-z0-9_/-]{1,80}").matches(k) && k != Homes.NOW && k != Updates.KEY) { try { Json.parse(v) } catch (e: JsonException) { continue }; if (k.endsWith("settings")) { val keep = homes.settings(k.substringBefore("/", "")); phone.write(k, Json.str(Json.obj(v) + keep.filterKeys { it in setOf("family", "base", "user", "remember", "monitor", "caps") })) } else phone.write(k, v); n++ }
        return mapOf("ok" to true, "count" to n)
    }

    fun close() { lock.withLock { release() }; clock.shutdownNow() }
}

/** Turns a call from the screens into JSON, with errors that can be shown as they are. */
fun Engine.json(method: String, args: String): String = try { Json.str(mapOf("ok" to call(method, if (args.isBlank()) emptyMap() else Json.obj(args)))) } catch (e: Engine.Problem) { Json.str(mapOf("error" to e.message, "code" to e.code)) } catch (e: RouterException) { Json.str(mapOf("error" to e.message, "code" to e.code.name)) } catch (e: Exception) { Json.str(mapOf("error" to "Something went wrong in the app (${e.javaClass.simpleName}).", "code" to "BUG", "where" to e.stackTrace.firstOrNull { it.className.startsWith("ra.") }?.toString())) }
