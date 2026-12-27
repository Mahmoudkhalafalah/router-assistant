package ra

import ra.router.*
import ra.sim.*
import java.time.LocalDate
import java.time.ZoneId
import kotlin.test.*

class EngineTest {
    private fun phone(sim: Sim) = FakePhone(sim.base.removePrefix("http://"))
    private fun engine(p: FakePhone) = Engine(p, zone = { ZoneId.of("Africa/Cairo") }, find = { h -> Families.find(h, p::open) })
    @Suppress("UNCHECKED_CAST") private fun Engine.o(m: String, vararg a: Pair<String, Any?>) = call(m, mapOf(*a)) as Obj
    @Suppress("UNCHECKED_CAST") private fun Engine.l(m: String, vararg a: Pair<String, Any?>) = call(m, mapOf(*a)) as List<Obj>
    private fun Engine.signIn(family: String, pass: String = "test-pass-1", remember: Boolean = true, user: String? = null) { val f = o("router.find"); assertEquals(family, f["family"], "found ${f["label"]}"); o("router.login", "family" to family, "password" to pass, "remember" to remember, "user" to user) }

    /** Every simulated router must be recognised as itself, without a sign-in or a change. */
    @Test fun recognisesEachRouter() {
        val sims: List<Pair<String, () -> Sim>> = listOf("zte-new" to { ZteNewSim() }, "zte-new" to { ZteNewSim(cousin = true) }, ZteVueFamily.id to { ZteVueSim() }, ZteOldFamily.id to { ZteOldSim() }, HuaweiHomeFamily.id to { HuaweiHomeSim() }, HuaweiHomeFamily.id to { HuaweiHomeSim(newer = true) },
            HuaweiMobileFamily.id to { HuaweiMobileSim() }, TpLinkArcherFamily.id to { TpLinkArcherSim(LuciKind.CLASSIC) }, TpLinkArcherFamily.id to { TpLinkArcherSim(LuciKind.SG) }, OpenWrtFamily.id to { OpenWrtSim() }, MikroTikFamily.id to { MikroTikSim() }, XiaomiFamily.id to { XiaomiSim() }, FiberHomeFamily.id to { FiberHomeSim() }, HuaweiFiberFamily.id to { HuaweiFiberSim() }, RealtekDslFamily.id to { RealtekDslSim() }, FiberHomeFamily.id to { FiberHomeSim(profile = "ALGERIA_TELECOM", model = "HG6145F1") }) + GdprSimKind.values().map { k -> TpLinkGdprFamily.id to { TpLinkGdprSim(k) } }
        for ((id, make) in sims) make().use { s -> val f = Families.find(s.base.removePrefix("http://")) { it.openConnection() as java.net.HttpURLConnection }; assertEquals(id, f.family?.id, "${s.javaClass.simpleName} others=${f.others.map { it.first.id }}") }
    }

    /** The same path that a person takes, on each router: find, sign in, look, advice, report. */
    @Test fun wholePathOnEachRouter() {
        val sims: List<Triple<String, String?, () -> Sim>> = listOf(Triple("zte-new", null) { ZteNewSim() }, Triple(ZteVueFamily.id, null) { ZteVueSim() }, Triple(ZteOldFamily.id, null) { ZteOldSim() }, Triple(HuaweiHomeFamily.id, null) { HuaweiHomeSim() }, Triple(HuaweiMobileFamily.id, null) { HuaweiMobileSim() },
            Triple(TpLinkArcherFamily.id, null) { TpLinkArcherSim() }, Triple(TpLinkGdprFamily.id, null) { TpLinkGdprSim(GdprSimKind.values().first()) }, Triple(OpenWrtFamily.id, null) { OpenWrtSim() }, Triple(MikroTikFamily.id, null) { MikroTikSim() }, Triple(XiaomiFamily.id, null) { XiaomiSim() }, Triple(FiberHomeFamily.id, "owner") { FiberHomeSim() }, Triple(FiberHomeFamily.id, "owner") { FiberHomeSim(account = 2) }, Triple(HuaweiFiberFamily.id, "owner") { HuaweiFiberSim() }, Triple(RealtekDslFamily.id, "owner") { RealtekDslSim() })
        for ((id, user, make) in sims) make().use { s ->
            val e = engine(phone(s)); try {
                e.signIn(id, user = user)
                val st = e.o("router.status"); assertNotNull(st["caps"], id)
                val d = e.o("devices.list").objs("list"); assertTrue(d.count { it.b("online") == true } > 0, "$id has devices")
                e.o("networks.list"); assertTrue(e.o("tips.list").objs("tips").isNotEmpty(), id)
                val r = e.o("report.make").s("text")!!
                assertTrue("Signed in" in r, "$id\n$r")
                for (bad in listOf("test-pass-1", "بيت") + d.mapNotNull { it.s("mac") } + d.mapNotNull { it.s("host") }.filter { it.length > 3 }) assertFalse(bad in r, "$id report shows $bad\n$r")
                assertFalse(Json.str(e.o("backup.make")).contains("test-pass-1"))
            } finally { e.close() }
        }
    }

    /** The ordinary account of this router has no blocking page. The app says so, and never asks the router for it. */
    @Test fun saysWhyBlockingIsMissing(): Unit = FiberHomeSim().use { s ->
        val e = engine(phone(s)); e.signIn(FiberHomeFamily.id, user = "owner")
        assertTrue("administrator" in e.o("devices.list").s("whyNoBlock")!!); assertTrue("administrator" in assertFailsWith<Engine.Problem> { e.o("device.block", "mac" to "3C:5A:B4:00:00:10") }.message!!)
        val r = e.o("report.make").s("text")!!; assertTrue("Account: ordinary" in r && "EG_TELECOM" in r && "Fields of a device: HostName" in r && "ajaxmethod=get_lan_status" in r, r); for (bad in listOf("FHTT", "owner", "02:00:5E")) assertFalse(bad in r, r)
        assertEquals(0, s.trespass); assertTrue(s.writes.isEmpty()); e.close()
    }

    /** The report has to tell which kind of page a router has, without what is in it. */
    @Test fun reportOfAnUnknownRouter(): Unit = object : Sim() { override fun handle(r: SimRequest) = when (r.path) {
        "/" -> SimReply("<html><head><title>x</title><script src=js/app.1a2b.js></script></head><body><div id=\"app\">Serial FHTT99999999</div></body></html>")
        "/js/app.1a2b.js" -> SimReply("const a='/api/v9/state';f(\"get_line_state\",'SECRETWORD')", type = "application/javascript")
        "/api/system/deviceinfo" -> SimReply("{\"zz\":\"FHTT99999999\",\"025E00000001\":1}"); else -> SimReply("", 404) } }.use { s ->
        val e = engine(phone(s)); val r = e.o("report.make").s("text")!!; e.close()
        for (x in listOf("not recognised", "file: js/app.1a2b.js", "part: app", "app.1a2b.js: /api/v9/state", "app.1a2b.js: get_line_state")) assertTrue(x in r, "$x\n$r"); for (x in listOf("FHTT", "SECRETWORD", "025E")) assertFalse(x in r, "$x\n$r")
    }
    @Test fun reportSaysWhenItCannotTell(): Unit = object : Sim() { override fun handle(r: SimRequest) = SimReply("<html><body>Notice</body></html>") }.use { s ->
        val p = phone(s); val e = engine(p); fun r() = e.o("report.make").s("text")!!
        r().let { assertTrue("can't tell which router" in it && "last check: this is the first" in it, it); assertFalse("Home" in it, it) }; assertTrue("last check: yes" in r())
        p.now = p.now.copy(ssid = "Cafe"); r().let { assertTrue("last check: no" in it, it); assertFalse("Cafe" in it, it) }; p.now = p.now.copy(ssid = null); assertTrue("hides its name" in r()); assertEquals(true, e.o("router.find")["onePage"]); e.close()
    }
    /** Without a sign-in, such a router still tells how much the whole home uses. */
    @Test fun countsOnAnUnknownRouter(): Unit = UnknownSim().use { s -> HuaweiFiberSim().use { known ->
        var at: Sim = s; val p = object : FakePhone("192.168.1.1") { override fun open(url: java.net.URL) = java.net.URL((if (url.port > 0) "http://127.0.0.1:${url.port}" else at.base) + url.file).openConnection() as java.net.HttpURLConnection }
        val e = Engine(p, zone = { ZoneId.of("Africa/Cairo") }, find = { h -> Families.find(h, p::open) }, gate = { h -> if (at === s) s.gate(p::open)(h) else null })
        val f = e.o("router.find"); assertNull(f["family"]); assertEquals("ADSL Modem", f["model"]); assertEquals(true, f["counts"]); assertEquals(false, (e.o("state")["router"] as Obj)["open"])
        val r = e.o("report.make").s("text")!!; assertTrue("service (maker): ACME CORP." in r.lines().take(8).joinToString("\n") && "Best guess: ACME CORP. X1, only a hint" in r && "leads to: /start.html" in r && "start.html: goform/enter" in r, r); assertFalse("12345678" in r, r)
        e.o("router.keep"); (e.o("state")["router"] as Obj).let { assertEquals(true, it["open"]); assertEquals(false, it["set"]); assertEquals("ACME CORP. X1", it["model"]) }
        p.time += 60_000; s.down += 300_000_000; assertEquals(300_000_000L, e.o("usage.get", "days" to 7).objs("days").sumOf { it.l("wan") ?: 0 }); p.time += 300_000; s.down += 100_000_000; e.watch(); assertEquals(400_000_000L, e.o("usage.get", "days" to 7).objs("days").sumOf { it.l("wan") ?: 0 }); assertEquals(true, e.o("router.open")["connected"])
        // Another Wi-Fi: nothing is counted there, and a router there becomes a home of its own.
        at = known; p.now = p.now.copy(ssid = "Second"); e.o("usage.get"); e.signIn(HuaweiFiberFamily.id, user = "owner"); assertEquals(2, e.o("state").objs("homes").size); assertEquals(0L, e.o("usage.get", "days" to 7).objs("days").sumOf { it.l("wan") ?: 0 })
        at = s; p.now = p.now.copy(ssid = "Home"); assertEquals(true, (e.o("state")["router"] as Obj)["open"]); assertEquals("NO_ROUTER", assertFailsWith<Engine.Problem> { e.o("devices.list") }.code); assertEquals(400_000_000L, e.o("usage.get", "days" to 7).objs("days").sumOf { it.l("wan") ?: 0 })
        e.o("router.forget"); assertEquals(false, (e.o("state")["router"] as Obj)["open"]); s.counts = false; assertEquals("OTHER", assertFailsWith<Engine.Problem> { e.o("router.keep") }.code); e.close()
    } }
    /** Two homes with one router address each keep their own router, password, devices and changes. */
    @Test fun twoHomes(): Unit = FiberHomeSim().use { a -> HuaweiFiberSim().use { b ->
        var at: Sim = a; val p = object : FakePhone("192.168.1.1") { override fun open(url: java.net.URL) = java.net.URL(at.base + url.file).openConnection() as java.net.HttpURLConnection }
        var e = engine(p); e.signIn(FiberHomeFamily.id, user = "owner"); assertEquals(5, e.o("devices.list").objs("list").size); e.o("watch.set", "on" to true)
        // Another Wi-Fi: nothing goes to its router until the person signs in there.
        at = b; p.now = p.now.copy(ssid = "Second"); assertEquals("OTHER_WIFI", assertFailsWith<Engine.Problem> { e.o("devices.list") }.code); assertEquals(0, b.signIns)
        assertEquals(HuaweiFiberFamily.id, e.o("router.find")["family"]); e.signIn(HuaweiFiberFamily.id, user = "owner", remember = false)
        assertEquals(4, e.o("devices.list").objs("list").size); assertEquals(true, e.o("watch.get")["on"]); assertEquals(2, e.o("state").objs("homes").size); e.o("network.update", "id" to "3", "enabled" to true); assertEquals(1, e.l("changes.list").size)
        // And back, without a new sign-in by hand.
        at = a; p.now = p.now.copy(ssid = "Home"); assertEquals("fiberhome", (e.o("state")["router"] as Obj)["family"]); assertEquals(5, e.o("devices.list").objs("list").size); assertTrue(e.l("changes.list").isEmpty()); assertEquals(0, b.bad)
        e.close(); e = engine(p); at = b; p.now = p.now.copy(ssid = "Second"); assertEquals("huawei-fiber", (e.o("state")["router"] as Obj)["family"]); assertEquals("NEED_PASSWORD", assertFailsWith<Engine.Problem> { e.o("devices.list") }.code); assertEquals(1, e.l("changes.list").size)
        // Without a name both homes fit, so the app stays where it is, and never sends one router's password to the other.
        at = a; p.now = p.now.copy(ssid = null); val n = b.signIns; assertFailsWith<Engine.Problem> { e.o("devices.list") }; assertEquals(n, b.signIns)
        val back = e.o("backup.make"); assertFalse("test-pass" in Json.str(back)); val q = FakePhone("192.168.1.1"); val f = engine(q); f.o("backup.restore", "backup" to back); assertEquals(2, f.o("state").objs("homes").size); f.close(); e.close()
    } }
    /** The same router under its other name is no second home. */
    @Test fun otherBandIsTheSameHome(): Unit = HuaweiFiberSim().use { s ->
        val p = phone(s); p.now = p.now.copy(ssid = "بيت & Home"); val e = engine(p); e.signIn(HuaweiFiberFamily.id, user = "owner"); p.now = p.now.copy(ssid = "بيت 5"); e.o("state"); e.signIn(HuaweiFiberFamily.id, user = "owner"); assertEquals(1, e.o("state").objs("homes").size); e.close()
    }
    /** A sign-in that failed is what a report is most needed for. */
    @Test fun reportTellsOfTheLastSignIn(): Unit = FiberHomeSim().use { s ->
        val e = engine(phone(s)); assertFailsWith<RouterException> { e.signIn(FiberHomeFamily.id, "nope", user = "owner") }
        val r = e.o("report.make").s("text")!!; assertTrue("Last sign-in failed" in r && "POST /cgi-bin/ajax 200" in r && "login_result" in r && "User name given: yes" in r, r); for (x in listOf("nope", "owner")) assertFalse(x in r, r); assertEquals(1, s.signIns)
        e.signIn(FiberHomeFamily.id, user = "owner"); assertFalse("Last sign-in failed" in e.o("report.make").s("text")!!); e.close()
    }

    @Test fun wrongPasswordIsTriedOnce(): Unit = ZteNewSim().use { s ->
        val p = phone(s); val e = engine(p)
        val x = assertFailsWith<RouterException> { e.signIn("zte-new", "nope") }; assertEquals(RouterException.Code.WRONG_PASSWORD, x.code)
        assertFailsWith<Engine.Problem> { e.o("devices.list") }; e.watch(); e.watch()
        assertEquals(1, s.failures); assertNull(p.secrets["router"]); e.close()
    }

    @Test fun passwordIsSavedOnlyOnRequest(): Unit = OpenWrtSim().use { s ->
        val p = phone(s); val e = engine(p); e.signIn(OpenWrtFamily.id, remember = false); assertTrue(p.secrets.isEmpty()); assertFalse(p.store.values.any { "test-pass-1" in it }); e.close()
        val e2 = engine(p); assertEquals("NEED_PASSWORD", assertFailsWith<Engine.Problem> { e2.o("devices.list") }.code); e2.close()
    }

    @Test fun blockUnblockUndoAndSelf(): Unit = ZteNewSim().use { s ->
        val p = phone(s); val e = engine(p); e.signIn("zte-new"); val m = "3C:5A:B4:00:00:10"
        e.o("device.block", "mac" to m); assertTrue(e.l("blocked.list").any { it["mac"] == m }); assertEquals(true, e.o("devices.list").objs("list").first { it["mac"] == m }["blocked"])
        val c = e.l("changes.list").first(); assertEquals("Blocked تليفون ماما", c["title"]); e.o("change.undo", "id" to c["id"]); assertFalse(e.l("blocked.list").any { it["mac"] == m })
        p.now = p.now.copy(ip = "192.168.1.10"); assertEquals("SELF", assertFailsWith<Engine.Problem> { e.o("device.block", "mac" to m) }.code)
        e.close()
    }

    @Test fun wifiChangeAndUndoWithOldPassword(): Unit = ZteNewSim().use { s ->
        val p = phone(s); val e = engine(p); e.signIn("zte-new"); val id = "DEV.WIFI.AP1"
        e.o("network.update", "id" to id, "ssid" to "New name", "password" to "brand-new-pass"); assertEquals("brand-new-pass", s.passwords["AP1"])
        assertFalse(p.store.values.any { "home <pass>" in it || "brand-new-pass" in it }) // only in the encrypted store
        e.o("change.undo", "id" to e.l("changes.list").first()["id"]); assertEquals("home <pass>+1", s.passwords["AP1"]); assertEquals("بيت & Home", s.aps[0]["ESSID"])
        assertFailsWith<Engine.Problem> { e.o("network.update", "id" to id, "password" to "short") }
        e.o("radio.update", "id" to "DEV.WIFI.RD1", "channel" to 11); assertEquals("11", s.radios[0]["Channel"]); e.o("change.undo", "id" to e.l("changes.list").first()["id"]); assertEquals("1", s.radios[0]["AutoChannelEnabled"])
        s.ignoreWrites = true; val n = e.l("changes.list").size
        assertEquals(RouterException.Code.NOT_APPLIED, assertFailsWith<RouterException> { e.o("radio.update", "id" to "DEV.WIFI.RD1", "channel" to 6) }.code); assertEquals(n, e.l("changes.list").size)
        e.close()
    }

    @Test fun usageHistoryAndNewDeviceAlert(): Unit = OpenWrtSim().use { s ->
        val p = phone(s); val e = engine(p); e.signIn(OpenWrtFamily.id); e.o("watch.set", "on" to true, "minutes" to 5)
        val m = "A4:5E:60:11:22:33"
        e.watch(); val before = s.clients[0].down
        repeat(4) { p.time += 300_000; s.advance(300); e.watch() }
        val moved = s.clients[0].down - before; assertTrue(moved > 0)
        val u = e.o("usage.get", "days" to 7).objs("devices").first { it["mac"] == m }; assertEquals(moved, u.l("down")!!, "counted")
        assertTrue(e.o("device.history", "mac" to m).objs("days").last().l("minutes")!! >= 20)
        assertTrue(p.told.isEmpty(), "${p.told}")
        s.clients += OpenWrtSim.Client("F0:18:98:00:00:55", "Stranger", "192.168.1.66", "phy0-ap0"); p.time += 300_000; e.watch(); e.watch()
        assertEquals(1, p.told.count { "New device" in it && "Stranger" in it }, "${p.told}")
        assertEquals("Apple", e.o("devices.list").objs("list").first { it["mac"] == "F0:18:98:00:00:55" }["vendor"])
        e.close()
    }

    @Test fun limitsBlockAndFreeAgain(): Unit = OpenWrtSim().use { s ->
        val p = phone(s); val z = ZoneId.of("Africa/Cairo"); fun at(h: Int, min: Int, d: Int = 26) { p.time = LocalDate.of(2026, 12, d).atTime(h, min).atZone(z).toInstant().toEpochMilli() }
        at(20, 0); val e = engine(p); e.signIn(OpenWrtFamily.id); e.o("watch.set", "on" to true); val m = "A4:5E:60:11:22:33"; fun on() = e.l("blocked.list").any { it["mac"] == m }
        e.o("rule.save", "mac" to m, "kind" to "bedtime", "from" to "22:00", "to" to "07:00", "days" to listOf(6)) // Saturday night
        e.watch(); assertFalse(on()); at(22, 1); e.watch(); assertTrue(on()); at(6, 59, 27); e.watch(); assertTrue(on()); at(7, 0, 27); e.watch(); assertFalse(on()); at(23, 0, 27); e.watch(); assertFalse(on())
        // Freed by hand, it stays free for the rest of that night.
        at(22, 30, 26); e.watch(); assertTrue(on()); e.o("device.unblock", "mac" to m); at(23, 0, 26); e.watch(); assertFalse(on()); at(8, 0, 27); e.watch()
        // Someone the person blocked by hand is never freed by a rule.
        e.o("device.block", "mac" to "DA:A1:19:00:00:01"); e.o("rule.save", "mac" to "DA:A1:19:00:00:01", "kind" to "bedtime", "from" to "01:00", "to" to "02:00"); at(1, 30, 28); e.watch(); at(3, 0, 28); e.watch(); assertTrue(e.l("blocked.list").any { it["mac"] == "DA:A1:19:00:00:01" })
        assertFailsWith<Engine.Problem> { e.o("rule.save", "mac" to m, "kind" to "bedtime", "from" to "22:00", "to" to "22:00") }
        e.o("rule.save", "id" to "mb", "mac" to m, "kind" to "mb", "limit" to 10); at(10, 0, 29); e.watch(); s.clients[0].down += 11_000_000; at(10, 5, 29); e.watch(); assertTrue(on()); at(0, 5, 30); e.watch(); assertFalse(on())
        e.close()
    }

    @Test fun passwordStaysAtHome(): Unit = OpenWrtSim().use { s ->
        val p = phone(s); engine(p).let { it.signIn(OpenWrtFamily.id); it.close() }; val n = s.seen.count { it.startsWith("POST") }
        val e = engine(p); p.now = p.now.copy(ssid = "Cafe"); assertEquals("OTHER_WIFI", assertFailsWith<Engine.Problem> { e.o("devices.list") }.code); assertEquals(n, s.seen.count { it.startsWith("POST") })
        p.now = p.now.copy(ssid = null); assertNull(e.watch()["home"]); e.o("devices.list"); e.close() // the same router answers, so it is fine
    }

    @Test fun awayFromHomeNothingIsAsked(): Unit = OpenWrtSim().use { s -> val p = phone(s); val e = engine(p); e.signIn(OpenWrtFamily.id); e.o("watch.set", "on" to true); p.now = p.now.copy(ssid = "Cafe"); val n = s.seen.size; assertEquals(false, e.watch()["home"]); assertEquals(n, s.seen.size); e.close() }

    @Test fun outagesAndQuota() {
        val p = FakePhone(); val e = Engine(p, zone = { ZoneId.of("Africa/Cairo") }); e.o("watch.set", "on" to true); e.watch(); p.online = false; p.time += 300_000; e.watch(); p.time += 300_000; e.watch(); p.online = true; p.time += 300_000; e.watch()
        val o = e.l("outages.list"); assertEquals(1, o.size); assertEquals(600_000L, o[0].l("end")!! - o[0].l("start")!!); assertEquals(2, p.told.size)
        e.o("quota.set", "gb" to 140, "day" to 31, "left" to 12); val q = e.o("state").o("quota")!!; assertEquals(12.0, q.d("left")!!, 0.01); e.watch(); assertTrue(p.told.last().contains("Less than 10%"), p.told.last()); val n = p.told.size; e.watch(); assertEquals(n, p.told.size)
        assertFailsWith<Engine.Problem> { e.o("router.find", "host" to "example.com") }; e.close()
    }

    @Test fun counters() {
        val t = Tracker(FakePhone()); val five = 300_000L
        assertEquals(50, t.delta(100, 10, 150, 310, five)); assertEquals(30, t.delta(4_000_000_000, 900, 30, 5, five), "restart"); assertEquals(Tracker.WRAP - 4_290_000_000 + 1000, t.delta(4_290_000_000, 900, 1000, 1200, five), "wrap"); assertEquals(0, t.delta(0, 1, 900_000_000_000, 2, 1000), "impossible")
    }

    @Test fun demoAnswersEverything() {
        val e = Engine(DemoPlatform { "Apple|F01898" }, demo = true)
        for (m in listOf("state", "wifi.now", "wifi.scan", "router.find", "router.status", "devices.list", "blocked.list", "networks.list", "changes.list", "usage.get", "tips.list", "speed.list", "outages.list", "watch.get", "rules.list", "report.make", "store.keys", "backup.make")) { val r = Json.obj(e.json(m, "{}")); assertNull(r["error"], "$m: ${r["error"]} ${r["where"]}") }
        assertEquals(6, e.o("devices.list").objs("list").count { it.b("online") == true })
        assertTrue(e.o("tips.list").objs("tips").any { it.s("id") == "channel2.4" && it.o("action")?.s("method") == "radio.update" })
        e.watch(); e.close()
    }

    @Test fun backupComesBack(): Unit = OpenWrtSim().use { s ->
        val p = phone(s); val e = engine(p); e.signIn(OpenWrtFamily.id); val m = e.o("devices.list").objs("list").first().s("mac")!!; e.o("device.edit", "mac" to m, "name" to "تابلت سارة"); e.o("store.put", "key" to "plan-1", "value" to mapOf("name" to "Flat")); e.o("rule.save", "mac" to m, "kind" to "minutes", "limit" to 60, "action" to "block")
        val b = Json.obj(Json.str(e.o("backup.make"))); e.close(); val p2 = FakePhone(); val e2 = engine(p2); assertEquals("OTHER", assertFailsWith<Engine.Problem> { e2.o("backup.restore", "backup" to mapOf("app" to "x")) }.code)
        e2.o("backup.restore", "backup" to b); assertEquals("Flat", e2.o("store.get", "key" to "plan-1")["name"]); assertEquals(1, e2.l("rules.list").size); assertTrue(p2.store["devices"]!!.contains("تابلت سارة")); assertNull(p2.secrets["router"]); assertEquals(false, e2.o("watch.get")["on"]); e2.close()
    }
    /** On this machine every address of 127.0.0.x answers, so the search has to find them all. */
    @Test fun searchesTheWholeNetwork() { var last = 0; val l = Local(FakePhone()).discover("127.0.0.77", 24) { last = it }; assertEquals(254, l.size); assertEquals(1, l.count { it["self"] == true }); assertEquals(100, last) }
}
