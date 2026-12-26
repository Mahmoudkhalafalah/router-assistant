import android.app.Application
import android.content.Context
import android.content.Intent
import android.net.*
import android.net.wifi.*
import android.webkit.WebView
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.*
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.*
import org.robolectric.shadows.*
import ra.*
import ra.app.*

/** Runs the Android part on a simulated Android 8.0 and Android 14. The web view there runs no pages, so the screens are tested apart. */
@RunWith(RobolectricTestRunner::class) @Config(sdk = [26, 34]) @GraphicsMode(GraphicsMode.Mode.LEGACY) @LooperMode(LooperMode.Mode.PAUSED)
class AppTest {
    private val app get() = RuntimeEnvironment.getApplication() as App
    private fun wait(what: String, f: () -> Boolean) { val t = System.nanoTime(); while (System.nanoTime() - t < 8e9) { shadowOf(android.os.Looper.getMainLooper()).idle(); if (f()) return; Thread.sleep(20) }; fail("never: $what") }
    private fun allow(vararg p: String) = shadowOf(app as Application).grantPermissions(*p)

    @Test fun platformReadsTheWifi() {
        val wm = app.getSystemService(WifiManager::class.java); val i = ShadowWifiInfo.newInstance(); shadowOf(i).apply { setSSID("Home 1"); setBSSID("aa:bb:cc:00:11:22"); setRssi(-57); setFrequency(5220); setLinkSpeed(433) }; shadowOf(wm).setConnectionInfo(i)
        val cm = app.getSystemService(ConnectivityManager::class.java); val n = ShadowNetwork.newInstance(77); val c = ShadowNetworkCapabilities.newInstance(); shadowOf(c).addTransportType(NetworkCapabilities.TRANSPORT_WIFI); shadowOf(cm).addNetwork(n, ShadowNetworkInfo.newInstance(NetworkInfo.DetailedState.CONNECTED, ConnectivityManager.TYPE_WIFI, 0, true, true)); shadowOf(cm).setNetworkCapabilities(n, c)
        val w = app.phone.wifi(); assertTrue(w.connected); assertEquals("Home 1", w.ssid); assertEquals("AA:BB:CC:00:11:22", w.bssid); assertEquals(-57, w.rssi); assertEquals(5220, w.freq); assertEquals(433, w.linkMbps); assertNotNull(app.phone.network())
        val s = app.phone.scan(); assertTrue(s.problem!!, s.problem!!.contains("Allow location")); assertTrue(s.list.isEmpty())
        val j = Json.obj(app.engine.json("wifi.now", "")); assertEquals("Home 1", (j["ok"] as Map<*, *>)["ssid"]); assertEquals("5", (j["ok"] as Map<*, *>)["band"])
    }
    @Test fun scanReadsResults() {
        allow("android.permission.ACCESS_FINE_LOCATION"); shadowOf(app.getSystemService(android.location.LocationManager::class.java)).setLocationEnabled(true); val wm = app.getSystemService(WifiManager::class.java); wm.isWifiEnabled = true
        fun r(n: String, b: String, caps: String, l: Int, f: Int, w: Int) = ShadowScanResult.newInstance(n, b, caps, l, f).apply { channelWidth = w; centerFreq0 = if (w == 0) 0 else f + 10; timestamp = android.os.SystemClock.elapsedRealtime() * 1000 }
        shadowOf(wm).setScanResults(listOf(r("A", "aa:00:00:00:00:01", "[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]", -50, 2437, 0), r("B", "aa:00:00:00:00:02", "[WPA-PSK-TKIP][WPA2-PSK-CCMP][ESS]", -60, 5180, 1), r("", "aa:00:00:00:00:03", "[ESS]", -70, 2412, 0), r("D", "aa:00:00:00:00:04", "[RSN-SAE+PSK-CCMP][ESS]", -70, 2462, 0), r("E", "aa:00:00:00:00:05", "[RSN-SAE-CCMP][ESS]", -70, 2462, 0), r("F", "aa:00:00:00:00:06", "[RSN-EAP-CCMP][ESS]", -70, 2462, 0)))
        kotlin.concurrent.thread { Thread.sleep(300); app.sendBroadcast(Intent(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION).putExtra(WifiManager.EXTRA_RESULTS_UPDATED, true)) }
        var s: Scan? = null; kotlin.concurrent.thread { s = app.phone.scan() }; wait("scan") { s != null }
        assertEquals(listOf("wpa2", "wpa+wpa2", "open", "wpa2+wpa3", "wpa3", null), s!!.list.map { it.security }); assertTrue(s!!.list[0].wps); assertEquals(40, s!!.list[1].width); assertEquals(5190, s!!.list[1].center); assertEquals(2437, s!!.list[0].center); assertNull(s!!.problem) // the simulated phone does not say whether a scan was new
    }
    @Test fun keepsFilesAndVendors() { val p = app.phone; p.write("ui/plan-1", "[1]"); assertEquals("[1]", AndroidPlatform(app).read("ui/plan-1")); assertEquals(listOf("ui/plan-1"), p.keys("ui/")); assertTrue(p.vendors()!!.lines().size > 1000); assertNull(p.secret("router")) }

    @Test fun activityServesTheScreensAndAnswers() {
        val c = Robolectric.buildActivity(MainActivity::class.java, Intent().putExtra("tab", "devices")).setup(); val a = c.get(); val web = (a.findViewById<android.view.ViewGroup>(android.R.id.content)).getChildAt(0) as WebView; val sw = shadowOf(web)
        assertEquals("https://appassets.androidplatform.net/index.html?tab=devices", sw.lastLoadedUrl)
        fun get(u: String) = sw.webViewClient.shouldInterceptRequest(web, object : android.webkit.WebResourceRequest { override fun getUrl() = Uri.parse(u); override fun isForMainFrame() = true; override fun isRedirect() = false; override fun hasGesture() = false; override fun getMethod() = "GET"; override fun getRequestHeaders() = emptyMap<String, String>() })!!
        for (f in listOf("index.html", "app.css", "core.js", "map.js", "app.js", "qrcode.js", "figtree.woff2")) { val r = get("https://appassets.androidplatform.net/$f"); assertEquals(f, 200, r.statusCode); assertTrue(r.data.readBytes().size > 500) }
        for (u in listOf("https://example.com/app.js", "https://appassets.androidplatform.net/vendors.txt", "http://appassets.androidplatform.net/app.js", "file:///data/x.js")) assertEquals(u, 404, get(u).statusCode)
        val b = sw.getJavascriptInterface("Phone"); val call = b.javaClass.getMethod("call", Int::class.java, Boolean::class.java, String::class.java, String::class.java)
        fun ask(id: Int, demo: Boolean, m: String, args: String = "{}"): String { call.invoke(b, id, demo, m, args); wait("answer to $m") { sw.lastEvaluatedJavascript?.startsWith("__done($id,") == true }; return sw.lastEvaluatedJavascript }
        assertTrue(ask(1, true, "state").contains("Demo Home Router AX")); assertTrue(ask(2, false, "state").contains("\\\"set\\\":false")); assertTrue(ask(3, false, "devices.list").contains("NO_ROUTER")); assertTrue(ask(4, false, "phone.perms").contains("\\\"location\\\":false")); assertTrue(ask(5, true, "devices.list").contains("Kitchen plug")); assertTrue(ask(6, false, "phone.nothing").contains("error"))
        assertTrue(ask(7, false, "phone.shareText", "{\"text\":\"hi\"}").contains("ok")); assertEquals(Intent.ACTION_CHOOSER, shadowOf(a).nextStartedActivity.action)
        assertTrue(ask(8, false, "phone.shareImage", "{\"data\":\"data:image/png;base64,iVBORw0KGgo=\"}").contains("ok")); val send = shadowOf(a).nextStartedActivity.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)!!; val u = send.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)!!
        val p = Robolectric.setupContentProvider(ShareProvider::class.java, "app.routerassistant.share"); p.query(u, null, null, null, null).use { it.moveToFirst(); assertEquals("wifi-map.png", it.getString(0)); assertEquals(8L, it.getLong(1)) }; assertNotNull(p.openFile(u, "r")); assertThrows(java.io.FileNotFoundException::class.java) { p.openFile(Uri.parse("content://app.routerassistant.share/..%2Fdata%2Fsettings.json"), "r") }
        ask(9, false, "watch.set", "{\"on\":true}"); assertTrue(ask(10, false, "phone.watch", "{\"on\":true}").contains("ok")); assertEquals(WatchService::class.java.name, shadowOf(app as Application).nextStartedService.component!!.className)
        a.onBackPressed(); assertTrue(sw.lastEvaluatedJavascript.contains("__back")); c.pause().stop().destroy()
    }
    @Test fun watchRunsAndPlansTheNextLook() {
        app.engine.call("watch.set", mapOf("on" to true)); val s = Robolectric.buildService(WatchService::class.java, Intent().setAction(WatchService.FROM_APP)).create().startCommand(0, 1); val am = shadowOf(app.getSystemService(android.app.AlarmManager::class.java))
        assertNotNull(shadowOf(s.get()).lastForegroundNotification); wait("alarm") { am.scheduledAlarms.isNotEmpty() }; assertNotNull(app.phone.read("settings")); assertTrue(app.phone.read("settings")!!, "watchNote" in app.phone.read("settings")!!)
        app.engine.call("watch.set", mapOf("on" to false)); s.withIntent(Intent()).startCommand(0, 2); wait("stopped") { shadowOf(s.get()).isStoppedBySelf }; wait("no alarm") { am.scheduledAlarms.isEmpty() }
    }
    @Test fun bootStartsTheWatchOnlyWhenOn() {
        fun boot() { app.sendBroadcast(Intent(Intent.ACTION_BOOT_COMPLETED).setPackage(app.packageName)) }
        boot(); Thread.sleep(400); shadowOf(android.os.Looper.getMainLooper()).idle(); assertNull(shadowOf(app as Application).nextStartedService)
        app.engine.call("watch.set", mapOf("on" to true)); boot(); wait("service") { shadowOf(app as Application).peekNextStartedService() != null }
    }
    @Test fun notificationsAreMade() { app.phone.notify("new-1", "New device", "Text"); val n = shadowOf(app.getSystemService(android.app.NotificationManager::class.java)).allNotifications; assertEquals(1, n.size); assertEquals("New device", n[0].extras.getString("android.title")) }
    @Test fun routerPageStaysOnTheRouter() {
        val a = Robolectric.buildActivity(RouterPageActivity::class.java, Intent().putExtra("url", "http://192.168.1.1/")).setup().get(); val web = a.findViewById<android.view.ViewGroup>(android.R.id.content).getChildAt(0) as WebView; assertEquals("http://192.168.1.1/", shadowOf(web).lastLoadedUrl)
        fun over(u: String) = shadowOf(web).webViewClient.shouldOverrideUrlLoading(web, object : android.webkit.WebResourceRequest { override fun getUrl() = Uri.parse(u); override fun isForMainFrame() = true; override fun isRedirect() = false; override fun hasGesture() = false; override fun getMethod() = "GET"; override fun getRequestHeaders() = emptyMap<String, String>() })
        assertFalse(over("http://192.168.1.1/a.html")); assertTrue(over("https://example.com/")); assertTrue(Robolectric.buildActivity(RouterPageActivity::class.java, Intent().putExtra("url", "javascript:1")).create().get().isFinishing)
    }
}
