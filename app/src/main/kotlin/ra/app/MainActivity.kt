package ra.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import ra.Json
import ra.Obj
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors
import ra.b
import ra.json
import ra.s

/** Shows the screens, which are files inside the app, and passes their requests to the engine. No outside page is ever loaded here. */
class MainActivity : Activity() {
    private lateinit var web: WebView
    private val app get() = application as App
    private val pool = Executors.newCachedThreadPool()
    private val asked = ArrayList<(Obj) -> Unit>()
    private var askedAt = 0L
    private var saving: Pair<String, (Obj) -> Unit>? = null
    private var choosing: ValueCallback<Array<Uri>>? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        web = WebView(this); web.setBackgroundColor(Color.TRANSPARENT); setContentView(web)
        web.settings.apply { javaScriptEnabled = true; allowFileAccess = false; allowContentAccess = false; setGeolocationEnabled(false); setSupportMultipleWindows(false); textZoom = (100 * resources.configuration.fontScale).toInt().coerceIn(85, 140) }
        web.isVerticalScrollBarEnabled = false; web.overScrollMode = WebView.OVER_SCROLL_NEVER
        web.addJavascriptInterface(Bridge(), "Phone")
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(v: WebView, r: WebResourceRequest): WebResourceResponse = serve(r.url)
            override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest) = r.url.host != HOST
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(v: WebView, cb: ValueCallback<Array<Uri>>, p: FileChooserParams): Boolean {
                choosing?.onReceiveValue(null); choosing = cb; val image = p.acceptTypes?.any { it.startsWith("image/") } == true
                return start(Intent(Intent.ACTION_GET_CONTENT).addCategory(Intent.CATEGORY_OPENABLE).setType(if (image) "image/*" else "*/*"), CHOOSE).also { if (!it) { choosing = null; cb.onReceiveValue(null) } }
            }
        }
        web.loadUrl("https://$HOST/index.html" + (tab(intent)?.let { "?tab=$it" } ?: ""))
    }

    private fun tab(i: Intent?): String? = i?.getStringExtra("tab")?.takeIf { it in setOf("home", "map", "devices", "net", "router") }
    override fun onNewIntent(i: Intent) { super.onNewIntent(i); setIntent(i); tab(i)?.let { web.evaluateJavascript("window.__open && __open('$it')", null) } }

    private fun serve(u: Uri): WebResourceResponse {
        fun no() = WebResourceResponse("text/plain", "utf-8", 404, "Not found", emptyMap(), ByteArrayInputStream(ByteArray(0)))
        val name = u.lastPathSegment ?: return no(); if (u.scheme != "https" || u.host != HOST || !Regex("[a-z0-9]+\\.(html|css|js|woff2)").matches(name)) return no()
        val (type, set) = when (name.substringAfterLast('.')) { "html" -> "text/html" to "utf-8"; "css" -> "text/css" to "utf-8"; "js" -> "text/javascript" to "utf-8"; else -> "font/woff2" to null }
        return try { WebResourceResponse(type, set, 200, "OK", mapOf("Cache-Control" to "no-store"), assets.open("web/$name")) } catch (e: IOException) { no() }
    }

    inner class Bridge {
        @JavascriptInterface fun call(id: Int, demo: Boolean, method: String, args: String) {
            pool.execute {
                if (!method.startsWith("phone.")) done(id, (if (demo) app.demo else app.engine).json(method, args))
                else { val a = try { Json.obj(args) } catch (e: Exception) { emptyMap() }; runOnUiThread { try { phone(method.substring(6), a) { done(id, Json.str(mapOf("ok" to it))) } } catch (e: Exception) { done(id, Json.str(mapOf("error" to (e.message ?: "The phone couldn't do that"), "code" to "OTHER"))) } } }
            }
        }
    }
    private fun done(id: Int, json: String) { runOnUiThread { if (!isDestroyed) web.evaluateJavascript("__done($id,${Json.str(json).replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")})", null) } }

    // What only the phone can do

    private fun granted(p: String) = checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED
    private fun perms(): Obj = mapOf("location" to app.phone.mayLocate(), "locationOn" to app.phone.locationOn(), "notify" to (Build.VERSION.SDK_INT < 33 || granted(Manifest.permission.POST_NOTIFICATIONS)), "battery" to getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName))

    private fun phone(what: String, a: Obj, reply: (Obj) -> Unit) {
        when (what) {
            "perms" -> reply(perms())
            "ask" -> {
                val list = if (a.s("what") == "location") arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION) else if (Build.VERSION.SDK_INT >= 33) arrayOf(Manifest.permission.POST_NOTIFICATIONS) else emptyArray()
                if (list.isEmpty() || granted(list[0])) { reply(perms()); if (a.s("what") == "location" && !app.phone.locationOn()) start(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)) }
                else { asked += reply; if (asked.size == 1) { askedAt = System.currentTimeMillis(); requestPermissions(list, ASK) } }
            }
            "settings" -> { start(when (a.s("what")) { "battery" -> Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS); "location" -> Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS); else -> Intent(Settings.ACTION_WIFI_SETTINGS) }); reply(mapOf("ok" to true)) }
            "page" -> { val u = a.s("url") ?: app.phone.wifi().gateway?.let { "http://$it" } ?: throw IOException("Join your home Wi-Fi first"); startActivity(Intent(this, RouterPageActivity::class.java).putExtra("url", u)); reply(mapOf("ok" to true)) }
            "save" -> { saving = (a.s("text") ?: "") to reply; if (!start(Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(a.s("mime") ?: "text/plain").putExtra(Intent.EXTRA_TITLE, a.s("name") ?: "file.txt"), SAVE)) { saving = null; throw IOException("This phone has no app for saving files") } }
            "shareText" -> { startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, a.s("text")).putExtra(Intent.EXTRA_SUBJECT, a.s("title")), null)); reply(mapOf("ok" to true)) }
            "shareImage" -> {
                val d = File(cacheDir, "share").apply { mkdirs() }; val f = File(d, "wifi-map.png"); f.writeBytes(Base64.decode((a.s("data") ?: "").substringAfter("base64,"), Base64.DEFAULT))
                val u = Uri.parse("content://app.routerassistant.share/${f.name}"); val i = Intent(Intent.ACTION_SEND).setType("image/png").putExtra(Intent.EXTRA_STREAM, u).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION); i.clipData = ClipData.newRawUri(null, u)
                startActivity(Intent.createChooser(i, null)); reply(mapOf("ok" to true))
            }
            // The file is read and checked again first, away from the screen's thread. Android then asks the person.
            "install" -> pool.execute {
                val f = try { app.engine.updateReady() } catch (e: Exception) { null to (e.message ?: "The update isn't ready") }
                runOnUiThread {
                    if (f is Pair<*, *>) reply(mapOf("ok" to false, "why" to f.second)) else {
                        val u = Uri.parse("content://app.routerassistant.share/update.apk"); val i = Intent(Intent.ACTION_VIEW).setDataAndType(u, ShareProvider.APK).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION); i.clipData = ClipData.newRawUri(null, u)
                        val ok = start(i); reply(mapOf("ok" to ok, "why" to if (ok) null else "This phone has no installer that the app can open"))
                    }
                }
            }
            "watch" -> { WatchService.sync(this, a.b("on") == true, true); reply(mapOf("ok" to true)) }
            else -> throw IOException("Unknown request")
        }
    }

    private fun start(i: Intent, code: Int = 0): Boolean = try { if (code == 0) startActivity(i) else startActivityForResult(i, code); true } catch (e: ActivityNotFoundException) { false }

    override fun onRequestPermissionsResult(code: Int, names: Array<String>, r: IntArray) {
        super.onRequestPermissionsResult(code, names, r); if (code != ASK) return
        val all = asked.toList(); asked.clear(); all.forEach { it(perms()) }
        // Android answers at once, without a question, after two refusals. Then only its own settings page can change it.
        val no = names.isNotEmpty() && !granted(names[0]); if (no && System.currentTimeMillis() - askedAt < 400 && !shouldShowRequestPermissionRationale(names[0])) start(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
        else if (!no && names.isNotEmpty() && names[0] == Manifest.permission.ACCESS_FINE_LOCATION && !app.phone.locationOn()) start(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        super.onActivityResult(code, result, data); val u = if (result == RESULT_OK) data?.data else null
        if (code == CHOOSE) { choosing?.onReceiveValue(u?.let { arrayOf(it) }); choosing = null }
        if (code == SAVE) { val (text, reply) = saving ?: return; saving = null; if (u == null) reply(mapOf("ok" to false)) else pool.execute { val ok = try { contentResolver.openOutputStream(u, "wt")!!.use { it.write(text.toByteArray()) }; true } catch (e: Exception) { false }; runOnUiThread { reply(mapOf("ok" to ok)) } } }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() { web.evaluateJavascript("window.__back ? __back() : false") { if (it != "true") moveTaskToBack(true) } }
    override fun onResume() { super.onResume(); web.onResume(); pool.execute { try { if ((app.engine.call("watch.get", emptyMap()) as Map<*, *>)["on"] == true) runOnUiThread { if (hasWindowFocus() || !isDestroyed) WatchService.sync(this, true, true) } } catch (e: Exception) { } } }
    override fun onPause() { web.onPause(); super.onPause() }
    override fun onDestroy() { web.removeJavascriptInterface("Phone"); web.destroy(); pool.shutdown(); super.onDestroy() }

    companion object { const val HOST = "appassets.androidplatform.net"; private const val ASK = 5; private const val SAVE = 6; private const val CHOOSE = 7 }
}
