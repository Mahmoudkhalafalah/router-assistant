package ra.app

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.net.ConnectivityManager
import android.net.Uri
import android.net.http.SslError
import android.os.Bundle
import android.text.InputType
import android.view.Menu
import android.view.MenuItem
import android.webkit.HttpAuthHandler
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast

/** The router's own page, for what the app can't do on this router. It stays on the router: no other site opens here. */
class RouterPageActivity : Activity() {
    private lateinit var web: WebView
    private var host: String? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val u = Uri.parse(intent.getStringExtra("url") ?: ""); host = u.host; if (host == null || u.scheme != "http" && u.scheme != "https") { finish(); return }
        actionBar?.setDisplayHomeAsUpEnabled(true); actionBar?.subtitle = host
        // Without this, a phone that prefers mobile data would not find the router.
        getSystemService(ConnectivityManager::class.java).bindProcessToNetwork((application as App).phone.network())
        web = WebView(this); setContentView(web)
        web.settings.apply { javaScriptEnabled = true; domStorageEnabled = true; allowFileAccess = false; allowContentAccess = false; useWideViewPort = true; loadWithOverviewMode = true; builtInZoomControls = true; displayZoomControls = false; setGeolocationEnabled(false) }
        web.webChromeClient = object : WebChromeClient() { override fun onReceivedTitle(v: WebView, t: String?) { if (!t.isNullOrBlank() && "://" !in t) title = t.take(60) } }
        web.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest): Boolean { if (r.url.host == host) return false; Toast.makeText(this@RouterPageActivity, "Only the router's own page opens here", Toast.LENGTH_SHORT).show(); return true }
            /** Routers sign their own certificate, so that is accepted for the router's address alone. */
            override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) { if (Uri.parse(e.url).host == host) h.proceed() else h.cancel() }
            override fun onReceivedHttpAuthRequest(v: WebView, h: HttpAuthHandler, at: String, realm: String?) { if (at != host) h.cancel() else signIn(h) }
        }
        web.loadUrl(u.toString())
    }

    private fun signIn(h: HttpAuthHandler) {
        val name = EditText(this).apply { hint = "User name"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS }; val pass = EditText(this).apply { hint = "Password"; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD }
        val pad = (20 * resources.displayMetrics.density).toInt(); val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad / 2, pad, 0); addView(name); addView(pass) }
        AlertDialog.Builder(this).setTitle("Sign in to the router").setView(box).setPositiveButton("Sign in") { _, _ -> h.proceed(name.text.toString(), pass.text.toString()) }.setNegativeButton("Cancel") { _, _ -> h.cancel() }.setOnCancelListener { h.cancel() }.show()
    }

    override fun onCreateOptionsMenu(m: Menu): Boolean { m.add(0, 1, 0, "Load again").setShowAsAction(MenuItem.SHOW_AS_ACTION_NEVER); return true }
    override fun onOptionsItemSelected(i: MenuItem): Boolean { when (i.itemId) { 1 -> web.reload(); android.R.id.home -> finish(); else -> return super.onOptionsItemSelected(i) }; return true }
    @Deprecated("Deprecated in Java")
    override fun onBackPressed() { if (web.canGoBack()) web.goBack() else finish() }
    override fun onDestroy() { getSystemService(ConnectivityManager::class.java).bindProcessToNetwork(null); if (::web.isInitialized) web.destroy(); super.onDestroy() }
}
