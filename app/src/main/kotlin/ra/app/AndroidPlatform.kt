package ra.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import ra.AppFile
import ra.Files
import ra.Identify
import ra.Knock
import ra.Platform
import ra.Scan
import ra.Seen
import ra.WifiNow
import java.io.File
import java.io.IOException
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Socket
import java.net.URL
import java.security.KeyStore
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The phone behind the engine. Everything goes over the Wi-Fi itself, also when Android prefers mobile data. */
@Suppress("DEPRECATION")
class AndroidPlatform(private val c: Context) : Platform {
    private val wm = c.getSystemService(WifiManager::class.java)
    private val cm = c.getSystemService(ConnectivityManager::class.java)
    private val files = Files(File(c.filesDir, "data"))
    private val hidden = Files(File(c.filesDir, "secret"))
    private val knock = Knock(1000, { host -> network()?.getByName(host) ?: throw IOException("No Wi-Fi") }) { bind(it) }
    private var lock: WifiManager.MulticastLock? = null

    // Wi-Fi

    /** The Wi-Fi network, and never a VPN that runs over it. */
    fun network(): Network? = cm.allNetworks.firstOrNull { n -> cm.getNetworkCapabilities(n)?.let { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN) } == true }

    fun mayLocate() = c.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
    fun locationOn(): Boolean { val l = c.getSystemService(LocationManager::class.java) ?: return false; return if (Build.VERSION.SDK_INT >= 28) l.isLocationEnabled else l.isProviderEnabled(LocationManager.GPS_PROVIDER) || l.isProviderEnabled(LocationManager.NETWORK_PROVIDER) }

    @SuppressLint("MissingPermission")
    override fun wifi(): WifiNow {
        val n = network() ?: return WifiNow(false, allowed = mayLocate() && locationOn())
        val i: WifiInfo? = wm.connectionInfo; val lp: LinkProperties? = cm.getLinkProperties(n)
        val name = i?.ssid?.takeIf { it != WifiManager.UNKNOWN_SSID && it.isNotEmpty() }?.let { if (it.length > 1 && it.startsWith('"') && it.endsWith('"')) it.substring(1, it.length - 1) else it }
        val at = i?.bssid?.takeIf { it != "02:00:00:00:00:00" }
        val v4 = lp?.linkAddresses?.firstOrNull { it.address is Inet4Address }
        val gate = lp?.routes?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address && !it.gateway!!.isAnyLocalAddress }?.gateway?.hostAddress
        return WifiNow(true, name, at?.uppercase(), i?.rssi?.takeIf { it in -120..-1 }, i?.frequency?.takeIf { it > 0 }, i?.linkSpeed?.takeIf { it > 0 },
            if (Build.VERSION.SDK_INT >= 29) i?.rxLinkSpeedMbps?.takeIf { it > 0 } else null, if (Build.VERSION.SDK_INT >= 30) standard(i?.wifiStandard) else null, if (Build.VERSION.SDK_INT >= 31) security(i?.currentSecurityType) else null,
            v4?.address?.hostAddress, gate, lp?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList(), v4?.prefixLength, name != null)
    }

    private fun standard(s: Int?): String? = when (s) { 4 -> "Wi-Fi 4"; 5 -> "Wi-Fi 5"; 6 -> "Wi-Fi 6"; 8 -> "Wi-Fi 7"; else -> null }
    private fun security(t: Int?): String? = when (t) { WifiInfo.SECURITY_TYPE_OPEN -> "open"; WifiInfo.SECURITY_TYPE_WEP -> "wep"; WifiInfo.SECURITY_TYPE_PSK -> "wpa2"; WifiInfo.SECURITY_TYPE_SAE -> "wpa3"; else -> null }
    private fun security(caps: String): String? {
        val sae = "SAE" in caps; val two = "RSN-PSK" in caps || "WPA2-PSK" in caps || Regex("\\[RSN[^]]*PSK").containsMatchIn(caps); val one = Regex("\\[WPA-[^]]*PSK").containsMatchIn(caps)
        return when { sae && two -> "wpa2+wpa3"; sae -> "wpa3"; two && one -> "wpa+wpa2"; two -> "wpa2"; one -> "wpa"; "WEP" in caps -> "wep"; "EAP" in caps || "OWE" in caps || "PSK" in caps -> null; else -> "open" }
    }

    @SuppressLint("MissingPermission")
    override fun scan(): Scan {
        if (!mayLocate()) return Scan(now(), emptyList(), false, "Allow location, so that Android shows the networks around you")
        if (!locationOn()) return Scan(now(), emptyList(), false, "Turn on location in the phone's quick settings, so that Android shows the networks around you")
        if (!wm.isWifiEnabled) return Scan(now(), emptyList(), false, "Turn on Wi-Fi first")
        val done = CountDownLatch(1); var updated = false
        val r = object : BroadcastReceiver() { override fun onReceive(x: Context, i: Intent) { updated = i.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false); done.countDown() } }
        val f = IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION); if (Build.VERSION.SDK_INT >= 33) c.registerReceiver(r, f, Context.RECEIVER_NOT_EXPORTED) else c.registerReceiver(r, f)
        val started = try { wm.startScan().also { if (it) done.await(9, TimeUnit.SECONDS) } } catch (e: SecurityException) { false } finally { c.unregisterReceiver(r) }
        val l: List<ScanResult> = try { wm.scanResults ?: emptyList() } catch (e: SecurityException) { emptyList() }
        val newest = l.maxOfOrNull { it.timestamp } ?: 0L; val age = if (newest > 0) (SystemClock.elapsedRealtime() - newest / 1000).coerceAtLeast(0) else 0
        val fresh = started && updated
        // Android lets an app scan about four times in two minutes. In between it hands out the last result.
        val why = when { l.isEmpty() && !started -> "Android allows only a few scans in two minutes. Try again in a minute."; l.isEmpty() -> "Android found no networks. Check that location is on."; !fresh && age > 60_000 -> "Android didn't allow a new scan yet. This one is ${age / 60_000 + 1} minutes old."; else -> null }
        return Scan(now() - age, l.map(::seen), fresh, why)
    }
    private fun seen(s: ScanResult): Seen {
        val width = when (s.channelWidth) { ScanResult.CHANNEL_WIDTH_20MHZ -> 20; ScanResult.CHANNEL_WIDTH_40MHZ -> 40; ScanResult.CHANNEL_WIDTH_80MHZ -> 80; 5 -> 320; else -> 160 }
        return Seen(s.SSID ?: "", (s.BSSID ?: "").uppercase(), s.level, s.frequency, width, s.centerFreq0.takeIf { width > 20 && it > 0 } ?: s.frequency, security(s.capabilities ?: ""), "WPS" in (s.capabilities ?: ""), if (Build.VERSION.SDK_INT >= 30) standard(s.wifiStandard) else null)
    }

    /** From Android 11 on, a scan also holds what each access point says of itself. The methods are written out, because hidden fields have the same names. */
    @SuppressLint("MissingPermission")
    override fun says(bssid: String): Map<String, String> {
        if (Build.VERSION.SDK_INT < 30 || !mayLocate()) return emptyMap()
        return try { wm.scanResults?.firstOrNull { it.BSSID.equals(bssid, true) }?.getInformationElements()?.filter { it.getId() == 221 }?.map { e -> val b = e.getBytes(); ByteArray(b.remaining()).also { b.get(it) } }?.map(Identify::wps)?.firstOrNull { it.isNotEmpty() } } catch (e: SecurityException) { null } ?: emptyMap()
    }

    override fun open(url: URL): HttpURLConnection = (network() ?: throw IOException("The phone isn't on Wi-Fi")).openConnection(url) as HttpURLConnection
    override fun bind(s: Socket) { (network() ?: throw IOException("The phone isn't on Wi-Fi")).bindSocket(s) }
    override fun bind(s: DatagramSocket) { (network() ?: throw IOException("The phone isn't on Wi-Fi")).bindSocket(s) }
    override fun ping(host: String, count: Int): List<Double?> = knock.ping(host, count)
    override fun resolve(name: String): Double? = try { val t = System.nanoTime(); network()?.getAllByName(name)?.firstOrNull()?.let { (System.nanoTime() - t) / 1e6 } } catch (e: IOException) { null }
    override fun multicastLock(on: Boolean) { synchronized(this) { if (on) { if (lock == null) lock = wm.createMulticastLock("find").apply { setReferenceCounted(false); acquire() } } else { lock?.let { if (it.isHeld) it.release() }; lock = null } } }

    // What is kept on the phone

    override fun read(key: String) = files.read(key)
    override fun write(key: String, text: String?) = files.write(key, text)
    override fun keys(prefix: String) = files.keys(prefix)
    override fun vendors(): String? = c.assets.open("vendors.txt").use { it.readBytes().toString(Charsets.UTF_8) }

    /** The key stays inside the phone's own key store, so the file is useless on another device. */
    private fun key(): SecretKey {
        val s = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }; (s.getKey("router", null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(KeyGenParameterSpec.Builder("router", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build()) }.generateKey()
    }
    override fun secret(key: String): String? {
        val b = hidden.read(key) ?: return null
        return try { val d = Base64.decode(b, Base64.NO_WRAP); val x = Cipher.getInstance("AES/GCM/NoPadding"); x.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, d, 1, d[0].toInt())); String(x.doFinal(d, 1 + d[0], d.size - 1 - d[0]), Charsets.UTF_8) } catch (e: Exception) { null }
    }
    override fun setSecret(key: String, value: String?) {
        if (value == null) return hidden.write(key, null)
        val x = Cipher.getInstance("AES/GCM/NoPadding"); x.init(Cipher.ENCRYPT_MODE, key()); val iv = x.iv
        hidden.write(key, Base64.encodeToString(byteArrayOf(iv.size.toByte()) + iv + x.doFinal(value.toByteArray()), Base64.NO_WRAP))
    }

    // Updates of the app itself

    override val android: Int get() = Build.VERSION.SDK_INT
    /** Both flags, because Android 9 and 10 name the signer of a file only when asked the old way. */
    private val signed = PackageManager.GET_SIGNATURES or if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else 0
    private fun about(i: PackageInfo?): AppFile? {
        val s = (if (Build.VERSION.SDK_INT >= 28) i?.signingInfo?.apkContentsSigners else null)?.takeIf { it.isNotEmpty() } ?: i?.signatures ?: emptyArray()
        return AppFile(i?.packageName ?: return null, if (Build.VERSION.SDK_INT >= 28) i.longVersionCode else i.versionCode.toLong(), i.versionName ?: "", s.map { x -> MessageDigest.getInstance("SHA-256").digest(x.toByteArray()).joinToString("") { "%02x".format(it) } }.toSet())
    }
    @SuppressLint("PackageManagerGetSignatures")
    override fun installed(): AppFile? = try { about(c.packageManager.getPackageInfo(c.packageName, signed)) } catch (e: PackageManager.NameNotFoundException) { null }
    override fun inspect(f: File): AppFile? = about(c.packageManager.getPackageArchiveInfo(f.path, signed))
    override fun updateFile(): File = File(File(c.cacheDir, "share").apply { mkdirs() }, "update.apk")

    override fun notify(id: String, title: String, text: String) {
        val open = PendingIntent.getActivity(c, 1, Intent(c, MainActivity::class.java).putExtra("tab", if (id.startsWith("new")) "devices" else if (id == "update") "home" else "net"), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(c, App.ALERTS).setSmallIcon(R.drawable.note).setColor(0xFF2450B8.toInt()).setContentTitle(title).setContentText(text).setStyle(Notification.BigTextStyle().bigText(text)).setContentIntent(open).setAutoCancel(true).build()
        c.getSystemService(NotificationManager::class.java).notify(id, 2, n)
    }
}
