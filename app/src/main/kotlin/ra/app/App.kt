package ra.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import ra.DemoPlatform
import ra.Engine

/** Holds the two engines: the one for the real home, and the one for the demo, which never touches the network. */
class App : Application() {
    val phone by lazy { AndroidPlatform(this) }
    val engine by lazy { Engine(phone) }
    val demo by lazy { Engine(DemoPlatform { phone.vendors() }, true) }

    override fun onCreate() {
        super.onCreate()
        Thread { try { engine.updateTidy() } catch (e: Exception) { } }.start()
        val m = getSystemService(NotificationManager::class.java)
        m.createNotificationChannel(NotificationChannel(ALERTS, "Alerts", NotificationManager.IMPORTANCE_DEFAULT).apply { description = "New devices, internet drops, limits and quota" })
        m.createNotificationChannel(NotificationChannel(WATCH, "Background watch", NotificationManager.IMPORTANCE_LOW).apply { description = "Shows while the app watches your home Wi-Fi"; setShowBadge(false) })
    }

    companion object { const val ALERTS = "alerts"; const val WATCH = "watch" }
}
