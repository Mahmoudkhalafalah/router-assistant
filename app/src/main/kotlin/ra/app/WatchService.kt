package ra.app

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

/** Looks at the router and the internet every few minutes. An alarm wakes it, because a sleeping phone stops ordinary timers. */
class WatchService : Service() {
    private var shown = false
    private val busy = AtomicBoolean()
    private val engine get() = (application as App).engine

    override fun onBind(i: Intent?): IBinder? = null

    override fun onStartCommand(i: Intent?, flags: Int, id: Int): Int {
        // The location type lets Android tell the network's name. Android grants it only when the open app started the watch.
        if (!shown || i?.action == FROM_APP) shown = show(i?.action == FROM_APP) || shown
        if (!shown) { stopSelf(); return START_NOT_STICKY }
        if (i?.action == STOP) { thread { try { engine.call("watch.set", mapOf("on" to false)) } catch (e: Exception) { }; stop() }; return START_NOT_STICKY }
        val fromApp = i?.action == FROM_APP // opening the app is no reason to ask the router again before its time
        if (busy.compareAndSet(false, true)) {
            val wake = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "routerassistant:watch"); wake.acquire(90_000)
            thread(name = "watch") {
                var minutes = 5L; var on = true
                try { val w = engine.call("watch.get", emptyMap()) as Map<*, *>; on = w["on"] == true; minutes = (w["minutes"] as? Number)?.toLong() ?: 5; val age = System.currentTimeMillis() - ((w["last"] as? Number)?.toLong() ?: 0)
                    if (on && !(fromApp && age in 0 until minutes * 60_000)) engine.watch() } catch (e: Exception) { Log.w("RouterAssistant", "watch failed: ${e.javaClass.simpleName}") }
                finally { busy.set(false); if (on) next(minutes) else stop(); if (wake.isHeld) wake.release() }
            }
        }
        return START_STICKY
    }

    private fun show(fromApp: Boolean): Boolean {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val off = PendingIntent.getService(this, 3, Intent(this, WatchService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        val n = Notification.Builder(this, App.WATCH).setSmallIcon(R.drawable.note).setColor(0xFF2450B8.toInt()).setContentTitle("Watching your home Wi-Fi").setContentText("Looks at your router and internet every few minutes").setContentIntent(open).setOngoing(true).setShowWhen(false).addAction(Notification.Action.Builder(null, "Turn off", off).build()).build()
        val kinds = if (Build.VERSION.SDK_INT < 29) listOf(0) else (if (fromApp && (application as App).phone.mayLocate()) listOf(ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE or ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION) else emptyList()) + ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
        for (k in kinds) try { if (Build.VERSION.SDK_INT >= 29) startForeground(1, n, k) else startForeground(1, n); return true } catch (e: RuntimeException) { Log.w("RouterAssistant", "foreground type $k refused: ${e.javaClass.simpleName}") }
        return false
    }

    private fun next(minutes: Long) { getSystemService(AlarmManager::class.java).setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + minutes * 60_000, alarm(this)) }
    private fun stop() { getSystemService(AlarmManager::class.java).cancel(alarm(this)); getSystemService(NotificationManager::class.java).cancel(1); if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE); stopSelf() }

    companion object {
        const val FROM_APP = "app"; const val STOP = "stop"
        private fun alarm(c: Context) = PendingIntent.getForegroundService(c, 2, Intent(c, WatchService::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        /** Starts it, or stops it when the watch is off. */
        fun sync(c: Context, on: Boolean, fromApp: Boolean) { try { if (on) c.startForegroundService(Intent(c, WatchService::class.java).setAction(if (fromApp) FROM_APP else null)) else { c.getSystemService(AlarmManager::class.java).cancel(alarm(c)); c.stopService(Intent(c, WatchService::class.java)) } } catch (e: RuntimeException) { Log.w("RouterAssistant", "watch start refused: ${e.javaClass.simpleName}") } }
    }
}

/** After a restart or an update of the app, the watch goes on. Until the app is opened, Android may hide the network's name, and then the watch waits. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.action != Intent.ACTION_BOOT_COMPLETED && i.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val p = goAsync(); thread { try { if (((c.applicationContext as App).engine.call("watch.get", emptyMap()) as Map<*, *>)["on"] == true) WatchService.sync(c, true, false) } catch (e: Exception) { } finally { p.finish() } }
    }
}
