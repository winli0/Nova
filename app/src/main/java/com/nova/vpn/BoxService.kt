package com.nova.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import io.nekohasekai.libbox.*

/**
 * Обёртка над sing-box (libbox). ВНИМАНИЕ: API libbox меняется между версиями;
 * код рассчитан на sing-box v1.10.x (см. workflow). Если сборка ругается на
 * сигнатуры PlatformInterface — это единственный файл, который нужно подгонять.
 */
class BoxService : VpnService(), PlatformInterface {
    companion object {
        const val ACTION_START = "start"; const val ACTION_STOP = "stop"
        const val EXTRA_CONFIG = "config"
        @Volatile var running = false
        @Volatile var lastError: String? = null
    }

    private var box: io.nekohasekai.libbox.BoxService? = null
    private var tun: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: android.content.Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { stop(); return START_NOT_STICKY }
        val cfg = intent?.getStringExtra(EXTRA_CONFIG) ?: return START_NOT_STICKY
        startForeground(1, notification())
        Thread {
            try {
                val base = filesDir.absolutePath
                Libbox.setup(base, base, cacheDir.absolutePath, false)
                val b = Libbox.newService(cfg, this)
                b.start(); box = b; running = true; lastError = null
            } catch (e: Throwable) {
                lastError = e.message; running = false; stop()
            }
        }.start()
        return START_NOT_STICKY
    }

    private fun stop() {
        runCatching { box?.close() }; box = null
        runCatching { tun?.close() }; tun = null
        running = false
        stopForeground(STOP_FOREGROUND_REMOVE); stopSelf()
    }

    override fun onRevoke() = stop()
    override fun onDestroy() { stop(); super.onDestroy() }

    private fun notification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) nm.createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
        return Notification.Builder(this, "vpn").setContentTitle("Nova VPN").setContentText("Подключено")
            .setSmallIcon(android.R.drawable.ic_lock_lock).build()
    }

    // ---- PlatformInterface ----
    override fun openTun(options: TunOptions): Int {
        val b = Builder().setSession("Nova VPN").setMtu(options.mtu)
        val a = options.inet4Address
        while (a.hasNext()) { val p = a.next(); b.addAddress(p.address(), p.prefix()) }
        b.addRoute("0.0.0.0", 0)
        b.addDnsServer(options.dnsServerAddress)
        runCatching { b.addDisallowedApplication(packageName) }
        val pfd = b.establish() ?: error("VPN permission denied")
        tun = pfd
        return pfd.detachFd()
    }

    override fun autoDetectInterfaceControl(fd: Int) { protect(fd) }
    override fun usePlatformAutoDetectInterfaceControl() = true
    override fun writeLog(message: String) { android.util.Log.i("NovaVPN", message) }
    override fun useProcFS() = Build.VERSION.SDK_INT < 29
    override fun clearDNSCache() {}
    override fun includeAllNetworks() = false
    override fun underNetworkExtension() = false
    override fun findConnectionOwner(p0: Int, p1: String?, p2: Int, p3: String?, p4: Int): Int = -1
    override fun packageNameByUid(uid: Int): String = ""
    override fun uidByPackageName(name: String?): Int = -1
    override fun readWIFIState(): WIFIState? = null
    override fun startDefaultInterfaceMonitor(l: InterfaceUpdateListener?) {}
    override fun closeDefaultInterfaceMonitor(l: InterfaceUpdateListener?) {}
    override fun getInterfaces(): NetworkInterfaceIterator = object : NetworkInterfaceIterator {
        override fun hasNext() = false
        override fun next(): NetworkInterface = throw NoSuchElementException()
    }
    override fun systemCertificates(): StringIterator = object : StringIterator {
        override fun hasNext() = false
        override fun next(): String = ""
        override fun len() = 0
    }
}
