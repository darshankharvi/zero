package com.example.zero.network

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.content.RestrictionsManager
import androidx.core.app.NotificationCompat
import com.example.zero.R
import com.example.zero.ui.MainActivity
import com.example.zero.util.Logger

class ZeroDefVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private lateinit var connectivityManager: ConnectivityManager
    private val watchdogHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val watchdogRunnable = object : Runnable {
        override fun run() {
            checkTraffic()
            watchdogHandler.postDelayed(this, 10000) // Check every 10s
        }
    }
    
    private var lastRx = 0L
    private var lastTx = 0L
    private var stallCount = 0
    private var currentActiveNetwork: Network? = null

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            super.onAvailable(network)
            Logger.i("Default NetworkCallback: onAvailable for network $network")

            if (currentActiveNetwork != null && currentActiveNetwork != network) {
                Logger.i("Default network switched from $currentActiveNetwork to $network. Resetting native connections.")
                VpnController.nativeNetworkChanged()
            } else if (currentActiveNetwork == null) {
                Logger.i("Default network initialized: $network")
            }
            currentActiveNetwork = network
            checkIPv6AndReload()
        }

        override fun onLost(network: Network) {
            super.onLost(network)
            Logger.i("Default NetworkCallback: onLost for network $network")
            
            if (network == currentActiveNetwork) {
                Logger.i("The default network $network has been lost.")
                currentActiveNetwork = null
                VpnController.nativeNetworkChanged()
            }
        }
        
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            super.onLinkPropertiesChanged(network, linkProperties)
            if (network == currentActiveNetwork) {
                 checkIPv6AndReload(linkProperties)
            }
        }
    }

    private var ipv6Enabled = false

    private fun checkIPv6AndReload(linkProperties: LinkProperties? = null) {
        val activeNetwork = connectivityManager.activeNetwork ?: return
        val lp = linkProperties ?: connectivityManager.getLinkProperties(activeNetwork) ?: return
        
        var upstreamHasV6 = false
        lp.linkAddresses.forEach { linkAddr ->
            if (linkAddr.address is java.net.Inet6Address) {
                upstreamHasV6 = true
            }
        }
        
        if (ipv6Enabled != upstreamHasV6) {
             Logger.i("IPv6 capability changed (Enabled: $ipv6Enabled -> New: $upstreamHasV6). Restarting VPN tunnel...")
             stopVpn()
             startVpn()
        }
    }

    companion object {
        const val ACTION_START = "com.example.zero.START"
        const val ACTION_STOP = "com.example.zero.STOP"
        const val ACTION_RELOAD = "com.example.zero.RELOAD"
        private const val NOTIFICATION_CHANNEL_ID = "ZeroVpnChannel"
        private const val NOTIFICATION_ID = 1

        init {
            try {
                System.loadLibrary("zero")
            } catch (e: UnsatisfiedLinkError) {
                Logger.e("Failed to load native library", e)
            }
        }
    }

    private fun checkTraffic() {
        // Ensure TelemetryManager exists and returns pair of Longs
        val stats = com.example.zero.util.TelemetryManager.getStatsRaw()
        val currentRx = stats.first
        val currentTx = stats.second
        
        if (currentRx == lastRx && currentTx == lastTx && currentRx > 0) {
            // Traffic stalled logic (only if we have some traffic initially)
            stallCount++
            if (stallCount > 12) { // 2 minutes stall
               Logger.w("Traffic stalled. Restarting Native Core...")
               // Restarting native core is heavy. First try clearing connections.
               VpnController.nativeNetworkChanged()
               
               // If still stalled after another minute (stallCount 18), then restart VPN
               if (stallCount > 18) {
                   stopVpn()
                   startVpn()
                   stallCount = 0
               }
            }
        } else {
            stallCount = 0
        }
        
        lastRx = currentRx
        lastTx = currentTx
    }

    // Native methods
    private external fun nativeInitTun(fd: Int): Int
    private external fun nativeStop()

    override fun onCreate() {
        super.onCreate()
        com.example.zero.util.Logger.init(this)
        com.example.zero.ui.AlertManager.init(this)
        com.example.zero.util.TelemetryManager.init(this)
        com.example.zero.ui.PolicyManager.init(this)
        
        VpnController.vpnService = this
        VpnController.nativeInit(filesDir.absolutePath + "/logs")
        
        createNotificationChannel()
        
        connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            connectivityManager.registerDefaultNetworkCallback(networkCallback)
        } else {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            connectivityManager.registerNetworkCallback(request, networkCallback)
        }

        watchdogHandler.post(watchdogRunnable)
        
        com.example.zero.ui.PolicyManager.loadBlocklist(this)
    }

    private fun checkRestrictions() {
        val restrictionsManager = getSystemService(Context.RESTRICTIONS_SERVICE) as RestrictionsManager
        val restrictions = restrictionsManager.applicationRestrictions
        
        if (restrictions.size() > 0) {
            val allowedDomains = restrictions.getString("allowed_domains")
            if (!allowedDomains.isNullOrEmpty()) {
                Logger.i("Applying MDM Allowed Domains: $allowedDomains")
                // Implementation needed in PolicyManager
            }
            
            val blockDoH = restrictions.getBoolean("block_doh", false)
            if (blockDoH) {
                VpnController.nativeSetDoHHandling(0) // 0=Block
            }
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                checkRestrictions()
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(
                        NOTIFICATION_ID, 
                        createNotification(),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    )
                } else {
                    startForeground(NOTIFICATION_ID, createNotification())
                }
                startVpn()
            }
            ACTION_STOP -> {
                stopVpn()
                try {
                    connectivityManager.unregisterNetworkCallback(networkCallback)
                } catch (e: Exception) {
                    Logger.e("Error unregistering network callback", e)
                }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            ACTION_RELOAD -> {
                Logger.i("Reloading VPN configuration...")
                com.example.zero.ui.PolicyManager.reloadRules()
            }
        }
        return START_REDELIVER_INTENT
    }

    private fun getSystemDnsServers(): List<String> {
        val dnsList = mutableListOf<String>()
        try {
            val activeNetwork = connectivityManager.activeNetwork
            if (activeNetwork != null) {
                val linkProperties = connectivityManager.getLinkProperties(activeNetwork)
                linkProperties?.dnsServers?.forEach { inetAddress ->
                    val hostAddress = inetAddress.hostAddress
                    if (hostAddress != null) {
                        dnsList.add(hostAddress)
                    }
                }
            }
        } catch (e: Exception) {
            Logger.e("Failed to retrieve system DNS", e)
        }
        
        if (dnsList.isEmpty()) {
            dnsList.add("8.8.8.8")
        }
        return dnsList
    }

    private fun startVpn() {
        if (vpnInterface != null) {
            Logger.i("VPN already running")
            return
        }

        Logger.i("Starting VPN...")
        try {
            var upstreamHasV6 = false
            val activeNetwork = connectivityManager.activeNetwork
            if (activeNetwork != null) {
                val linkProperties = connectivityManager.getLinkProperties(activeNetwork)
                linkProperties?.linkAddresses?.forEach { linkAddr ->
                    if (linkAddr.address is java.net.Inet6Address) {
                        upstreamHasV6 = true
                    }
                }
            }

            val builder = Builder()
                .addAddress("10.127.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .setSession("ZeroVPN")
                .setMtu(1280)
            
            if (upstreamHasV6) {
                Logger.i("Upstream has IPv6. Enabling IPv6 on TUN.")
                try {
                    builder.addAddress("fd00::1", 128)
                    builder.addRoute("::", 0)
                    ipv6Enabled = true
                } catch (e: Exception) {
                    Logger.e("Failed to add IPv6 to VPN", e)
                    ipv6Enabled = false
                }
            } else {
                Logger.i("Upstream is IPv4-only. Disabling IPv6 on TUN.")
                ipv6Enabled = false
            }
            
            val dnsServers = getSystemDnsServers()
            dnsServers.forEach { dns ->
                try {
                    builder.addDnsServer(dns)
                    Logger.i("Added DNS: $dns")
                } catch (e: Exception) {
                    Logger.e("Error adding DNS server: $dns", e)
                }
            }
            
            val excludedApps = com.example.zero.ui.PolicyManager.getExcludedApps()
            excludedApps.forEach { pkg ->
               try { 
                   builder.addDisallowedApplication(pkg)
                   Logger.i("Excluded app: $pkg")
               } catch(e: Exception) { 
                   Logger.e("Failed to exclude $pkg", e) 
               }
            }
            
            try { builder.addDisallowedApplication(packageName) } catch (e: Exception) {} 

            vpnInterface = builder.establish()

            vpnInterface?.let {
                val fd = it.fd
                Logger.i("VPN Established. FD: $fd")
                val result = nativeInitTun(fd)
                if (result != 0) {
                    Logger.e("Native init failed with code: $result")
                    stopVpn()
                }
            } ?: run {
                Logger.e("Failed to establish VPN interface (null)")
                stopSelf()
            }
        } catch (e: Exception) {
            Logger.e("Error starting VPN", e)
            stopVpn()
        }
    }

    private fun stopVpn() {
        Logger.i("Stopping VPN...")
        nativeStop()
        VpnController.nativeNetworkChanged() // Clear connections
        try {
            vpnInterface?.close()
        } catch (e: Exception) {
            Logger.e("Error closing VPN interface", e)
        }
        vpnInterface = null
    }

    override fun onDestroy() {
        super.onDestroy()
        watchdogHandler.removeCallbacks(watchdogRunnable)
        stopVpn()
        try {
            connectivityManager.unregisterNetworkCallback(networkCallback)
        } catch (e: Exception) {
            // Ignore
        }
    }

    override fun onRevoke() {
        super.onRevoke()
        Logger.i("VPN permission revoked")
        stopVpn()
        stopSelf()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "Zero VPN Service",
                NotificationManager.IMPORTANCE_LOW
            )
            channel.description = "Shows persistent notification when VPN is running"
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
    }

    private fun createNotification(): Notification {
        val notificationIntent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this, 0, notificationIntent,
            PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, ZeroDefVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this, 1, stopIntent,
            PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
            .setContentTitle("Zero VPN")
            .setContentText("VPN is active")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pendingIntent)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop", stopPendingIntent)
            .setOngoing(true)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }
}