package com.example.zero.network

import android.net.ConnectivityManager
import android.net.InetAddresses
import android.os.Build
import java.net.InetSocketAddress
import kotlinx.coroutines.launch

object VpnController {
    init {
        System.loadLibrary("zero")
    }

    external fun nativeInit(logDir: String)
    external fun nativeStart(fd: Int): Int
    external fun nativeStop()
    external fun nativeSetAnalyzeAll(analyze: Boolean)
    external fun nativeSetPassthroughSensitive(passthrough: Boolean)
    external fun nativeSetDoHHandling(handling: Int) // 0=Block, 1=Allow, 2=Map
    external fun nativeAddExcludedApp(uid: Int)
    external fun nativeRemoveExcludedApp(uid: Int)
    external fun nativeNetworkChanged()
    
    external fun nativeAddRule(type: Int, value: String, action: Int)
    external fun nativeClearRules()
    external fun nativeLoadBlocklist(path: String)

    var vpnService: android.net.VpnService? = null

    fun protect(fd: Int): Boolean {
        return vpnService?.protect(fd) ?: false
    }

    // Called from C++ to resolve connection owner
    fun getConnectionOwnerUid(protocol: Int, srcIp: String, srcPort: Int, dstIp: String, dstPort: Int): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && vpnService != null) {
            try {
                val cm = vpnService!!.getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                val src = InetSocketAddress(InetAddresses.parseNumericAddress(srcIp), srcPort)
                val dst = InetSocketAddress(InetAddresses.parseNumericAddress(dstIp), dstPort)
                return cm.getConnectionOwnerUid(protocol, src, dst)
            } catch (e: Exception) {
                // Ignore
            }
        }
        return -1 // UID_UNKNOWN
    }

        // Called from C++

        fun onThreatDetected(uid: Int, threatType: String, details: String, severity: Int) {

            // Map UID to App Name (placeholder)

            val appName = "App (UID: $uid)" 

            com.example.zero.ui.AlertManager.logThreat(appName, threatType, details, severity)

        }

    

        // Called from C++ to log connection history

        fun logConnection(timestamp: Long, uid: Int, ip: String, protocol: String, port: Int, sent: Long, received: Long, blocked: Boolean, sni: String?, riskScore: Float, threatLevel: Int) {

            kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {

                try {

                    val dao = com.example.zero.data.AppDatabase.getDatabase(vpnService!!.applicationContext).connectionLogDao()

                    val log = com.example.zero.data.ConnectionLog(

                        timestamp = timestamp,

                        appUid = uid,

                        domain = sni, 

                        ipAddress = ip,

                        protocol = protocol,

                        port = port,

                        bytesSent = sent,

                        bytesReceived = received,

                        isBlocked = blocked,

                        sni = sni,

                        riskScore = riskScore,

                        threatLevel = threatLevel

                    )

                    dao.insert(log)
                    
                    if (threatLevel >= 3) { // High or Critical
                        com.example.zero.ui.AlertManager.onHighRiskFlow(uid, sni ?: ip, riskScore)
                    }

                } catch (e: Exception) {

                    com.example.zero.util.Logger.e("Failed to log connection", e)

                }

            }

        }

    }

    