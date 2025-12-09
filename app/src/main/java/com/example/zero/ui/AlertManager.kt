package com.example.zero.ui

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.example.zero.R
import com.example.zero.data.AppDatabase
import com.example.zero.data.ThreatEvent
import com.example.zero.util.Logger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

object AlertManager {
    private const val CHANNEL_ID = "zero_threat_channel"
    private const val NOTIFICATION_ID = 1001
    
    private lateinit var db: AppDatabase
    private lateinit var appContext: Context
    private val scope = CoroutineScope(Dispatchers.IO)

    fun init(context: Context) {
        appContext = context.applicationContext
        db = AppDatabase.getDatabase(context)
        createNotificationChannel()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val name = "Threat Alerts"
            val descriptionText = "Notifications when a network threat is detected"
            val importance = NotificationManager.IMPORTANCE_HIGH
            val channel = NotificationChannel(CHANNEL_ID, name, importance).apply {
                description = descriptionText
            }
            val notificationManager: NotificationManager =
                appContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            notificationManager.createNotificationChannel(channel)
        }
    }

    fun logThreat(appName: String, threatType: String, details: String, severity: Int) {
        val now = System.currentTimeMillis()
        Logger.e("THREAT DETECTED: $appName - $threatType ($details)")
        
        scope.launch {
            try {
                db.threatDao().insert(
                    ThreatEvent(
                        timestamp = now,
                        type = threatType,
                        details = "$appName: $details",
                        severity = severity
                    )
                )
                showNotification(appName, threatType, details)
            } catch (e: Exception) {
                Logger.e("Failed to save alert to DB", e)
            }
        }
    }

    fun onHighRiskFlow(uid: Int, target: String, score: Float) {
        val severity = if (score > 0.8) 4 else 3
        logThreat("App($uid)", "Risk Score: $score", "Accessing $target", severity)
    }

    private fun showNotification(appName: String, threatType: String, details: String) {
        try {
            // Intent to open ThreatLogActivity when clicked
            val intent = Intent(appContext, ThreatLogActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
            }
            // Use correct flag for PendingIntent based on Android version
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            
            val pendingIntent: PendingIntent = PendingIntent.getActivity(appContext, 0, intent, flags)

            val builder = NotificationCompat.Builder(appContext, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.stat_sys_warning) // Placeholder icon
                .setContentTitle("Threat Blocked: $threatType")
                .setContentText("$appName: $details")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setContentIntent(pendingIntent)
                .setAutoCancel(true)

            with(NotificationManagerCompat.from(appContext)) {
                // Check permission for Android 13+
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || 
                    androidx.core.content.ContextCompat.checkSelfPermission(
                        appContext, android.Manifest.permission.POST_NOTIFICATIONS
                    ) == android.content.pm.PackageManager.PERMISSION_GRANTED
                ) {
                    notify(NOTIFICATION_ID, builder.build())
                }
            }
        } catch (e: Exception) {
            Logger.e("Failed to show notification", e)
        }
    }
}