package com.example.zero.ui

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import com.example.zero.R
import com.example.zero.network.ZeroDefVpnService
import com.example.zero.util.Logger

class MainActivity : AppCompatActivity() {

    private lateinit var statusText: TextView
    private lateinit var btnStart: Button
    private lateinit var btnStop: Button

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            Logger.i("VPN permission granted")
            startVpnService()
        } else {
            Logger.e("VPN permission denied")
            statusText.text = "VPN permission denied"
        }
    }
    
    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { isGranted: Boolean ->
        if (isGranted) {
            Logger.i("Notification permission granted")
        } else {
            Logger.w("Notification permission denied")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        Logger.init(this)

        statusText = findViewById(R.id.status_text)
        btnStart = findViewById(R.id.btn_start)
        btnStop = findViewById(R.id.btn_stop)

        btnStart.setOnClickListener {
            prepareVpn()
        }

        btnStop.setOnClickListener {
            stopVpnService()
        }

        val btnSettings = findViewById<Button>(R.id.btn_settings)
        btnSettings.setOnClickListener {
            startActivity(Intent(this, SettingsActivity::class.java))
        }
        
        val btnHistory = findViewById<Button>(R.id.btn_history) 
        btnHistory.setOnClickListener {
            startActivity(Intent(this, ConnectionHistoryActivity::class.java))
        }
        
        val btnLogs = findViewById<Button>(R.id.btn_threat_logs)
        btnLogs.setOnClickListener {
            startActivity(Intent(this, ThreatLogActivity::class.java))
        }
        
        checkNotificationPermission()
    }
    
    private fun checkNotificationPermission() {
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
             if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != 
                 android.content.pm.PackageManager.PERMISSION_GRANTED) {
                 notificationPermissionLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
             }
        }
    }

    private fun prepareVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            Logger.i("Requesting VPN permission")
            vpnPermissionLauncher.launch(intent)
        } else {
            Logger.i("VPN permission already granted")
            startVpnService()
        }
    }

    private fun startVpnService() {
        statusText.text = "Starting VPN..."
        val intent = Intent(this, ZeroDefVpnService::class.java).apply {
            action = ZeroDefVpnService.ACTION_START
        }
        startForegroundService(intent)
        statusText.text = "VPN Service Started"
    }

    private fun stopVpnService() {
        statusText.text = "Stopping VPN..."
        val intent = Intent(this, ZeroDefVpnService::class.java).apply {
            action = ZeroDefVpnService.ACTION_STOP
        }
        startService(intent)
        statusText.text = "VPN Service Stopped"
    }
}