package com.example.zero.ui

import android.os.Bundle
import android.widget.Button
import android.widget.CheckBox
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.example.zero.R
import com.example.zero.network.VpnController
import com.example.zero.util.Logger
import com.example.zero.util.TelemetryManager

class SettingsActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_settings)

        val checkAnalyzeAll = findViewById<CheckBox>(R.id.check_analyze_all)
        checkAnalyzeAll.isChecked = true 

        checkAnalyzeAll.setOnCheckedChangeListener { _, isChecked ->
            Logger.i("Setting Analyze All: $isChecked")
            VpnController.nativeSetAnalyzeAll(isChecked)
        }

        val textStats = findViewById<TextView>(R.id.text_stats)
        textStats.text = TelemetryManager.getStats()
        
        val btnScan = findViewById<Button>(R.id.btn_scan_sensitive)
        btnScan.text = "Scan & Protect (Auto Split-Tunnel)"
        btnScan.setOnClickListener {
            val apps = com.example.zero.util.AppScanner.scanInstalledApps(this)
            val sensitivePackages = apps.filter { it.isSensitive }.map { it.packageName }
            
            if (sensitivePackages.isNotEmpty()) {
                // Automatically exclude sensitive apps from VPN (Split Tunneling)
                sensitivePackages.forEach { pkg ->
                    PolicyManager.addExcludedApp(pkg)
                }
                Toast.makeText(this, "Excluded ${sensitivePackages.size} sensitive apps from VPN", Toast.LENGTH_LONG).show()
            } else {
                Toast.makeText(this, "No sensitive apps found", Toast.LENGTH_SHORT).show()
            }
        }
    }
}