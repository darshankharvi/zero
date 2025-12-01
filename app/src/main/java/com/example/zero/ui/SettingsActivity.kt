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

        val btnExport = findViewById<Button>(R.id.btn_export_logs)
        btnExport.setOnClickListener {
            val logs = Logger.getLogFiles()
            if (logs.isEmpty()) {
                Toast.makeText(this, "No logs to export", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            
            // Create a temporary zip file
            val zipFile = java.io.File(cacheDir, "zero_vpn_logs.zip")
            try {
                java.util.zip.ZipOutputStream(java.io.FileOutputStream(zipFile)).use { zos ->
                    logs.forEach { logFile ->
                        java.io.FileInputStream(logFile).use { fis ->
                            val entry = java.util.zip.ZipEntry(logFile.name)
                            zos.putNextEntry(entry)
                            fis.copyTo(zos)
                            zos.closeEntry()
                        }
                    }
                }
                
                // Share via Intent
                val uri = androidx.core.content.FileProvider.getUriForFile(
                    this,
                    "${packageName}.fileprovider",
                    zipFile
                )
                val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                    type = "application/zip"
                    putExtra(android.content.Intent.EXTRA_STREAM, uri)
                    addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                startActivity(android.content.Intent.createChooser(intent, "Export Logs"))
                
            } catch (e: Exception) {
                Logger.e("Failed to export logs", e)
                Toast.makeText(this, "Export failed", Toast.LENGTH_SHORT).show()
            }
        }

        val textStats = findViewById<TextView>(R.id.text_stats)
        textStats.text = TelemetryManager.getStats()
        
        val btnScan = findViewById<Button>(R.id.btn_scan_sensitive)
        btnScan.setOnClickListener {
            val apps = com.example.zero.util.AppScanner.scanInstalledApps(this)
            val sensitivePackages = apps.filter { it.isSensitive }.map { it.packageName }
            
            if (sensitivePackages.isNotEmpty()) {
                PolicyManager.applySensitivePolicies(sensitivePackages)
                Toast.makeText(this, "Protected ${sensitivePackages.size} sensitive apps", Toast.LENGTH_LONG).show()
            } else {
                Toast.makeText(this, "No sensitive apps found", Toast.LENGTH_SHORT).show()
            }
        }

        val btnSplitTunnel = findViewById<Button>(R.id.btn_split_tunneling)
        btnSplitTunnel.setOnClickListener {
            startActivity(android.content.Intent(this, AppExclusionActivity::class.java))
        }
    }
}