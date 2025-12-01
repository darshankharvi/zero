package com.example.zero.ui

import android.content.Context
import android.content.SharedPreferences
import com.example.zero.data.AppDatabase
import com.example.zero.data.PolicyRule
import com.example.zero.data.ThreatEvent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

object PolicyManager {
    private lateinit var db: AppDatabase
    private lateinit var prefs: SharedPreferences
    private val scope = CoroutineScope(Dispatchers.IO)
    private const val PREF_NAME = "zero_policies"
    private const val KEY_EXCLUDED_APPS = "excluded_apps"

    fun init(context: Context) {
        db = AppDatabase.getDatabase(context)
        prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        // Load initial policies or defaults
    }

    fun getExcludedApps(): Set<String> {
        if (!::prefs.isInitialized) return emptySet()
        return prefs.getStringSet(KEY_EXCLUDED_APPS, emptySet()) ?: emptySet()
    }

    fun addExcludedApp(packageName: String) {
        if (!::prefs.isInitialized) return
        val current = getExcludedApps().toMutableSet()
        if (current.add(packageName)) {
            prefs.edit().putStringSet(KEY_EXCLUDED_APPS, current).apply()
            // Notify native layer if needed (though VpnService needs restart to apply split tunnel changes reliably)
        }
    }

    fun removeExcludedApp(packageName: String) {
        if (!::prefs.isInitialized) return
        val current = getExcludedApps().toMutableSet()
        if (current.remove(packageName)) {
            prefs.edit().putStringSet(KEY_EXCLUDED_APPS, current).apply()
        }
    }

    fun addRule(type: String, value: String, action: String) {
        scope.launch {
            db.policyDao().insert(PolicyRule(type = type, value = value, action = action, priority = 10))
            syncToNative()
        }
    }
    
    private suspend fun syncToNative() {
        // In a real app, retrieve all rules and bulk update.
        // For now, just forwarding the last added one isn't enough if we restart.
        // So we should ideally clear and re-add all.
        // com.example.zero.network.VpnController.nativeClearRules()
        // db.policyDao().getAllPolicies().collect { rules -> ... }
        // Leaving stub as "Sync to Native" for now.
    }

    fun reloadRules() {
        // Triggered by VPN Service on reload intent
        scope.launch {
            syncToNative()
        }
    }
    
    fun applySensitivePolicies(apps: List<String>) {
        scope.launch {
            apps.forEach { pkg ->
                // Action: PASSTHROUGH (Use NAT directly, skip deep analysis) or BLOCK/ANALYZE depending on need.
                // Here we assume "sensitive" means "don't break it with heavy analysis", so maybe ALLOW/PASSTHROUGH logic.
                // But the current Native Policy Manager uses add_excluded_app for bypassing analysis.
                // Let's use addRule with PACKAGE type if implemented, or add_excluded_app via VpnController.
                
                // Note: Native core currently supports RuleType::PACKAGE in C++ PolicyManager if we map it.
                // Let's use addRule for now.
                // 0 = PACKAGE (mapped to RuleType::PACKAGE in C++)
                // 0 = ALLOW/PASSTHROUGH (Action::ALLOW)
                
                com.example.zero.network.VpnController.nativeAddRule(0, pkg, 0) 
                db.policyDao().insert(PolicyRule(type = "PACKAGE", value = pkg, action = "ALLOW", priority = 50))
            }
        }
    }

    fun logThreat(type: String, details: String, severity: Int) {
        scope.launch {
            db.threatDao().insert(ThreatEvent(timestamp = System.currentTimeMillis(), type = type, details = details, severity = severity))
        }
    }

    fun loadBlocklist(context: Context) {
        scope.launch {
            // Placeholder: In a real app, download from URL (e.g. StevenBlack/hosts)
            // For now, write a dummy file to test native loading.
            try {
                val file = java.io.File(context.filesDir, "blocklist.txt")
                if (!file.exists()) {
                    file.writeText("0.0.0.0 doubleclick.net\n0.0.0.0 googleadservices.com\n")
                }
                com.example.zero.network.VpnController.nativeLoadBlocklist(file.absolutePath)
                com.example.zero.util.Logger.i("Blocklist loaded from ${file.absolutePath}")
            } catch (e: Exception) {
                com.example.zero.util.Logger.e("Failed to load blocklist", e)
            }
        }
    }
}
