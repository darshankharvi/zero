package com.example.zero.util

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

object AppScanner {

    data class AppInfo(val packageName: String, val name: String, val isSensitive: Boolean)

    // Heuristic list of sensitive package substrings
    private val SENSITIVE_KEYWORDS = listOf(
        "bank", "wallet", "pay", "secure", "authenticator", "gov", "id", "card", "crypto"
    )
    
    private val SENSITIVE_PACKAGES = listOf(
        "com.whatsapp", "org.telegram.messenger", "com.signal"
    )

    fun scanInstalledApps(context: Context): List<AppInfo> {
        val pm = context.packageManager
        val packages = pm.getInstalledApplications(PackageManager.GET_META_DATA)
        val results = mutableListOf<AppInfo>()

        for (app in packages) {
            try {
                // Skip system apps mostly, unless important
                if ((app.flags and ApplicationInfo.FLAG_SYSTEM) != 0) continue

                val packageName = app.packageName
                // Safe label loading
                val appName = try {
                    pm.getApplicationLabel(app).toString().lowercase()
                } catch (e: Exception) {
                    packageName // Fallback to package name
                }
                
                var isSensitive = false
                
                if (SENSITIVE_PACKAGES.contains(packageName)) {
                    isSensitive = true
                } else {
                    for (keyword in SENSITIVE_KEYWORDS) {
                        if (packageName.contains(keyword) || appName.contains(keyword)) {
                            isSensitive = true
                            break
                        }
                    }
                }

                if (isSensitive) {
                    results.add(AppInfo(app.packageName, appName, true))
                }
            } catch (e: Exception) {
                // Ignore individual app errors (e.g. during install/uninstall)
                Logger.e("Error scanning app: ${app.packageName}", e)
            }
        }
        return results
    }
}
