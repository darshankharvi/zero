package com.example.zero.util

import android.content.Context
import android.content.SharedPreferences
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay

object TelemetryManager {
    private const val PREF_NAME = "zero_telemetry"
    private lateinit var prefs: SharedPreferences
    
    private val rxBytes = AtomicLong(0)
    private val txBytes = AtomicLong(0)
    private val threatCount = AtomicLong(0)
    private var initialized = false

    fun init(context: Context) {
        if (initialized) return
        prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        
        rxBytes.set(prefs.getLong("bytes_rx", 0))
        txBytes.set(prefs.getLong("bytes_tx", 0))
        threatCount.set(prefs.getLong("threats", 0))
        
        initialized = true
        startPersistLoop()
    }

    private fun startPersistLoop() {
        CoroutineScope(Dispatchers.IO).launch {
            while (true) {
                delay(5000) // Persist every 5 seconds
                persist()
            }
        }
    }

    private fun persist() {
        if (!::prefs.isInitialized) return
        prefs.edit()
            .putLong("bytes_rx", rxBytes.get())
            .putLong("bytes_tx", txBytes.get())
            .putLong("threats", threatCount.get())
            .apply()
    }

    fun incrementBytesRx(bytes: Long) {
        rxBytes.addAndGet(bytes)
    }

    fun incrementBytesTx(bytes: Long) {
        txBytes.addAndGet(bytes)
    }

    fun incrementThreats() {
        threatCount.incrementAndGet()
        persist() // Persist threats immediately as they are rare and important
    }

    fun getStats(): String {
        val rx = rxBytes.get()
        val tx = txBytes.get()
        val threats = threatCount.get()
        return "RX: ${rx / 1024} KB, TX: ${tx / 1024} KB, Threats: $threats"
    }
    
    fun getStatsRaw(): Pair<Long, Long> {
        return Pair(rxBytes.get(), txBytes.get())
    }
}
