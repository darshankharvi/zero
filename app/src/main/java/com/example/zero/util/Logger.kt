package com.example.zero.util

import android.content.Context
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.io.FileWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

object Logger {
    private const val TAG = "ZeroVPN"
    private var logDir: File? = null
    private const val MAX_FILE_SIZE = 5 * 1024 * 1024 // 5MB
    private const val MAX_FILES = 3
    private val executor = Executors.newSingleThreadExecutor()

    fun init(context: Context) {
        logDir = File(context.filesDir, "logs")
        if (logDir?.exists() == false) {
            logDir?.mkdirs()
        }
    }

    fun d(msg: String) {
        Log.d(TAG, msg)
        writeLog("DEBUG", msg)
    }

    fun e(msg: String, tr: Throwable? = null) {
        Log.e(TAG, msg, tr)
        val stackTrace = tr?.stackTraceToString() ?: ""
        writeLog("ERROR", "$msg\n$stackTrace")
    }

    fun i(msg: String) {
        Log.i(TAG, msg)
        writeLog("INFO", msg)
    }

    fun w(msg: String) {
        Log.w(TAG, msg)
        writeLog("WARN", msg)
    }

    private fun writeLog(level: String, msg: String) {
        val dir = logDir ?: return
        executor.execute {
            try {
                val file = File(dir, "app.log")
                if (file.exists() && file.length() > MAX_FILE_SIZE) {
                    rotateLogs(dir)
                }
                
                val entry = JSONObject()
                entry.put("ts", System.currentTimeMillis())
                entry.put("time", SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(Date()))
                entry.put("lvl", level)
                entry.put("msg", msg)
                
                FileWriter(file, true).use { writer ->
                    writer.append(entry.toString()).append("\n")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to write log", e)
            }
        }
    }

    private fun rotateLogs(dir: File) {
        val last = File(dir, "app.log.${MAX_FILES - 1}")
        if (last.exists()) last.delete()

        for (i in MAX_FILES - 2 downTo 1) {
            val f = File(dir, "app.log.$i")
            if (f.exists()) {
                f.renameTo(File(dir, "app.log.${i + 1}"))
            }
        }
        
        val current = File(dir, "app.log")
        if (current.exists()) {
            current.renameTo(File(dir, "app.log.1"))
        }
    }
    
    fun getLogFiles(): List<File> {
        return logDir?.listFiles()?.toList() ?: emptyList()
    }
}
