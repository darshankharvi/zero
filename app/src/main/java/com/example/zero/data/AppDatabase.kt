package com.example.zero.data

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import com.example.zero.storage.DBManager

@Database(entities = [PolicyRule::class, ThreatEvent::class, ConnectionLog::class], version = 1, exportSchema = false)
abstract class AppDatabase : RoomDatabase() {
    abstract fun policyDao(): PolicyDao
    abstract fun threatDao(): ThreatDao
    abstract fun connectionLogDao(): ConnectionLogDao

    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null

        fun getDatabase(context: Context): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                val instance = DBManager.buildDatabase(context)
                INSTANCE = instance
                instance
            }
        }
    }
}
