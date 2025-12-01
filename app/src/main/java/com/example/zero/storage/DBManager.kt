package com.example.zero.storage

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.sqlite.db.SupportSQLiteDatabase
import com.example.zero.data.AppDatabase
import com.example.zero.util.Logger

object DBManager {
    private const val DB_NAME = "zero_vpn.db"

    fun buildDatabase(context: Context): AppDatabase {
        return Room.databaseBuilder(
            context.applicationContext,
            AppDatabase::class.java,
            DB_NAME
        )
        .addCallback(object : RoomDatabase.Callback() {
            override fun onCreate(db: SupportSQLiteDatabase) {
                super.onCreate(db)
                Logger.i("Database created")
            }
            override fun onOpen(db: SupportSQLiteDatabase) {
                super.onOpen(db)
                // Enable Write-Ahead Logging for performance
                db.query("PRAGMA journal_mode=WAL;").close()
            }
        })
        .fallbackToDestructiveMigration() // For prototype only
        .build()
    }
}
