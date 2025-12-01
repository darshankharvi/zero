package com.example.zero.ui

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.example.zero.R
import com.example.zero.data.AppDatabase
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

class ThreatLogActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_threat_log)

        val recyclerView = findViewById<RecyclerView>(R.id.recycler_threats)
        recyclerView.layoutManager = LinearLayoutManager(this)

        val db = AppDatabase.getDatabase(this)
        
        lifecycleScope.launch {
            db.threatDao().getRecentThreats().collectLatest { threats ->
                recyclerView.adapter = ThreatLogAdapter(threats)
            }
        }
    }
}
