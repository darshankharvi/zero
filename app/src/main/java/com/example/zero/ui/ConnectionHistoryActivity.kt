package com.example.zero.ui

import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.example.zero.R
import com.example.zero.data.AppDatabase
import com.example.zero.data.ConnectionLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class ConnectionHistoryActivity : AppCompatActivity() {

    private lateinit var adapter: HistoryAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_connection_history)

        val recycler = findViewById<RecyclerView>(R.id.recycler_history)
        recycler.layoutManager = LinearLayoutManager(this)
        adapter = HistoryAdapter()
        recycler.adapter = adapter

        val dao = AppDatabase.getDatabase(this).connectionLogDao()
        
        CoroutineScope(Dispatchers.IO).launch {
            dao.getRecentLogs().collectLatest { logs ->
                withContext(Dispatchers.Main) {
                    adapter.submitList(logs)
                }
            }
        }
    }

    class HistoryAdapter : RecyclerView.Adapter<HistoryAdapter.ViewHolder>() {
        private var items: List<ConnectionLog> = emptyList()
        private val dateFormat = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

        fun submitList(newItems: List<ConnectionLog>) {
            items = newItems
            notifyDataSetChanged()
        }

        class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
            val time: TextView = view.findViewById(R.id.text_timestamp)
            val status: TextView = view.findViewById(R.id.text_status)
            val dest: TextView = view.findViewById(R.id.text_destination)
            val uid: TextView = view.findViewById(R.id.text_app_uid)
            val data: TextView = view.findViewById(R.id.text_data)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_connection_log, parent, false)
            return ViewHolder(view)
        }

        override fun onBindViewHolder(holder: ViewHolder, position: Int) {
            val item = items[position]
            holder.time.text = dateFormat.format(Date(item.timestamp))
            
            if (item.isBlocked) {
                holder.status.text = "BLOCKED"
                holder.status.setTextColor(0xFFFF0000.toInt()) // Red
            } else {
                holder.status.text = "ALLOWED"
                holder.status.setTextColor(0xFF4CAF50.toInt()) // Green
            }

            holder.dest.text = "${item.ipAddress}:${item.port} (${item.protocol})"
            holder.uid.text = "UID: ${item.appUid}"
            
            val up = item.bytesSent / 1024
            val down = item.bytesReceived / 1024
            holder.data.text = "↑ ${up}KB  ↓ ${down}KB"
        }

        override fun getItemCount() = items.size
    }
}
