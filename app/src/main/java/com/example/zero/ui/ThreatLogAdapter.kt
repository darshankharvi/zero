package com.example.zero.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.example.zero.R
import com.example.zero.data.ThreatEvent
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class ThreatLogAdapter(private val threats: List<ThreatEvent>) : RecyclerView.Adapter<ThreatLogAdapter.ViewHolder>() {

    class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val type: TextView = view.findViewById(R.id.text_threat_type)
        val details: TextView = view.findViewById(R.id.text_threat_details)
        val time: TextView = view.findViewById(R.id.text_threat_time)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
        val view = LayoutInflater.from(parent.context).inflate(R.layout.item_threat_log, parent, false)
        return ViewHolder(view)
    }

    override fun onBindViewHolder(holder: ViewHolder, position: Int) {
        val threat = threats[position]
        holder.type.text = threat.type
        holder.details.text = threat.details
        holder.time.text = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(Date(threat.timestamp))
    }

    override fun getItemCount() = threats.size
}
