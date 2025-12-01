package com.example.zero.ui

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.ImageView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.example.zero.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class AppExclusionActivity : AppCompatActivity() {

    private lateinit var adapter: AppExclusionAdapter

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_app_exclusion)

        val recycler = findViewById<RecyclerView>(R.id.recycler_apps)
        recycler.layoutManager = LinearLayoutManager(this)
        
        adapter = AppExclusionAdapter(emptyList(), PolicyManager.getExcludedApps()) { pkg, isExcluded ->
            if (isExcluded) {
                PolicyManager.addExcludedApp(pkg)
            } else {
                PolicyManager.removeExcludedApp(pkg)
            }
        }
        recycler.adapter = adapter

        loadApps()
    }

    private fun loadApps() {
        CoroutineScope(Dispatchers.IO).launch {
            val pm = packageManager
            val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM == 0) || (it.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0) }
                .sortedBy { it.loadLabel(pm).toString() }

            withContext(Dispatchers.Main) {
                adapter.updateData(apps)
            }
        }
    }

    class AppExclusionAdapter(
        private var apps: List<ApplicationInfo>,
        private var excluded: Set<String>,
        private val onToggle: (String, Boolean) -> Unit
    ) : RecyclerView.Adapter<AppExclusionAdapter.ViewHolder>() {

        fun updateData(newApps: List<ApplicationInfo>) {
            apps = newApps
            notifyDataSetChanged()
        }

        class ViewHolder(view: View) : RecyclerView.ViewHolder(view) {
            val icon: ImageView = view.findViewById(R.id.img_app_icon)
            val name: TextView = view.findViewById(R.id.text_app_name)
            val pkg: TextView = view.findViewById(R.id.text_package_name)
            val check: CheckBox = view.findViewById(R.id.check_exclude)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ViewHolder {
            val view = LayoutInflater.from(parent.context)
                .inflate(R.layout.item_app_exclusion, parent, false)
            return ViewHolder(view)
        }

        override fun onBindViewHolder(holder: ViewHolder, position: Int) {
            val app = apps[position]
            val pm = holder.itemView.context.packageManager
            
            holder.name.text = app.loadLabel(pm)
            holder.pkg.text = app.packageName
            holder.icon.setImageDrawable(app.loadIcon(pm))
            
            holder.check.setOnCheckedChangeListener(null)
            holder.check.isChecked = excluded.contains(app.packageName)
            
            holder.check.setOnCheckedChangeListener { _, isChecked ->
                if (isChecked) {
                    excluded = excluded + app.packageName
                } else {
                    excluded = excluded - app.packageName
                }
                onToggle(app.packageName, isChecked)
            }
        }

        override fun getItemCount(): Int = apps.size
    }
}