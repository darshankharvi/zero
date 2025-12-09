package com.example.zero.data

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "policies")
data class PolicyRule(
    @PrimaryKey(autoGenerate = true) val id: Int = 0,
    val type: String, // PACKAGE, DOMAIN, IP
    val value: String,
    val action: String, // ALLOW, BLOCK, ANALYZE
    val priority: Int,
    val createdAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "threats")
data class ThreatEvent(
    @PrimaryKey(autoGenerate = true) val id: Int = 0,
    val timestamp: Long,
    val type: String,
    val details: String,
    val severity: Int,
    val evidencePath: String? = null
)

@Entity(tableName = "connection_logs")
data class ConnectionLog(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val appUid: Int,
    val domain: String?,
    val ipAddress: String,
    val protocol: String, // TCP, UDP
    val port: Int,
    val bytesSent: Long,
    val bytesReceived: Long,
    val isBlocked: Boolean,
    val sni: String? = null,
    val riskScore: Float = 0.0f,
    val threatLevel: Int = 0
)
