package com.example.zero.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface PolicyDao {
    @Query("SELECT * FROM policies ORDER BY priority DESC")
    fun getAllPolicies(): Flow<List<PolicyRule>>

    @Insert
    suspend fun insert(policy: PolicyRule)

    @Query("DELETE FROM policies WHERE id = :id")
    suspend fun delete(id: Int)
}

@Dao
interface ThreatDao {
    @Insert
    suspend fun insert(threat: ThreatEvent)

    @Query("SELECT * FROM threats ORDER BY timestamp DESC LIMIT 100")
    fun getRecentThreats(): Flow<List<ThreatEvent>>
}

@Dao
interface ConnectionLogDao {
    @Insert
    suspend fun insert(log: ConnectionLog)

    @Query("SELECT * FROM connection_logs ORDER BY timestamp DESC LIMIT 500")
    fun getRecentLogs(): Flow<List<ConnectionLog>>

    @Query("SELECT * FROM connection_logs WHERE isBlocked = 1 ORDER BY timestamp DESC LIMIT 100")
    fun getBlockedLogs(): Flow<List<ConnectionLog>>
    
    @Query("DELETE FROM connection_logs WHERE timestamp < :cutoff")
    suspend fun deleteOldLogs(cutoff: Long)
}
