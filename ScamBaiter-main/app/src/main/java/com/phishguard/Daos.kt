package com.phishguard

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface BlocklistDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(entries: List<BlocklistEntity>)

    @Query("SELECT * FROM blocklist")
    suspend fun all(): List<BlocklistEntity>

    @Query("SELECT * FROM blocklist WHERE value = :value LIMIT 1")
    suspend fun find(value: String): BlocklistEntity?

    @Query("SELECT COUNT(*) FROM blocklist")
    suspend fun count(): Int

    /** Single-row upsert. Used by the debug-only seeding path in Settings. */
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(entry: BlocklistEntity)

    @Query("SELECT * FROM blocklist WHERE type = :type")
    suspend fun allOfType(type: String): List<BlocklistEntity>

    @Query("SELECT COUNT(*) FROM blocklist WHERE type = :type")
    suspend fun countOfType(type: String): Int

    @Query("DELETE FROM blocklist")
    suspend fun clear()
}

@Dao
interface HistoryDao {

    @Insert
    suspend fun insert(entry: HistoryEntity): Long

    @Query("SELECT * FROM history ORDER BY checkedAt DESC LIMIT :limit")
    fun stream(limit: Int = 500): Flow<List<HistoryEntity>>

    @Query("SELECT * FROM history ORDER BY checkedAt DESC LIMIT :limit")
    suspend fun recent(limit: Int = 500): List<HistoryEntity>

    @Query("SELECT COUNT(*) FROM history WHERE riskLevel != 'SAFE'")
    fun blockedCount(): Flow<Int>

    // --- Home-screen dashboard aggregates ---------------------------------
    //
    // Note these count DANGEROUS only, whereas blockedCount() above counts everything that is not
    // SAFE. That difference is deliberate, not a copy-paste slip: HistoryActivity's header is a
    // "needed a second look" count, while the home screen advertises "threats blocked", and a
    // SUSPICIOUS verdict is a warning the user was still allowed to walk through on one tap.
    // Counting those as blocks would overstate what the app actually stopped.

    @Query("SELECT COUNT(*) FROM history")
    suspend fun totalChecked(): Int

    @Query("SELECT COUNT(*) FROM history WHERE riskLevel = 'DANGEROUS'")
    suspend fun totalBlocked(): Int

    @Query("SELECT * FROM history WHERE riskLevel = 'DANGEROUS' ORDER BY checkedAt DESC LIMIT 1")
    suspend fun mostRecentBlock(): HistoryEntity?

    @Query("DELETE FROM history")
    suspend fun clear()

    /** Keeps the log from growing without bound on a heavily used device. */
    @Query("DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY checkedAt DESC LIMIT :keep)")
    suspend fun trimTo(keep: Int)
}

@Dao
interface ReportDao {

    @Insert
    suspend fun insert(report: ReportEntity): Long

    @Query("SELECT * FROM report_queue ORDER BY createdAt ASC LIMIT :limit")
    suspend fun batch(limit: Int): List<ReportEntity>

    @Query("DELETE FROM report_queue WHERE id IN (:ids)")
    suspend fun delete(ids: List<Long>)

    @Query("UPDATE report_queue SET attempts = attempts + 1 WHERE id IN (:ids)")
    suspend fun markAttempted(ids: List<Long>)

    @Query("DELETE FROM report_queue WHERE attempts >= :maxAttempts")
    suspend fun dropExhausted(maxAttempts: Int)

    @Query("SELECT COUNT(*) FROM report_queue")
    suspend fun count(): Int

    @Query("DELETE FROM report_queue")
    suspend fun clear()
}
