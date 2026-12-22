package com.phishguard

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [BlocklistEntity::class, HistoryEntity::class, ReportEntity::class],
    version = 2,
    exportSchema = false
)
abstract class AppDatabase : RoomDatabase() {

    abstract fun blocklistDao(): BlocklistDao
    abstract fun historyDao(): HistoryDao
    abstract fun reportDao(): ReportDao

    companion object {

        /**
         * v1 -> v2: `history.indicatorType` distinguishes a checked link from a screened call.
         *
         * Written as a real migration rather than leaning on the destructive fallback below,
         * because the fallback would wipe the history the home-screen counters read — and the
         * likeliest moment to hit this upgrade is installing a new build on the demo phone, which
         * is exactly when losing the seeded demo data hurts most. Existing rows are all links.
         */
        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "ALTER TABLE history ADD COLUMN indicatorType TEXT NOT NULL DEFAULT '" +
                        HistoryEntity.INDICATOR_LINK + "'"
                )
            }
        }

        @Volatile
        private var instance: AppDatabase? = null

        fun get(context: Context): AppDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(
                context.applicationContext,
                AppDatabase::class.java,
                "scambaiter.db"
            )
                .addMigrations(MIGRATION_1_2)
                // Kept as a backstop for any *future* schema change that arrives without a
                // migration: the blocklist is re-syncable and history is a convenience log, so a
                // wipe beats crashing in the user's face. Migrations above take precedence.
                .fallbackToDestructiveMigration()
                .build()
                .also { instance = it }
        }
    }
}
