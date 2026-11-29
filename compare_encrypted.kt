package com.embergard.core.data.local

import android.content.Context
import android.system.Os
import android.system.OsConstants
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteOpenHelper
import net.zetetic.database.DatabaseErrorHandler
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteNotADatabaseException
import net.zetetic.database.sqlcipher.SQLiteOpenHelper
import java.io.File
import java.io.RandomAccessFile

internal enum class EncryptedStore(
    val fileName: String,
    val versions: IntRange,
    val tables: List<String>
) {
    SECURITY("embergard_database", 6..9, listOf("scan_results", "security_findings")),
    CHAT("embergard_chat.db", 1..1, listOf("chat_messages", "chat_sessions", "rag_memory"))
}

// A damaged or unreadable file must never trigger SQLCipher's default deletion handler.
private val preserveDatabase = DatabaseErrorHandler { _, _ -> }

internal fun <T : RoomDatabase> openEncryptedRoomDatabase(
    context: Context,
    databaseClass: Class<T>,
    store: EncryptedStore,
    passphrase: ByteArray,
    vararg migrations: Migration
): T {
    System.loadLibrary("sqlcipher")
    val file = context.getDatabasePath(store.fileName)
    val existing = file.isFile && file.length() > 0
    check(existing || !file.hasJournal()) { "Database file is missing or empty while a journal exists" }

    fun open(): T {
        // SQLCipher's pool can open new connections after this function returns.
        val helperKey = passphrase.copyOf()
        var database: T? = null
        try {
            val opened = Room.databaseBuilder(context, databaseClass, store.fileName)
                .openHelperFactory(PreservingFactory(helperKey))
                .addMigrations(*migrations)
                .build()
            database = opened
            opened.openHelper.writableDatabase.query("SELECT 1").use { check(it.moveToFirst()) }
            return opened
        } catch (failure: Exception) {
            try {
                database?.close()
            } finally {
                helperKey.fill(0)
            }
            throw failure
        }
    }

    try {
        return open()
    } catch (failure: SQLiteNotADatabaseException) {
        if (!existing) throw failure
        recoverLegacyDatabase(file, store, passphrase)
    }
    return open()
}

private class PreservingFactory(
    private val passphrase: ByteArray
) : SupportSQLiteOpenHelper.Factory {
    override fun create(configuration: SupportSQLiteOpenHelper.Configuration): SupportSQLiteOpenHelper {
        val callback = configuration.callback
        return object : SQLiteOpenHelper(
            configuration.context, configuration.name, passphrase, null,
            callback.version, 0, preserveDatabase, null, false
        ) {
            override fun onConfigure(db: SQLiteDatabase) = callback.onConfigure(db)
            override fun onCreate(db: SQLiteDatabase) = callback.onCreate(db)
            override fun onUpgrade(db: SQLiteDatabase, from: Int, to: Int) = callback.onUpgrade(db, from, to)
            override fun onDowngrade(db: SQLiteDatabase, from: Int, to: Int) = callback.onDowngrade(db, from, to)
            override fun onOpen(db: SQLiteDatabase) = callback.onOpen(db)
        }
    }
}

private fun recoverLegacyDatabase(file: File, store: EncryptedStore, passphrase: ByteArray) {
    val directory = checkNotNull(file.parentFile)
    val staging = File(directory, "${file.name}.rekey")
    val legacyPassphrase = ByteArray(32) // The old key generator cleared its return buffer before Room used it.

    try {
        // These stores open once per app process. No Room connection is live during recovery.
        SQLiteDatabase.deleteDatabase(staging)
        check(!staging.exists() && !staging.hasJournal()) { "Cannot clear an interrupted recovery copy" }

        openCipherFile(file, legacyPassphrase, SQLiteDatabase.OPEN_READWRITE).use { legacy ->
            requireKnownSchema(legacy, store)
            // SQLCipher 4 cannot rekey with WAL enabled. First finish the original database's journal
            // so the copy includes every committed record and no old journal can follow the rename.
            legacy.query("PRAGMA wal_checkpoint(TRUNCATE)").use { cursor ->
                check(cursor.moveToFirst() && cursor.getInt(0) == 0) { "Database checkpoint is busy" }
            }
            legacy.query("PRAGMA journal_mode=DELETE").use { cursor ->
                check(cursor.moveToFirst() && cursor.getString(0).equals("delete", ignoreCase = true)) {
                    "Could not switch to rollback journalling"
                }
            }
        }
        check(!file.hasJournal()) { "A transaction journal remains after checkpoint" }

        // Rekey the copy so a kill, corrupt page or full disk during rekey leaves the live store readable.
        file.copyTo(staging)
        openCipherFile(staging, legacyPassphrase, SQLiteDatabase.OPEN_READWRITE).use { copy ->
            copy.changePassword(passphrase)
        }
        openCipherFile(staging, passphrase, SQLiteDatabase.OPEN_READONLY).use { copy ->
            requireKnownSchema(copy, store)
            copy.query("PRAGMA integrity_check(1)").use { cursor ->
                check(cursor.moveToFirst() && cursor.getString(0) == "ok" && !cursor.moveToNext()) {
                    "Rekeyed database failed integrity verification"
                }
            }
            copy.query("PRAGMA cipher_integrity_check").use { cursor ->
                check(!cursor.moveToFirst()) { "Rekeyed database failed page authentication" }
            }
        }
        check(!staging.hasJournal() && !file.hasJournal()) { "Unexpected database journal during recovery" }
        RandomAccessFile(staging, "rw").use { it.fd.sync() }
        Os.rename(staging.path, file.path)
        val directoryFd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(directoryFd)
        } finally {
            Os.close(directoryFd)
        }
    } finally {
        legacyPassphrase.fill(0)
        SQLiteDatabase.deleteDatabase(staging)
    }
}

private fun openCipherFile(file: File, key: ByteArray, flags: Int): SQLiteDatabase =
    SQLiteDatabase.openDatabase(file.path, key, null, flags, preserveDatabase, null)

private fun requireKnownSchema(database: SQLiteDatabase, store: EncryptedStore) {
    check(database.version in store.versions) { "Unsupported legacy database version" }
    database.query("SELECT identity_hash FROM room_master_table WHERE id = 42").use { cursor ->
        check(cursor.moveToFirst() && !cursor.getString(0).isNullOrBlank()) { "Missing Room schema identity" }
    }
    for (table in store.tables) {
        database.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", arrayOf(table)).use {
            check(it.moveToFirst()) { "Unexpected legacy database schema" }
        }
    }
}

private fun File.hasJournal(): Boolean = File("$path-wal").exists() || File("$path-journal").exists()