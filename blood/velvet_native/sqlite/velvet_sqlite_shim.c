/* velvet_sqlite_shim: the part of the SQLite C API the brain uses.
 *
 * - Results are plain SQLite result codes (extended). Text comes back through
 *   caller-owned buffers: no function returns a pointer into SQLite.
 * - Bound text and blobs are copied (SQLITE_TRANSIENT), so no caller pointer
 *   is kept after a call returns.
 * - Connections are opened with SQLITE_OPEN_FULLMUTEX: a statement may be used
 *   on another thread than the one that is using its connection.
 */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <sqlite3.h>

/* Room is written even when the text is cut; returns the full length. */
static int64_t copy_out(const void *from, int64_t len, uint8_t *out, size_t cap) {
    size_t n = (uint64_t)len < cap ? (size_t)len : cap;
    if (n > 0) memcpy(out, from, n);
    return len;
}

int32_t vs_version(void) {
    return sqlite3_libversion_number();
}

/* mode: 0 read-only, 1 read-write, 2 read-write and create. */
sqlite3 *vs_open(const char *path, int32_t mode, int32_t busy_ms, int32_t *rc) {
    static const int modes[] = {
        SQLITE_OPEN_READONLY,
        SQLITE_OPEN_READWRITE,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
    };
    sqlite3 *db = NULL;
    if (mode < 0 || mode > 2) {
        *rc = SQLITE_MISUSE;
        return NULL;
    }
    *rc = sqlite3_open_v2(path, &db, modes[mode] | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_EXRESCODE, NULL);
    if (*rc == SQLITE_OK) *rc = sqlite3_busy_timeout(db, busy_ms);
    if (*rc == SQLITE_OK) return db;
    sqlite3_close_v2(db);
    return NULL;
}

/* A statement that outlives its connection stays valid until it is finalized. */
void vs_close(sqlite3 *db) {
    sqlite3_close_v2(db);
}

/* Any number of statements; rows are discarded. */
int32_t vs_exec(sqlite3 *db, const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

/* A consistent copy of `db`, WAL included, into a new database at `path`. */
int32_t vs_backup(sqlite3 *db, const char *path) {
    sqlite3 *to = NULL;
    sqlite3_backup *copy;
    int rc = sqlite3_open_v2(path, &to, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_EXRESCODE, NULL);
    if (rc == SQLITE_OK) {
        copy = sqlite3_backup_init(to, "main", db, "main");
        if (copy == NULL) {
            rc = sqlite3_extended_errcode(to);
        } else {
            rc = sqlite3_backup_step(copy, -1);
            sqlite3_backup_finish(copy);
            if (rc == SQLITE_DONE) rc = SQLITE_OK;
        }
    }
    sqlite3_close_v2(to);
    return rc;
}

int64_t vs_changes(sqlite3 *db) {
    return sqlite3_changes64(db);
}

int32_t vs_in_transaction(sqlite3 *db) {
    return !sqlite3_get_autocommit(db);
}

int64_t vs_error(sqlite3 *db, uint8_t *out, size_t cap) {
    const char *text = sqlite3_errmsg(db);
    return copy_out(text, (int64_t)strlen(text), out, cap);
}

/* Exactly one statement: anything but white space after it is SQLITE_MISUSE. */
sqlite3_stmt *vs_prepare(sqlite3 *db, const uint8_t *sql, size_t len, int32_t *rc) {
    const char *text = (const char *)sql, *tail = NULL;
    sqlite3_stmt *stmt = NULL;
    if (len == 0 || len > INT_MAX) {
        *rc = SQLITE_MISUSE;
        return NULL;
    }
    *rc = sqlite3_prepare_v3(db, text, (int)len, SQLITE_PREPARE_PERSISTENT, &stmt, &tail);
    if (*rc != SQLITE_OK) return NULL;
    while (tail < text + len && strchr(" \t\r\n;", *tail) != NULL && *tail != '\0') tail++;
    if (stmt == NULL || tail != text + len) {
        sqlite3_finalize(stmt);
        *rc = SQLITE_MISUSE;
        return NULL;
    }
    return stmt;
}

void vs_finalize(sqlite3_stmt *stmt) {
    sqlite3_finalize(stmt);
}

/* SQLITE_ROW, SQLITE_DONE or an error. */
int32_t vs_step(sqlite3_stmt *stmt) {
    return sqlite3_step(stmt);
}

/* Ready to run again, with every parameter NULL. */
void vs_reset(sqlite3_stmt *stmt) {
    sqlite3_reset(stmt);
    sqlite3_clear_bindings(stmt);
}

int32_t vs_bind_null(sqlite3_stmt *stmt, int32_t at) {
    return sqlite3_bind_null(stmt, at);
}

int32_t vs_bind_int(sqlite3_stmt *stmt, int32_t at, int64_t value) {
    return sqlite3_bind_int64(stmt, at, value);
}

int32_t vs_bind_real(sqlite3_stmt *stmt, int32_t at, double value) {
    return sqlite3_bind_double(stmt, at, value);
}

int32_t vs_bind_text(sqlite3_stmt *stmt, int32_t at, const uint8_t *text, size_t len) {
    return sqlite3_bind_text64(stmt, at, len == 0 ? "" : (const char *)text, len, SQLITE_TRANSIENT, SQLITE_UTF8);
}

int32_t vs_bind_blob(sqlite3_stmt *stmt, int32_t at, const uint8_t *data, size_t len) {
    if (len == 0) return sqlite3_bind_zeroblob(stmt, at, 0);
    return sqlite3_bind_blob64(stmt, at, data, len, SQLITE_TRANSIENT);
}

/* SQLITE_INTEGER 1, SQLITE_FLOAT 2, SQLITE_TEXT 3, SQLITE_BLOB 4, SQLITE_NULL 5. */
int32_t vs_column_type(sqlite3_stmt *stmt, int32_t at) {
    return sqlite3_column_type(stmt, at);
}

int64_t vs_column_int(sqlite3_stmt *stmt, int32_t at) {
    return sqlite3_column_int64(stmt, at);
}

double vs_column_real(sqlite3_stmt *stmt, int32_t at) {
    return sqlite3_column_double(stmt, at);
}

/* The bytes of a text or blob column. */
int64_t vs_column_bytes(sqlite3_stmt *stmt, int32_t at, uint8_t *out, size_t cap) {
    const void *data = sqlite3_column_blob(stmt, at);
    return copy_out(data, sqlite3_column_bytes(stmt, at), out, cap);
}
