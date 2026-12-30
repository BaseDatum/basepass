// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

package app.basepass.android.vault

/**
 * Frozen Seam W5-S2 backup & device-transfer exclusion policy.
 *
 * Mirrors `res/xml/data_extraction_rules.xml` and `res/xml/full_backup_content.xml`, identifying
 * sensitive vault SQLite databases, WAL/SHM/journal sidecars, Private Base lock files, and
 * encrypted account sidecars that must never leave the device via OS backups or D2D transfer.
 */
object BackupExclusionPolicy {

    /** Glob patterns of sensitive vault database and sidecar files excluded from OS backups. */
    val EXCLUDED_DATABASE_PATTERNS: List<String> = listOf(
        "*.db",
        "*.db-wal",
        "*.db-shm",
        "*.db-journal",
        "*.sqlite",
        "*.sqlite3",
        "*.sqlite-wal",
        "*.sqlite-shm",
        "*.sqlite-journal",
        "*.privatebase-lock",
        "*.privatebase-backup",
        "*.privatebase-account",
        "*.pb-key",
        "*.blobs",
        "vaults/*",
    )

    private val SENSITIVE_SUFFIXES: List<String> = listOf(
        ".db",
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".sqlite",
        ".sqlite3",
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite-journal",
        ".privatebase-lock",
        ".privatebase-backup",
        ".privatebase-account",
        ".pb-key",
        ".blobs",
    )

    private val SENSITIVE_EXACT_NAMES: Set<String> = setOf(
        ".privatebase-lock",
        ".privatebase-account",
        "privatebase-lock",
        "vault.key",
        "master.key",
    )

    /**
     * Return `true` when [filename] (basename or relative path) refers to a sensitive BasePass
     * vault database, SQLite WAL/SHM/journal sidecar, Private Base lock/account file, or blob store.
     */
    fun isSensitiveVaultFile(filename: String): Boolean {
        val normalized = filename.trim().replace('\\', '/').lowercase()
        if (normalized.isEmpty()) {
            return false
        }

        val trimmedPath = normalized.trimStart('/')
        if (trimmedPath.startsWith("vaults/") ||
            trimmedPath.contains("/vaults/") ||
            trimmedPath.startsWith("privatebase/") ||
            trimmedPath.contains("/privatebase/")
        ) {
            return true
        }

        val basename = trimmedPath.substringAfterLast('/')
        if (basename.isEmpty()) {
            return false
        }
        if (basename in SENSITIVE_EXACT_NAMES) {
            return true
        }
        return SENSITIVE_SUFFIXES.any { suffix -> basename.endsWith(suffix) }
    }
}
