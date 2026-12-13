//! Multi-device SQLite WAL baseline database with `PRAGMA user_version` migrations and
//! atomic `VACUUM INTO 'baselines.db.bak.<ver>'` pre-upgrade backups.
//!
//! Enforced connection pragmas:
//! - `PRAGMA journal_mode = WAL;`
//! - `PRAGMA foreign_keys = ON;`
//! - `PRAGMA synchronous = NORMAL;`
//! - `PRAGMA busy_timeout = 5000;`

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::forensic_bundler::ForensicError;
use crate::log_aggregator::create_file_0600;

/// Safe hard upper limits for unbounded `list_*` queries to prevent memory exhaustion.
pub const MAX_DEVICES_LIST_LIMIT: i64 = 1_000;
pub const MAX_RUNS_LIST_LIMIT: i64 = 5_000;
pub const MAX_STAGE_TIMINGS_LIST_LIMIT: i64 = 10_000;
pub const MAX_METRICS_LIST_LIMIT: i64 = 50_000;
pub const MAX_ANOMALIES_LIST_LIMIT: i64 = 10_000;
pub const MAX_BUNDLES_LIST_LIMIT: i64 = 5_000;

/// Frozen v1 baseline schema embedded at compile time.
pub const MIGRATION_V1_SQL: &str = include_str!("../migrations/0001_init.sql");

/// Current built-in schema version.
pub const LATEST_SCHEMA_VERSION: i32 = 1;

/// Single embedded forward-only SQLite migration step.
#[derive(Debug, Clone, Copy)]
pub struct MigrationStep {
    pub version: i32,
    pub name: &'static str,
    pub sql: &'static str,
}

/// Built-in schema migration list.
pub const DEFAULT_MIGRATIONS: &[MigrationStep] = &[MigrationStep {
    version: 1,
    name: "0001_init",
    sql: MIGRATION_V1_SQL,
}];

/// Errors returned by [`SqliteStore`].
#[derive(Debug, Error)]
pub enum SqliteStoreError {
    #[error("refusing to open SQLite database in memory-backed path '{0}'")]
    UnsafeDatabasePath(PathBuf),

    #[error("database path '{0}' is not valid UTF-8")]
    NonUtf8Path(PathBuf),

    #[error("SQLite error: {0}")]
    Sql(#[from] rusqlite::Error),

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid run status '{0}' (must be running|pass|fail|aborted)")]
    InvalidRunStatus(String),

    #[error("migration to version {target_version} failed (backup at '{backup_path:?}'): {reason}")]
    MigrationFailed {
        target_version: i32,
        backup_path: Option<PathBuf>,
        reason: String,
    },

    #[error("backup integrity check failed for '{path}': {detail}")]
    CorruptBackup { path: PathBuf, detail: String },

    #[error("database schema version {current} is newer than supported version {supported}")]
    UnsupportedFutureSchema { current: i32, supported: i32 },
}

/// Allowed values for `runs.status` matching `0001_init.sql` CHECK constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Pass,
    Fail,
    Aborted,
}

impl RunStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Aborted => "aborted",
        }
    }

    /// Parses a stored SQL status string into [`RunStatus`].
    pub fn parse(s: &str) -> Result<Self, SqliteStoreError> {
        match s {
            "running" => Ok(Self::Running),
            "pass" => Ok(Self::Pass),
            "fail" => Ok(Self::Fail),
            "aborted" => Ok(Self::Aborted),
            other => Err(SqliteStoreError::InvalidRunStatus(other.to_owned())),
        }
    }
}

/// Row model for table `devices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub alias: String,
    pub adapter: String,
    pub os_family: String,
    pub last_seen_ms: i64,
    pub peer_pubkey_hex: Option<String>,
    pub last_wifi_addr: Option<String>,
}

/// Row model for table `runs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    pub device_id: String,
    pub build_tag: String,
    pub suite_name: String,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub status: RunStatus,
    pub boot_crash_delta: i64,
    pub avc_delta: i64,
    pub summary_json: String,
}

/// Row model for table `stage_timings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageTimingRecord {
    pub id: Option<i64>,
    pub run_id: String,
    pub boot_index: i64,
    pub from_state: String,
    pub to_state: String,
    pub elapsed_ms: i64,
}

/// Row model for table `metrics_timeseries`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSampleRecord {
    pub id: Option<i64>,
    pub run_id: String,
    pub pts_us: i64,
    pub wall_ms: i64,
    pub metric_name: String,
    pub metric_value: f64,
    pub display_id: i64,
}

/// Row model for table `anomalies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalyRecord {
    pub id: Option<i64>,
    pub run_id: String,
    pub detected_at_ms: i64,
    pub kind: String,
    pub severity: String,
    pub detail_json: String,
}

/// Row model for table `forensic_bundles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundleRecord {
    pub bundle_id: String,
    pub run_id: Option<String>,
    pub device_id: String,
    pub created_at_ms: i64,
    pub bundle_dir: String,
    pub sha256sums_hash: String,
    pub privacy_blanked_intervals: i64,
}

/// Thread-safe single-writer SQLite WAL baseline store.
pub struct SqliteStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore")
            .field("db_path", &self.db_path)
            .finish()
    }
}

pub(crate) struct ComparisonInput {
    pub run: RunRecord,
    pub stages: Vec<StageTimingRecord>,
    pub metrics: Vec<MetricSampleRecord>,
    pub unambiguous: bool,
}

impl SqliteStore {
    /// Opens `<state_dir>/baselines.db` with enforced WAL pragmas and runs embedded migrations.
    pub fn open_in_state_dir(state_dir: impl AsRef<Path>) -> Result<Self, SqliteStoreError> {
        let db_path = state_dir.as_ref().join("baselines.db");
        Self::open_with_migrations(&db_path, DEFAULT_MIGRATIONS)
    }

    /// Opens an explicit database file path with built-in migrations.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, SqliteStoreError> {
        Self::open_with_migrations(db_path.as_ref(), DEFAULT_MIGRATIONS)
    }

    /// Opens `db_path`, enforces mandatory PRAGMAs, and applies ordered `migrations` driven by
    /// `PRAGMA user_version`, creating an atomic `VACUUM INTO 'baselines.db.bak.<ver>'` backup
    /// before every upgrade from an existing schema version (`ver > 0`).
    pub fn open_with_migrations(
        db_path: &Path,
        migrations: &[MigrationStep],
    ) -> Result<Self, SqliteStoreError> {
        validate_safe_db_path(db_path)?;
        if let Ok(meta) = fs::symlink_metadata(db_path)
            && meta.file_type().is_symlink()
        {
            return Err(SqliteStoreError::UnsafeDatabasePath(db_path.to_path_buf()));
        }
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| SqliteStoreError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let mut conn = Connection::open(db_path)?;
        apply_mandatory_pragmas(&conn)?;
        enforce_file_0600_if_exists(db_path)?;

        let max_supported = migrations.iter().map(|m| m.version).max().unwrap_or(0);
        let current_ver = read_user_version(&conn)?;
        if current_ver > max_supported {
            return Err(SqliteStoreError::UnsupportedFutureSchema {
                current: current_ver,
                supported: max_supported,
            });
        }

        let mut ver = current_ver;
        for step in migrations {
            if step.version <= ver {
                continue;
            }

            // Before upgrading an existing version (> 0), create a consistent atomic backup via
            // `VACUUM INTO '<db>.bak.<ver>'` (never raw file copy under WAL!).
            let backup_path = if ver > 0 {
                let bp = backup_path_for_version(db_path, ver);
                vacuum_into_atomic(&conn, &bp)?;
                Some(bp)
            } else {
                None
            };

            // Use `BEGIN IMMEDIATE` to serialize concurrent schema upgrades cleanly.
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let live_ver = read_user_version(&tx)?;
            if step.version <= live_ver {
                tx.commit()?;
                ver = live_ver;
                continue;
            }
            if let Err(err) = tx
                .execute_batch(step.sql)
                .and_then(|()| tx.pragma_update(None, "user_version", step.version))
            {
                let _ = tx.rollback();
                return Err(SqliteStoreError::MigrationFailed {
                    target_version: step.version,
                    backup_path,
                    reason: format!("step '{}' failed: {err}", step.name),
                });
            }
            tx.commit()?;
            ver = step.version;
        }

        enforce_db_and_sidecars_0600(db_path)?;

        Ok(Self {
            db_path: db_path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    /// Returns the filesystem path to `baselines.db`.
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Reads the current `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<i32, SqliteStoreError> {
        let conn = self.conn.lock();
        read_user_version(&conn)
    }

    /// Returns active `(journal_mode, foreign_keys, synchronous, busy_timeout)` pragma values.
    pub fn inspect_pragmas(&self) -> Result<(String, i64, i64, i64), SqliteStoreError> {
        let conn = self.conn.lock();
        let jm: String = conn.query_row("PRAGMA journal_mode;", [], |r| r.get(0))?;
        let fk: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        let sync_mode: i64 = conn.query_row("PRAGMA synchronous;", [], |r| r.get(0))?;
        let busy: i64 = conn.query_row("PRAGMA busy_timeout;", [], |r| r.get(0))?;
        Ok((jm, fk, sync_mode, busy))
    }

    /// Creates a consistent point-in-time atomic backup using `VACUUM INTO`.
    pub fn backup_vacuum_into(&self, dest_path: &Path) -> Result<(), SqliteStoreError> {
        validate_safe_db_path(dest_path)?;
        let conn = self.conn.lock();
        vacuum_into_atomic(&conn, dest_path)
    }

    /// Atomically restores `db_path` from a `VACUUM INTO` backup file after verifying integrity
    /// (`PRAGMA quick_check == "ok"`). Always backs up any existing target DB first (`0600`)
    /// before clearing stale WAL/SHM sidecars and atomically renaming the staged DB (`0600`).
    /// Callers must drop any open [`SqliteStore`] handles targeting `db_path` before invoking.
    pub fn restore_from_backup(
        db_path: &Path,
        backup_path: &Path,
    ) -> Result<i32, SqliteStoreError> {
        validate_safe_db_path(db_path)?;
        validate_safe_db_path(backup_path)?;

        let bak_meta =
            fs::symlink_metadata(backup_path).map_err(|_| SqliteStoreError::CorruptBackup {
                path: backup_path.to_path_buf(),
                detail: "backup file does not exist".to_owned(),
            })?;
        if bak_meta.file_type().is_symlink() || !bak_meta.is_file() {
            return Err(SqliteStoreError::CorruptBackup {
                path: backup_path.to_path_buf(),
                detail: "backup path must be a regular non-symlink file".to_owned(),
            });
        }

        // Open backup read-only and verify SQLite quick_check passes before touching target.
        let bak_conn = Connection::open_with_flags(
            backup_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let check: String = bak_conn.query_row("PRAGMA quick_check;", [], |r| r.get(0))?;
        if !check.eq_ignore_ascii_case("ok") {
            return Err(SqliteStoreError::CorruptBackup {
                path: backup_path.to_path_buf(),
                detail: format!("quick_check returned '{check}'"),
            });
        }
        let restored_ver = read_user_version(&bak_conn)?;

        // Stage restored DB via `VACUUM INTO` inside target parent dir (with 0600 permissions).
        let parent = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|source| SqliteStoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let stage_path = parent.join(format!(
            ".restore_stage_{}.db",
            &Uuid::new_v4().simple().to_string()[..8]
        ));
        vacuum_into_atomic(&bak_conn, &stage_path)?;
        drop(bak_conn);

        // Back up existing original DB FIRST (0600) before touching target or WAL/SHM sidecars.
        let pre_restore_backup = backup_existing_db_before_restore(db_path)?;

        // Clear stale WAL / SHM sidecars after original DB is safely preserved.
        let db_str = path_to_utf8_str(db_path)?;
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{db_str}{suffix}"));
            if let Ok(m) = fs::symlink_metadata(&sidecar)
                && m.is_file()
            {
                let _ = fs::remove_file(&sidecar);
            }
        }

        if let Err(source) = fs::rename(&stage_path, db_path) {
            let _ = fs::remove_file(&stage_path);
            if let Some(ref pre_bak) = pre_restore_backup
                && !db_path.exists()
            {
                let _ = fs::copy(pre_bak, db_path);
                let _ = enforce_file_0600_if_exists(db_path);
            }
            return Err(SqliteStoreError::Io {
                path: db_path.to_path_buf(),
                source,
            });
        }
        enforce_file_0600_if_exists(db_path)?;
        Ok(restored_ver)
    }

    // ==================== Table 1: devices ====================

    pub fn upsert_device(&self, dev: &DeviceRecord) -> Result<(), SqliteStoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO devices (device_id, alias, adapter, os_family, last_seen_ms, peer_pubkey_hex, last_wifi_addr)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(device_id) DO UPDATE SET
               alias = excluded.alias,
               adapter = excluded.adapter,
               os_family = excluded.os_family,
               last_seen_ms = excluded.last_seen_ms,
               peer_pubkey_hex = COALESCE(excluded.peer_pubkey_hex, devices.peer_pubkey_hex),
               last_wifi_addr = COALESCE(excluded.last_wifi_addr, devices.last_wifi_addr)",
            params![
                dev.device_id,
                dev.alias,
                dev.adapter,
                dev.os_family,
                dev.last_seen_ms,
                dev.peer_pubkey_hex,
                dev.last_wifi_addr
            ],
        )?;
        Ok(())
    }

    pub fn get_device(&self, device_id: &str) -> Result<Option<DeviceRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT device_id, alias, adapter, os_family, last_seen_ms, peer_pubkey_hex, last_wifi_addr
             FROM devices WHERE device_id = ?1",
            params![device_id],
            |row| {
                Ok(DeviceRecord {
                    device_id: row.get(0)?,
                    alias: row.get(1)?,
                    adapter: row.get(2)?,
                    os_family: row.get(3)?,
                    last_seen_ms: row.get(4)?,
                    peer_pubkey_hex: row.get(5)?,
                    last_wifi_addr: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT device_id, alias, adapter, os_family, last_seen_ms, peer_pubkey_hex, last_wifi_addr
             FROM devices ORDER BY last_seen_ms DESC, device_id ASC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![MAX_DEVICES_LIST_LIMIT], |row| {
            Ok(DeviceRecord {
                device_id: row.get(0)?,
                alias: row.get(1)?,
                adapter: row.get(2)?,
                os_family: row.get(3)?,
                last_seen_ms: row.get(4)?,
                peer_pubkey_hex: row.get(5)?,
                last_wifi_addr: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn delete_device(&self, device_id: &str) -> Result<usize, SqliteStoreError> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "DELETE FROM devices WHERE device_id = ?1",
            params![device_id],
        )?)
    }

    // ==================== Table 2: runs ====================

    pub fn insert_run(&self, run: &RunRecord) -> Result<(), SqliteStoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO runs (run_id, device_id, build_tag, suite_name, started_at_ms, finished_at_ms, status, boot_crash_delta, avc_delta, summary_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                run.run_id,
                run.device_id,
                run.build_tag,
                run.suite_name,
                run.started_at_ms,
                run.finished_at_ms,
                run.status.as_str(),
                run.boot_crash_delta,
                run.avc_delta,
                run.summary_json
            ],
        )?;
        Ok(())
    }

    /// Bind suite contents only after reading them. Failed loads leave a visible
    /// incomplete attempt so readers cannot fall back to an older passing run.
    pub fn bind_running_suite(&self, run_id: &str, suite: &str) -> Result<bool, SqliteStoreError> {
        Ok(self.conn.lock().execute(
            "UPDATE runs SET suite_name=?2 WHERE run_id=?1 AND status='running' AND finished_at_ms IS NULL",
            params![run_id,suite],
        )?==1)
    }

    pub fn update_run_completion(
        &self,
        run_id: &str,
        finished_at_ms: i64,
        status: RunStatus,
        boot_crash_delta: i64,
        avc_delta: i64,
        summary_json: &str,
    ) -> Result<usize, SqliteStoreError> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "UPDATE runs
             SET finished_at_ms = ?2, status = ?3, boot_crash_delta = ?4, avc_delta = ?5, summary_json = ?6
             WHERE run_id = ?1",
            params![
                run_id,
                finished_at_ms,
                status.as_str(),
                boot_crash_delta,
                avc_delta,
                summary_json
            ],
        )?)
    }

    pub fn get_run(&self, run_id: &str) -> Result<Option<RunRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        let row_opt = conn
            .query_row(
                "SELECT run_id, device_id, build_tag, suite_name, started_at_ms, finished_at_ms, status, boot_crash_delta, avc_delta, summary_json
                 FROM runs WHERE run_id = ?1",
                params![run_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, String>(9)?,
                    ))
                },
            )
            .optional()?;
        match row_opt {
            Some((
                run_id,
                device_id,
                build_tag,
                suite_name,
                started_at_ms,
                finished_at_ms,
                status_str,
                boot_crash_delta,
                avc_delta,
                summary_json,
            )) => Ok(Some(RunRecord {
                run_id,
                device_id,
                build_tag,
                suite_name,
                started_at_ms,
                finished_at_ms,
                status: RunStatus::parse(&status_str)?,
                boot_crash_delta,
                avc_delta,
                summary_json,
            })),
            None => Ok(None),
        }
    }

    pub fn list_runs_for_device(
        &self,
        device_id: &str,
        build_tag: Option<&str>,
    ) -> Result<Vec<RunRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        let mut out = Vec::new();
        let collect = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, String>(9)?,
            ))
        };

        let raw_rows = if let Some(tag) = build_tag {
            let mut stmt = conn.prepare(
                "SELECT run_id, device_id, build_tag, suite_name, started_at_ms, finished_at_ms, status, boot_crash_delta, avc_delta, summary_json
                 FROM runs WHERE device_id = ?1 AND build_tag = ?2
                 ORDER BY started_at_ms DESC LIMIT ?3",
            )?;
            let mapped = stmt.query_map(params![device_id, tag, MAX_RUNS_LIST_LIMIT], collect)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(
                "SELECT run_id, device_id, build_tag, suite_name, started_at_ms, finished_at_ms, status, boot_crash_delta, avc_delta, summary_json
                 FROM runs WHERE device_id = ?1
                 ORDER BY started_at_ms DESC LIMIT ?2",
            )?;
            let mapped = stmt.query_map(params![device_id, MAX_RUNS_LIST_LIMIT], collect)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        for (
            run_id,
            device_id,
            build_tag,
            suite_name,
            started_at_ms,
            finished_at_ms,
            status_str,
            boot_crash_delta,
            avc_delta,
            summary_json,
        ) in raw_rows
        {
            out.push(RunRecord {
                run_id,
                device_id,
                build_tag,
                suite_name,
                started_at_ms,
                finished_at_ms,
                status: RunStatus::parse(&status_str)?,
                boot_crash_delta,
                avc_delta,
                summary_json,
            });
        }
        Ok(out)
    }

    // Resolve both endpoints and all samples in the same SQLite read snapshot.
    pub(crate) fn comparison_pair(
        &self,
        device: &str,
        builds: [&str; 2],
    ) -> Result<[Option<ComparisonInput>; 2], SqliteStoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        let load = |build: &str| -> Result<Option<ComparisonInput>, SqliteStoreError> {
            let Some(run) = Self::read_latest_run_for_build(&tx, device, build)? else {
                return Ok(None);
            };
            let stages = Self::read_list_stage_timings(&tx, &run.run_id)?;
            let metrics = Self::read_list_metrics(&tx, &run.run_id, None)?;
            let unique: bool = tx.query_row(
                "SELECT count(*)=1 FROM runs WHERE device_id=?1 AND build_tag=?2 AND started_at_ms=?3",
                params![device, build, run.started_at_ms],
                |r| r.get(0),
            )?;
            let full: bool = tx.query_row(
                "SELECT count(*)=?2 FROM metrics_timeseries WHERE run_id=?1",
                params![run.run_id, metrics.len()],
                |r| r.get(0),
            )?;
            Ok(Some(ComparisonInput {
                run,
                stages,
                metrics,
                unambiguous: unique && full,
            }))
        };
        Ok([load(builds[0])?, load(builds[1])?])
    }

    pub fn latest_run_for_build(
        &self,
        device_id: &str,
        build_tag: &str,
    ) -> Result<Option<RunRecord>, SqliteStoreError> {
        Self::read_latest_run_for_build(&self.conn.lock(), device_id, build_tag)
    }

    fn read_latest_run_for_build(
        conn: &rusqlite::Connection,
        device_id: &str,
        build_tag: &str,
    ) -> Result<Option<RunRecord>, SqliteStoreError> {
        let row_opt = conn
            .query_row(
                "SELECT run_id, device_id, build_tag, suite_name, started_at_ms, finished_at_ms, status, boot_crash_delta, avc_delta, summary_json
                 FROM runs WHERE device_id = ?1 AND build_tag = ?2
                 ORDER BY started_at_ms DESC, rowid DESC LIMIT 1",
                params![device_id, build_tag],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, String>(9)?,
                    ))
                },
            )
            .optional()?;
        match row_opt {
            Some((
                run_id,
                device_id,
                build_tag,
                suite_name,
                started_at_ms,
                finished_at_ms,
                status_str,
                boot_crash_delta,
                avc_delta,
                summary_json,
            )) => Ok(Some(RunRecord {
                run_id,
                device_id,
                build_tag,
                suite_name,
                started_at_ms,
                finished_at_ms,
                status: RunStatus::parse(&status_str)?,
                boot_crash_delta,
                avc_delta,
                summary_json,
            })),
            None => Ok(None),
        }
    }

    pub fn delete_run(&self, run_id: &str) -> Result<usize, SqliteStoreError> {
        let conn = self.conn.lock();
        Ok(conn.execute("DELETE FROM runs WHERE run_id = ?1", params![run_id])?)
    }

    // ==================== Table 3: stage_timings ====================

    pub fn insert_stage_timing(&self, rec: &StageTimingRecord) -> Result<i64, SqliteStoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO stage_timings (run_id, boot_index, from_state, to_state, elapsed_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.run_id,
                rec.boot_index,
                rec.from_state,
                rec.to_state,
                rec.elapsed_ms
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn insert_stage_timings_batch(
        &self,
        records: &[StageTimingRecord],
    ) -> Result<(), SqliteStoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO stage_timings (run_id, boot_index, from_state, to_state, elapsed_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for rec in records {
                stmt.execute(params![
                    rec.run_id,
                    rec.boot_index,
                    rec.from_state,
                    rec.to_state,
                    rec.elapsed_ms
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_stage_timings(
        &self,
        run_id: &str,
    ) -> Result<Vec<StageTimingRecord>, SqliteStoreError> {
        Self::read_list_stage_timings(&self.conn.lock(), run_id)
    }

    fn read_list_stage_timings(
        conn: &rusqlite::Connection,
        run_id: &str,
    ) -> Result<Vec<StageTimingRecord>, SqliteStoreError> {
        let mut stmt = conn.prepare(
            "SELECT id, run_id, boot_index, from_state, to_state, elapsed_ms
             FROM stage_timings WHERE run_id = ?1
             ORDER BY boot_index ASC, id ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![run_id, MAX_STAGE_TIMINGS_LIST_LIMIT], |row| {
            Ok(StageTimingRecord {
                id: Some(row.get(0)?),
                run_id: row.get(1)?,
                boot_index: row.get(2)?,
                from_state: row.get(3)?,
                to_state: row.get(4)?,
                elapsed_ms: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // ==================== Table 4: metrics_timeseries ====================

    pub fn insert_metric_sample(&self, rec: &MetricSampleRecord) -> Result<i64, SqliteStoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO metrics_timeseries (run_id, pts_us, wall_ms, metric_name, metric_value, display_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                rec.run_id,
                rec.pts_us,
                rec.wall_ms,
                rec.metric_name,
                rec.metric_value,
                rec.display_id
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn insert_metrics_batch(
        &self,
        records: &[MetricSampleRecord],
    ) -> Result<(), SqliteStoreError> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO metrics_timeseries (run_id, pts_us, wall_ms, metric_name, metric_value, display_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for rec in records {
                stmt.execute(params![
                    rec.run_id,
                    rec.pts_us,
                    rec.wall_ms,
                    rec.metric_name,
                    rec.metric_value,
                    rec.display_id
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_metrics(
        &self,
        run_id: &str,
        metric_name: Option<&str>,
    ) -> Result<Vec<MetricSampleRecord>, SqliteStoreError> {
        Self::read_list_metrics(&self.conn.lock(), run_id, metric_name)
    }

    fn read_list_metrics(
        conn: &rusqlite::Connection,
        run_id: &str,
        metric_name: Option<&str>,
    ) -> Result<Vec<MetricSampleRecord>, SqliteStoreError> {
        let mapper = |row: &rusqlite::Row<'_>| {
            Ok(MetricSampleRecord {
                id: Some(row.get(0)?),
                run_id: row.get(1)?,
                pts_us: row.get(2)?,
                wall_ms: row.get(3)?,
                metric_name: row.get(4)?,
                metric_value: row.get(5)?,
                display_id: row.get(6)?,
            })
        };

        let out = if let Some(name) = metric_name {
            let mut stmt = conn.prepare(
                "SELECT id, run_id, pts_us, wall_ms, metric_name, metric_value, display_id
                 FROM metrics_timeseries WHERE run_id = ?1 AND metric_name = ?2
                 ORDER BY pts_us ASC, id ASC LIMIT ?3",
            )?;
            let mapped = stmt.query_map(params![run_id, name, MAX_METRICS_LIST_LIMIT], mapper)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, run_id, pts_us, wall_ms, metric_name, metric_value, display_id
                 FROM metrics_timeseries WHERE run_id = ?1
                 ORDER BY metric_name ASC, pts_us ASC, id ASC LIMIT ?2",
            )?;
            let mapped = stmt.query_map(params![run_id, MAX_METRICS_LIST_LIMIT], mapper)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        Ok(out)
    }

    // ==================== Table 5: anomalies ====================

    pub fn insert_anomaly(&self, rec: &AnomalyRecord) -> Result<i64, SqliteStoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO anomalies (run_id, detected_at_ms, kind, severity, detail_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.run_id,
                rec.detected_at_ms,
                rec.kind,
                rec.severity,
                rec.detail_json
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_anomalies(&self, run_id: &str) -> Result<Vec<AnomalyRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, run_id, detected_at_ms, kind, severity, detail_json
             FROM anomalies WHERE run_id = ?1 ORDER BY detected_at_ms ASC, id ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![run_id, MAX_ANOMALIES_LIST_LIMIT], |row| {
            Ok(AnomalyRecord {
                id: Some(row.get(0)?),
                run_id: row.get(1)?,
                detected_at_ms: row.get(2)?,
                kind: row.get(3)?,
                severity: row.get(4)?,
                detail_json: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // ==================== Table 6: forensic_bundles ====================

    pub fn insert_forensic_bundle(
        &self,
        rec: &ForensicBundleRecord,
    ) -> Result<(), SqliteStoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO forensic_bundles (bundle_id, run_id, device_id, created_at_ms, bundle_dir, sha256sums_hash, privacy_blanked_intervals)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.bundle_id,
                rec.run_id,
                rec.device_id,
                rec.created_at_ms,
                rec.bundle_dir,
                rec.sha256sums_hash,
                rec.privacy_blanked_intervals
            ],
        )?;
        Ok(())
    }

    pub fn get_forensic_bundle(
        &self,
        bundle_id: &str,
    ) -> Result<Option<ForensicBundleRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT bundle_id, run_id, device_id, created_at_ms, bundle_dir, sha256sums_hash, privacy_blanked_intervals
             FROM forensic_bundles WHERE bundle_id = ?1",
            params![bundle_id],
            |row| {
                Ok(ForensicBundleRecord {
                    bundle_id: row.get(0)?,
                    run_id: row.get(1)?,
                    device_id: row.get(2)?,
                    created_at_ms: row.get(3)?,
                    bundle_dir: row.get(4)?,
                    sha256sums_hash: row.get(5)?,
                    privacy_blanked_intervals: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_forensic_bundles(
        &self,
        device_id: Option<&str>,
    ) -> Result<Vec<ForensicBundleRecord>, SqliteStoreError> {
        let conn = self.conn.lock();
        let mapper = |row: &rusqlite::Row<'_>| {
            Ok(ForensicBundleRecord {
                bundle_id: row.get(0)?,
                run_id: row.get(1)?,
                device_id: row.get(2)?,
                created_at_ms: row.get(3)?,
                bundle_dir: row.get(4)?,
                sha256sums_hash: row.get(5)?,
                privacy_blanked_intervals: row.get(6)?,
            })
        };
        let out = if let Some(dev_id) = device_id {
            let mut stmt = conn.prepare(
                "SELECT bundle_id, run_id, device_id, created_at_ms, bundle_dir, sha256sums_hash, privacy_blanked_intervals
                 FROM forensic_bundles WHERE device_id = ?1 ORDER BY created_at_ms DESC LIMIT ?2",
            )?;
            let mapped = stmt.query_map(params![dev_id, MAX_BUNDLES_LIST_LIMIT], mapper)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        } else {
            let mut stmt = conn.prepare(
                "SELECT bundle_id, run_id, device_id, created_at_ms, bundle_dir, sha256sums_hash, privacy_blanked_intervals
                 FROM forensic_bundles ORDER BY created_at_ms DESC LIMIT ?1",
            )?;
            let mapped = stmt.query_map(params![MAX_BUNDLES_LIST_LIMIT], mapper)?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };
        Ok(out)
    }

    pub fn delete_forensic_bundle(&self, bundle_id: &str) -> Result<usize, SqliteStoreError> {
        let conn = self.conn.lock();
        Ok(conn.execute(
            "DELETE FROM forensic_bundles WHERE bundle_id = ?1",
            params![bundle_id],
        )?)
    }
}

/// Computes the deterministic pre-upgrade backup path `<db>.bak.<ver>`.
#[must_use]
pub fn backup_path_for_version(db_path: &Path, version: i32) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(format!(".bak.{version}"));
    PathBuf::from(os)
}

fn path_to_utf8_str(path: &Path) -> Result<&str, SqliteStoreError> {
    path.to_str()
        .ok_or_else(|| SqliteStoreError::NonUtf8Path(path.to_path_buf()))
}

fn apply_mandatory_pragmas(conn: &Connection) -> Result<(), SqliteStoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(())
}

fn read_user_version(conn: &Connection) -> Result<i32, SqliteStoreError> {
    Ok(conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?)
}

fn enforce_file_0600_if_exists(path: &Path) -> Result<(), SqliteStoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(SqliteStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() {
            return Err(SqliteStoreError::UnsafeDatabasePath(path.to_path_buf()));
        }
        if meta.is_file() {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|source| SqliteStoreError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
            if !file
                .metadata()
                .is_ok_and(|m| m.permissions().mode() & 0o7777 == 0o600)
            {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|source| SqliteStoreError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn enforce_db_and_sidecars_0600(db_path: &Path) -> Result<(), SqliteStoreError> {
    enforce_file_0600_if_exists(db_path)?;
    if let Some(s) = db_path.to_str() {
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{s}{suffix}"));
            enforce_file_0600_if_exists(&sidecar)?;
        }
    }
    Ok(())
}

fn backup_existing_db_before_restore(db_path: &Path) -> Result<Option<PathBuf>, SqliteStoreError> {
    let meta = match fs::symlink_metadata(db_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(SqliteStoreError::Io {
                path: db_path.to_path_buf(),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(SqliteStoreError::UnsafeDatabasePath(db_path.to_path_buf()));
    }

    let db_str = path_to_utf8_str(db_path)?;
    let pre_bak = PathBuf::from(format!("{db_str}.pre_restore.bak"));

    // Prefer consistent SQLite `VACUUM INTO` snapshot; if the existing DB is corrupted and cannot
    // be opened by SQLite, fall back to a raw 0600 copy via `O_NOFOLLOW`.
    if let Ok(orig_conn) = Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) && vacuum_into_atomic(&orig_conn, &pre_bak).is_ok()
    {
        return Ok(Some(pre_bak));
    }

    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_copy = parent.join(format!(
        ".pre_restore_raw_{}.bak",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let mut src_opts = OpenOptions::new();
    src_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        src_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut src = src_opts
        .open(db_path)
        .map_err(|source| SqliteStoreError::Io {
            path: db_path.to_path_buf(),
            source,
        })?;
    let mut dst = create_file_0600(&tmp_copy).map_err(|source| SqliteStoreError::Io {
        path: tmp_copy.clone(),
        source,
    })?;
    let mut buf = [0u8; 65_536];
    loop {
        let n = src.read(&mut buf).map_err(|source| {
            let _ = fs::remove_file(&tmp_copy);
            SqliteStoreError::Io {
                path: db_path.to_path_buf(),
                source,
            }
        })?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).map_err(|source| {
            let _ = fs::remove_file(&tmp_copy);
            SqliteStoreError::Io {
                path: tmp_copy.clone(),
                source,
            }
        })?;
    }
    dst.flush().map_err(|source| {
        let _ = fs::remove_file(&tmp_copy);
        SqliteStoreError::Io {
            path: tmp_copy.clone(),
            source,
        }
    })?;
    drop(dst);
    fs::rename(&tmp_copy, &pre_bak).map_err(|source| {
        let _ = fs::remove_file(&tmp_copy);
        SqliteStoreError::Io {
            path: pre_bak.clone(),
            source,
        }
    })?;
    enforce_file_0600_if_exists(&pre_bak)?;
    Ok(Some(pre_bak))
}

fn vacuum_into_atomic(conn: &Connection, dest_path: &Path) -> Result<(), SqliteStoreError> {
    validate_safe_db_path(dest_path)?;
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| SqliteStoreError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let tmp_path = parent.join(format!(
        ".vacuum_tmp_{}.db",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    let tmp_str = path_to_utf8_str(&tmp_path)?.to_owned();
    if let Err(err) = conn.execute("VACUUM INTO ?1", params![tmp_str]) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SqliteStoreError::Sql(err));
    }
    if let Err(err) = enforce_file_0600_if_exists(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    fs::rename(&tmp_path, dest_path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        SqliteStoreError::Io {
            path: dest_path.to_path_buf(),
            source,
        }
    })?;
    enforce_file_0600_if_exists(dest_path)?;
    Ok(())
}

fn validate_safe_db_path(path: &Path) -> Result<(), SqliteStoreError> {
    let _ = path_to_utf8_str(path)?;
    if crate::is_forbidden_ram_tmp(path) {
        return Err(SqliteStoreError::UnsafeDatabasePath(path.to_path_buf()));
    }
    Ok(())
}

impl From<ForensicError> for SqliteStoreError {
    fn from(err: ForensicError) -> Self {
        Self::MigrationFailed {
            target_version: 0,
            backup_path: None,
            reason: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state_subdir;

    #[test]
    fn enforces_wal_pragmas_and_crud_across_all_6_tables() {
        let dir = test_state_subdir("sqlite_crud_6");
        let store = SqliteStore::open_in_state_dir(dir.path()).unwrap();

        assert_eq!(store.schema_version().unwrap(), 1);
        let (jm, fk, sync_mode, busy) = store.inspect_pragmas().unwrap();
        assert_eq!(jm.to_ascii_lowercase(), "wal");
        assert_eq!(fk, 1);
        assert_eq!(sync_mode, 1); // NORMAL = 1
        assert_eq!(busy, 5000);

        // 1. devices
        store
            .upsert_device(&DeviceRecord {
                device_id: "dev-A".to_owned(),
                alias: "Lab Phone A".to_owned(),
                adapter: "generic-ohos".to_owned(),
                os_family: "HarmonyOS".to_owned(),
                last_seen_ms: 1_765_317_000_000,
                peer_pubkey_hex: Some("aa".repeat(32)),
                last_wifi_addr: Some("192.168.1.50:7788".to_owned()),
            })
            .unwrap();
        assert_eq!(store.list_devices().unwrap().len(), 1);

        // 2. runs
        store
            .insert_run(&RunRecord {
                run_id: "run-001".to_owned(),
                device_id: "dev-A".to_owned(),
                build_tag: "build-1.0".to_owned(),
                suite_name: "smoke".to_owned(),
                started_at_ms: 1_765_317_001_000,
                finished_at_ms: None,
                status: RunStatus::Running,
                boot_crash_delta: 0,
                avc_delta: 0,
                summary_json: "{}".to_owned(),
            })
            .unwrap();
        store
            .update_run_completion(
                "run-001",
                1_765_317_050_000,
                RunStatus::Pass,
                0,
                2,
                r#"{"ok":true}"#,
            )
            .unwrap();
        let run = store.get_run("run-001").unwrap().unwrap();
        assert_eq!(run.status, RunStatus::Pass);
        assert_eq!(run.avc_delta, 2);

        // 3. stage_timings
        store
            .insert_stage_timings_batch(&[
                StageTimingRecord {
                    id: None,
                    run_id: "run-001".to_owned(),
                    boot_index: 1,
                    from_state: "FASTBOOT_BOOTLOADER".to_owned(),
                    to_state: "STAGE1_ACM".to_owned(),
                    elapsed_ms: 12_000,
                },
                StageTimingRecord {
                    id: None,
                    run_id: "run-001".to_owned(),
                    boot_index: 1,
                    from_state: "STAGE1_ACM".to_owned(),
                    to_state: "HMOS_ONLINE".to_owned(),
                    elapsed_ms: 28_000,
                },
            ])
            .unwrap();
        assert_eq!(store.list_stage_timings("run-001").unwrap().len(), 2);

        // 4. metrics_timeseries
        store
            .insert_metrics_batch(&[
                MetricSampleRecord {
                    id: None,
                    run_id: "run-001".to_owned(),
                    pts_us: 1_000_000,
                    wall_ms: 1_765_317_010_000,
                    metric_name: "fps_primary".to_owned(),
                    metric_value: 59.8,
                    display_id: 0,
                },
                MetricSampleRecord {
                    id: None,
                    run_id: "run-001".to_owned(),
                    pts_us: 2_000_000,
                    wall_ms: 1_765_317_011_000,
                    metric_name: "temp_c".to_owned(),
                    metric_value: 34.2,
                    display_id: 0,
                },
            ])
            .unwrap();
        assert_eq!(
            store
                .list_metrics("run-001", Some("fps_primary"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.list_metrics("run-001", None).unwrap().len(), 2);

        // 5. anomalies
        store
            .insert_anomaly(&AnomalyRecord {
                id: None,
                run_id: "run-001".to_owned(),
                detected_at_ms: 1_765_317_020_000,
                kind: "avc_delta".to_owned(),
                severity: "warn".to_owned(),
                detail_json: r#"{"delta":2}"#.to_owned(),
            })
            .unwrap();
        assert_eq!(store.list_anomalies("run-001").unwrap().len(), 1);

        // 6. forensic_bundles
        store
            .insert_forensic_bundle(&ForensicBundleRecord {
                bundle_id: "bundle-001".to_owned(),
                run_id: Some("run-001".to_owned()),
                device_id: "dev-A".to_owned(),
                created_at_ms: 1_765_317_030_000,
                bundle_dir: "/state/bundles/bundle-001".to_owned(),
                sha256sums_hash: "ab".repeat(32),
                privacy_blanked_intervals: 1,
            })
            .unwrap();
        assert_eq!(store.list_forensic_bundles(Some("dev-A")).unwrap().len(), 1);

        // Verify foreign_keys ON cascades run deletion and sets bundle.run_id = NULL.
        store.delete_run("run-001").unwrap();
        assert!(store.list_stage_timings("run-001").unwrap().is_empty());
        assert!(store.list_metrics("run-001", None).unwrap().is_empty());
        assert!(store.list_anomalies("run-001").unwrap().is_empty());
        let bundle = store.get_forensic_bundle("bundle-001").unwrap().unwrap();
        assert!(bundle.run_id.is_none());
    }

    #[test]
    fn migration_creates_atomic_vacuum_into_backup_and_restores_cleanly() {
        let dir = test_state_subdir("sqlite_migrate_rollback");
        let db_path = dir.path().join("baselines.db");

        // Step 1: Initialize v1 and insert live WAL data.
        {
            let store = SqliteStore::open_with_migrations(&db_path, DEFAULT_MIGRATIONS).unwrap();
            store
                .upsert_device(&DeviceRecord {
                    device_id: "dev-mig".to_owned(),
                    alias: "Migration Target".to_owned(),
                    adapter: "generic-ohos".to_owned(),
                    os_family: "HarmonyOS".to_owned(),
                    last_seen_ms: 1000,
                    peer_pubkey_hex: None,
                    last_wifi_addr: None,
                })
                .unwrap();
        }

        // Step 2: Upgrade v1 -> v2; verify `baselines.db.bak.1` exists and is a consistent v1 DB.
        let v2_migrations = [
            DEFAULT_MIGRATIONS[0],
            MigrationStep {
                version: 2,
                name: "0002_add_notes_table",
                sql: "CREATE TABLE IF NOT EXISTS run_notes (run_id TEXT PRIMARY KEY, note TEXT NOT NULL);",
            },
        ];
        {
            let store_v2 = SqliteStore::open_with_migrations(&db_path, &v2_migrations).unwrap();
            assert_eq!(store_v2.schema_version().unwrap(), 2);
            // Insert an extra device after v2 upgrade so we can verify rollback reverts to v1 state.
            store_v2
                .upsert_device(&DeviceRecord {
                    device_id: "dev-v2-only".to_owned(),
                    alias: "Only In V2".to_owned(),
                    adapter: "generic-ohos".to_owned(),
                    os_family: "HarmonyOS".to_owned(),
                    last_seen_ms: 2000,
                    peer_pubkey_hex: None,
                    last_wifi_addr: None,
                })
                .unwrap();
        }

        let bak_v1 = backup_path_for_version(&db_path, 1);
        assert!(
            bak_v1.is_file(),
            "expected atomic VACUUM INTO backup at {bak_v1:?}"
        );

        // Step 3: Simulate a broken v3 migration -> fails cleanly, leaves v2 intact & writes bak.2.
        let broken_v3 = [
            v2_migrations[0],
            v2_migrations[1],
            MigrationStep {
                version: 3,
                name: "0003_broken",
                sql: "ALTER TABLE nonexistent_table ADD COLUMN oops TEXT;",
            },
        ];
        let err = SqliteStore::open_with_migrations(&db_path, &broken_v3).unwrap_err();
        assert!(matches!(
            err,
            SqliteStoreError::MigrationFailed {
                target_version: 3,
                backup_path: Some(_),
                ..
            }
        ));
        let bak_v2 = backup_path_for_version(&db_path, 2);
        assert!(bak_v2.is_file());

        // Step 4: Rollback to v1 backup via `restore_from_backup` and verify v1 rows are intact.
        let restored_ver = SqliteStore::restore_from_backup(&db_path, &bak_v1).unwrap();
        assert_eq!(restored_ver, 1);

        let reopened = SqliteStore::open_with_migrations(&db_path, DEFAULT_MIGRATIONS).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), 1);
        assert!(reopened.get_device("dev-mig").unwrap().is_some());
        assert!(reopened.get_device("dev-v2-only").unwrap().is_none());

        // Step 5: Verify on-demand VACUUM INTO captures active uncheckpointed WAL writes cleanly.
        reopened
            .upsert_device(&DeviceRecord {
                device_id: "dev-wal-live".to_owned(),
                alias: "Live WAL Row".to_owned(),
                adapter: "generic-ohos".to_owned(),
                os_family: "HarmonyOS".to_owned(),
                last_seen_ms: 3000,
                peer_pubkey_hex: None,
                last_wifi_addr: None,
            })
            .unwrap();
        let live_bak = dir.path().join("baselines.db.bak.live");
        reopened.backup_vacuum_into(&live_bak).unwrap();
        drop(reopened);

        let restored_db = dir.path().join("restored_live.db");
        SqliteStore::restore_from_backup(&restored_db, &live_bak).unwrap();
        let check_store = SqliteStore::open(&restored_db).unwrap();
        assert!(check_store.get_device("dev-wal-live").unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn enforces_0600_perms_pre_restore_backup_non_utf8_rejection_and_symlink_tmp_guard() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let dir = test_state_subdir("sqlite_hardening");
        let db_path = dir.path().join("baselines.db");
        let store = SqliteStore::open(&db_path).expect("open db");
        store
            .upsert_device(&DeviceRecord {
                device_id: "dev-perm".to_owned(),
                alias: "Perm".to_owned(),
                adapter: "generic-ohos".to_owned(),
                os_family: "HarmonyOS".to_owned(),
                last_seen_ms: 100,
                peer_pubkey_hex: None,
                last_wifi_addr: None,
            })
            .expect("upsert");

        let db_mode = fs::symlink_metadata(&db_path)
            .expect("stat db")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(db_mode, 0o600);

        let bak_path = dir.path().join("baselines.db.bak.1");
        store.backup_vacuum_into(&bak_path).expect("vacuum backup");
        let bak_mode = fs::symlink_metadata(&bak_path)
            .expect("stat bak")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bak_mode, 0o600);
        drop(store);

        // Restoring over existing db_path must create 0600 `.pre_restore.bak` AND keep 0600 on db_path.
        SqliteStore::restore_from_backup(&db_path, &bak_path).expect("restore");
        let pre_bak = PathBuf::from(format!("{}.pre_restore.bak", db_path.display()));
        assert!(
            pre_bak.is_file(),
            "expected pre-restore backup at {pre_bak:?}"
        );
        assert_eq!(
            fs::symlink_metadata(&pre_bak)
                .expect("stat pre_bak")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(&db_path)
                .expect("stat restored")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Non-UTF-8 path must explicitly fail with NonUtf8Path.
        let non_utf8_name = OsStr::from_bytes(b"bad_\xff_name.db");
        let bad_path = dir.path().join(non_utf8_name);
        assert!(matches!(
            SqliteStore::open(&bad_path),
            Err(SqliteStoreError::NonUtf8Path(_))
        ));

        // Symlinked /tmp directory must be rejected.
        let link_tmp = dir.path().join("link_tmp");
        std::os::unix::fs::symlink("/tmp", &link_tmp).expect("symlink /tmp");
        assert!(matches!(
            SqliteStore::open(link_tmp.join("test.db")),
            Err(SqliteStoreError::UnsafeDatabasePath(_))
        ));
    }
}
