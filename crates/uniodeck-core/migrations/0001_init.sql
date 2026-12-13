-- UnioDeck SQLite WAL Baseline Schema v1 (PRAGMA user_version = 1)
-- Always opened with:
--   PRAGMA journal_mode = WAL;
--   PRAGMA foreign_keys = ON;
--   PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    adapter TEXT NOT NULL,
    os_family TEXT NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    peer_pubkey_hex TEXT,
    last_wifi_addr TEXT
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    build_tag TEXT NOT NULL,
    suite_name TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    status TEXT NOT NULL CHECK (status IN ('running', 'pass', 'fail', 'aborted')),
    boot_crash_delta INTEGER NOT NULL DEFAULT 0,
    avc_delta INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stage_timings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    boot_index INTEGER NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    elapsed_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics_timeseries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    pts_us INTEGER NOT NULL,
    wall_ms INTEGER NOT NULL,
    metric_name TEXT NOT NULL,
    metric_value REAL NOT NULL,
    display_id INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    detected_at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    detail_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS forensic_bundles (
    bundle_id TEXT PRIMARY KEY,
    run_id TEXT REFERENCES runs(run_id) ON DELETE SET NULL,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    created_at_ms INTEGER NOT NULL,
    bundle_dir TEXT NOT NULL,
    sha256sums_hash TEXT NOT NULL,
    privacy_blanked_intervals INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_runs_device_build ON runs(device_id, build_tag, started_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_stage_timings_run ON stage_timings(run_id, boot_index);
CREATE INDEX IF NOT EXISTS idx_metrics_run_name ON metrics_timeseries(run_id, metric_name, pts_us);
CREATE INDEX IF NOT EXISTS idx_anomalies_run ON anomalies(run_id, detected_at_ms);
