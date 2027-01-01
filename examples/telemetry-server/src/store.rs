//! SQLite persistence, replay protection, dedupe and retention.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::verify::TelemetryBatch;

pub struct Store {
    conn: Mutex<Connection>,
    retention_days: u64,
}

#[derive(Debug, Clone)]
pub struct StoredEvent {
    pub id: i64,
    pub received_at: i64,
    pub install_id: String,
    pub event_type: String,
    pub detail: String,
    pub app_version: String,
    pub sdk_int: i64,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub by_type: Vec<(String, i64)>,
    pub by_app_version: Vec<(String, i64)>,
    pub by_day: Vec<(String, i64)>,
    pub top_installs: Vec<(String, i64)>,
    pub total: i64,
}

impl Store {
    pub fn open(path: &Path, retention_days: u64) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        Self::from_connection(conn, retention_days)
    }

    pub fn memory(retention_days: u64) -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        Self::from_connection(conn, retention_days)
    }

    fn from_connection(conn: Connection, retention_days: u64) -> Result<Self, String> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS devices (
                install_id TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                last_seq INTEGER NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS nonces (
                nonce TEXT PRIMARY KEY,
                install_id TEXT NOT NULL,
                seen_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                received_at INTEGER NOT NULL,
                install_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                nonce TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT NOT NULL,
                bits INTEGER NOT NULL,
                event_ts INTEGER NOT NULL,
                app_version TEXT NOT NULL,
                app_build TEXT NOT NULL,
                takya_version TEXT NOT NULL,
                policy TEXT NOT NULL,
                sdk_int INTEGER NOT NULL,
                manufacturer TEXT NOT NULL,
                model TEXT NOT NULL,
                user_id TEXT NOT NULL,
                UNIQUE(install_id, event_type, detail, event_ts)
            );
            ",
        )
        .map_err(|e| e.to_string())?;
        Ok(Self {
            conn: Mutex::new(conn),
            retention_days,
        })
    }

    pub fn ingest(&self, batch: &TelemetryBatch, now: i64) -> Result<usize, String> {
        let inserted = {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| "store lock poisoned".to_string())?;
            let tx = conn.transaction().map_err(|e| e.to_string())?;
            let existing: Option<(String, i64)> = tx
                .query_row(
                    "SELECT public_key, last_seq FROM devices WHERE install_id = ?1",
                    params![batch.install_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some((pinned_key, last_seq)) = existing {
                if pinned_key != batch.public_key {
                    return Err("publicKey does not match the key pinned for this installId".into());
                }
                if batch.seq <= last_seq {
                    return Err("replayed or out-of-order sequence number".into());
                }
            }
            let nonce_seen: Option<String> = tx
                .query_row(
                    "SELECT nonce FROM nonces WHERE nonce = ?1",
                    params![batch.nonce],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if nonce_seen.is_some() {
                return Err("nonce already used".into());
            }
            tx.execute(
                "INSERT INTO nonces (nonce, install_id, seen_at) VALUES (?1, ?2, ?3)",
                params![batch.nonce, batch.install_id, now],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO devices (install_id, public_key, last_seq, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT(install_id) DO UPDATE SET last_seq = excluded.last_seq, last_seen = excluded.last_seen",
                params![batch.install_id, batch.public_key, batch.seq, now],
            )
            .map_err(|e| e.to_string())?;
            let mut inserted = 0usize;
            for event in &batch.events {
                let changed = tx
                    .execute(
                        "INSERT OR IGNORE INTO events (
                            received_at, install_id, seq, nonce, event_type, detail, bits, event_ts,
                            app_version, app_build, takya_version, policy, sdk_int, manufacturer, model, user_id
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                        params![
                            now,
                            batch.install_id,
                            batch.seq,
                            batch.nonce,
                            event.event_type,
                            event.detail,
                            event.bits,
                            event.timestamp,
                            batch.app_version,
                            batch.app_build,
                            batch.takya_version,
                            batch.policy,
                            batch.sdk_int,
                            batch.manufacturer,
                            batch.model,
                            batch.user_id
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                inserted += changed;
            }
            tx.commit().map_err(|e| e.to_string())?;
            inserted
        };
        self.purge(now)?;
        Ok(inserted)
    }

    pub fn purge(&self, now: i64) -> Result<usize, String> {
        if self.retention_days == 0 {
            return Ok(0);
        }
        let cutoff = now - (self.retention_days as i64) * 86_400;
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let events = conn
            .execute("DELETE FROM events WHERE received_at < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM nonces WHERE seen_at < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        Ok(events)
    }

    pub fn recent(&self, limit: usize) -> Result<Vec<StoredEvent>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, received_at, install_id, event_type, detail, app_version, sdk_int
                 FROM events ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(StoredEvent {
                    id: row.get(0)?,
                    received_at: row.get(1)?,
                    install_id: row.get(2)?,
                    event_type: row.get(3)?,
                    detail: row.get(4)?,
                    app_version: row.get(5)?,
                    sdk_int: row.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn stats(&self) -> Result<Stats, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "store lock poisoned".to_string())?;
        Ok(Stats {
            total: count(&conn, "SELECT COUNT(*) FROM events")?,
            by_type: group(
                &conn,
                "SELECT event_type, COUNT(*) FROM events GROUP BY event_type ORDER BY COUNT(*) DESC",
            )?,
            by_app_version: group(
                &conn,
                "SELECT app_version, COUNT(*) FROM events GROUP BY app_version ORDER BY COUNT(*) DESC",
            )?,
            by_day: group(
                &conn,
                "SELECT strftime('%Y-%m-%d', received_at, 'unixepoch'), COUNT(*) FROM events
                 GROUP BY 1 ORDER BY 1 DESC LIMIT 30",
            )?,
            top_installs: group(
                &conn,
                "SELECT install_id, COUNT(*) FROM events GROUP BY install_id ORDER BY COUNT(*) DESC LIMIT 20",
            )?,
        })
    }
}

fn count(conn: &Connection, sql: &str) -> Result<i64, String> {
    conn.query_row(sql, [], |row| row.get(0))
        .map_err(|e| e.to_string())
}

fn group(conn: &Connection, sql: &str) -> Result<Vec<(String, i64)>, String> {
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get(1)?)))
        .map_err(|e| e.to_string())?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}
