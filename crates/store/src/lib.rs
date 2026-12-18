//! SQLite storage for incidents, observed destinations and unsent alerts.
use std::path::Path;

use anyhow::Result;
use outweir_correlate::{KEEP_HOURS, Row as Upload};
use outweir_model::Incident;
use rusqlite::{Connection, OptionalExtension, params};

const KEEP_SECONDS: i64 = 30 * 24 * 3600;

pub struct Store(Connection);

pub struct Queued {
    pub id: i64,
    pub channel: String,
    pub body: String,
    pub attempts: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Seen {
    pub program: String,
    /// The service or container it ran in. Empty when it has none.
    pub place: String,
    pub dest: String,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::setup(Connection::open(path)?)
    }

    fn setup(c: Connection) -> Result<Self> {
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS incident (id TEXT PRIMARY KEY, updated INTEGER NOT NULL, body TEXT NOT NULL);
             DROP TABLE IF EXISTS observed;
             CREATE TABLE IF NOT EXISTS seen (program TEXT, place TEXT, dest TEXT, count INTEGER NOT NULL, last INTEGER NOT NULL,
                PRIMARY KEY (program, place, dest));
             CREATE TABLE IF NOT EXISTS upload (program TEXT, dest TEXT, hour INTEGER, bytes INTEGER NOT NULL, PRIMARY KEY (program, dest, hour));
             CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, channel TEXT NOT NULL, body TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL, error TEXT);
             CREATE TABLE IF NOT EXISTS refused (program TEXT, place TEXT, dest TEXT, PRIMARY KEY (program, place, dest));
             CREATE TABLE IF NOT EXISTS setting (name TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        Ok(Self(c))
    }

    pub fn save_incident(&self, i: &Incident) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO incident VALUES (?1, ?2, ?3)",
            params![i.id, i.updated as i64, serde_json::to_string(i)?],
        )?;
        Ok(())
    }

    pub fn incident(&self, id: &str) -> Result<Option<Incident>> {
        let mut q = self.0.prepare("SELECT body FROM incident WHERE id = ?1")?;
        let body = q.query_map([id], |r| r.get::<_, String>(0))?.next().transpose()?;
        Ok(body.map(|b| serde_json::from_str(&b)).transpose()?)
    }

    pub fn incidents(&self, limit: u32) -> Result<Vec<Incident>> {
        let mut q = self
            .0
            .prepare("SELECT body FROM incident ORDER BY updated DESC, id DESC LIMIT ?1")?;
        let rows = q.query_map([limit], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    pub fn observe<'a>(&mut self, seen: impl Iterator<Item = (&'a Seen, &'a u64)>, now: u64) -> Result<()> {
        let tx = self.0.transaction()?;
        for (s, n) in seen {
            tx.execute(
                "INSERT INTO seen VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT DO UPDATE SET count = count + ?4, last = ?5",
                params![s.program, s.place, s.dest, *n as i64, now as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn observed(&self) -> Result<Vec<(Seen, u64)>> {
        let mut q = self
            .0
            .prepare("SELECT program, place, dest, count FROM seen ORDER BY count DESC LIMIT 1000")?;
        let rows = q.query_map([], |r| {
            Ok((
                Seen {
                    program: r.get(0)?,
                    place: r.get(1)?,
                    dest: r.get(2)?,
                },
                r.get::<_, i64>(3)? as u64,
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn refuse(&self, s: &Seen) -> Result<()> {
        self.0.execute(
            "INSERT OR REPLACE INTO refused VALUES (?1, ?2, ?3)",
            [&s.program, &s.place, &s.dest],
        )?;
        Ok(())
    }

    pub fn refused(&self) -> Result<Vec<Seen>> {
        let mut q = self.0.prepare("SELECT program, place, dest FROM refused")?;
        let rows = q.query_map([], |r| {
            Ok(Seen {
                program: r.get(0)?,
                place: r.get(1)?,
                dest: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn save_uploads(&mut self, rows: &[Upload]) -> Result<()> {
        let tx = self.0.transaction()?;
        for r in rows {
            tx.prepare_cached("INSERT OR REPLACE INTO upload VALUES (?1, ?2, ?3, ?4)")?
                .execute(params![r.program, r.dest, r.hour as i64, r.bytes as i64])?;
        }
        Ok(tx.commit()?)
    }

    pub fn uploads(&self) -> Result<Vec<Upload>> {
        let mut q = self.0.prepare("SELECT program, dest, hour, bytes FROM upload")?;
        let rows = q.query_map([], |r| {
            Ok(Upload {
                program: r.get(0)?,
                dest: r.get(1)?,
                hour: r.get::<_, i64>(2)? as u64,
                bytes: r.get::<_, i64>(3)? as u64,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn queue(&self, channel: &str, body: &str, now: u64) -> Result<()> {
        self.0.execute(
            "INSERT INTO outbox (channel, body, due) VALUES (?1, ?2, ?3)",
            params![channel, body, now as i64],
        )?;
        Ok(())
    }

    pub fn due(&self, now: u64) -> Result<Vec<Queued>> {
        let mut q = self
            .0
            .prepare("SELECT id, channel, body, attempts FROM outbox WHERE due <= ?1 ORDER BY id LIMIT 20")?;
        let rows = q.query_map([now as i64], |r| {
            Ok(Queued {
                id: r.get(0)?,
                channel: r.get(1)?,
                body: r.get(2)?,
                attempts: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn sent(&self, id: i64) -> Result<()> {
        self.0.execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Waits 5 s, 10 s, 20 s and so on, up to an hour.
    pub fn retry(&self, q: &Queued, error: &str, now: u64) -> Result<()> {
        let wait = (5u64 << q.attempts.min(10)).min(3600);
        self.0.execute(
            "UPDATE outbox SET attempts = attempts + 1, due = ?2, error = ?3 WHERE id = ?1",
            params![q.id, (now + wait) as i64, error],
        )?;
        Ok(())
    }

    /// Number of unsent alerts and the latest reason.
    pub fn unsent(&self) -> Result<(u32, Option<String>)> {
        let n = self.0.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?;
        let e = self
            .0
            .query_row(
                "SELECT error FROM outbox WHERE error IS NOT NULL ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok((n, e))
    }

    pub fn setting(&self, name: &str) -> Result<Option<String>> {
        Ok(self
            .0
            .query_row("SELECT value FROM setting WHERE name = ?1", [name], |r| r.get(0))
            .optional()?)
    }

    pub fn set(&self, name: &str, value: Option<&str>) -> Result<()> {
        match value {
            Some(v) => self.0.execute("INSERT OR REPLACE INTO setting VALUES (?1, ?2)", [name, v])?,
            None => self.0.execute("DELETE FROM setting WHERE name = ?1", [name])?,
        };
        Ok(())
    }

    pub fn prune(&self, now: u64) -> Result<()> {
        let old = now as i64 - KEEP_SECONDS;
        self.0.execute("DELETE FROM incident WHERE updated < ?1", [old])?;
        self.0.execute("DELETE FROM seen WHERE last < ?1", [old])?;
        let hour = (now / 3600).saturating_sub(KEEP_HOURS);
        self.0.execute("DELETE FROM upload WHERE hour < ?1", [hour as i64])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_stay_queued_until_sent() {
        let s = Store::setup(Connection::open_in_memory().unwrap()).unwrap();
        s.queue("webhook", "{}", 100).unwrap();
        let q = s.due(100).unwrap().remove(0);
        s.retry(&q, "refused", 100).unwrap();
        assert!(s.due(104).unwrap().is_empty());
        assert_eq!(s.unsent().unwrap(), (1, Some("refused".into())));
        let q = s.due(105).unwrap().remove(0);
        assert_eq!(q.attempts, 1);
        s.sent(q.id).unwrap();
        assert_eq!(s.unsent().unwrap(), (0, None));
    }

    #[test]
    fn counts_add_up_and_old_rows_go() {
        let mut s = Store::setup(Connection::open_in_memory().unwrap()).unwrap();
        let seen = Seen {
            program: "/bin/a".into(),
            place: "a.service".into(),
            dest: "x".into(),
        };
        s.observe([(&seen, &2)].into_iter(), 10).unwrap();
        s.observe([(&seen, &3)].into_iter(), 20).unwrap();
        assert_eq!(s.observed().unwrap(), vec![(seen, 5)]);
        s.prune(20 + KEEP_SECONDS as u64 + 1).unwrap();
        assert!(s.observed().unwrap().is_empty());
    }
}
