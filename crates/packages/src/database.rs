//! A small local index of OSV's public lists.
use std::{
    fs,
    io::{Read, Seek},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    Distro, Ecosystem, Family, Level, Package,
    advisory::{Record, Versions, rating},
    download, fedora,
};

const KEV: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EXPLOITED: &str = "exploited";
/// Checking for changes costs a few kilobytes, so it can be often.
const FRESH: u64 = 3600;

pub struct Database {
    sql: Connection,
    folder: PathBuf,
}

pub(crate) struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub level: Level,
    pub summary: String,
}

/// An update that a distro published.
#[derive(Clone, Debug)]
pub(crate) struct Fix {
    pub id: String,
    pub level: Level,
    pub summary: String,
    pub fixed: String,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn clean(s: &str) -> String {
    s.lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect()
}

/// Replaces one record, or removes it if it was withdrawn. Returns when it last changed.
fn store(tx: &Connection, eco: &Ecosystem, r: Record) -> Result<String> {
    tx.prepare_cached("DELETE FROM advisory WHERE id = ?1 AND eco = ?2")?
        .execute([&r.id, &eco.key()])?;
    if r.withdrawn.is_some() {
        return Ok(r.modified);
    }
    let severity = r
        .database_specific
        .as_ref()
        .and_then(|s| s.severity.as_ref())
        .and_then(|s| s.as_str());
    let summary = clean(r.summary.as_deref().or(r.details.as_deref()).unwrap_or(""));
    let mut aliases = r.aliases;
    if let Ecosystem::System(_) = eco {
        aliases.extend(r.upstream);
    }
    let aliases = serde_json::to_string(&aliases)?;
    let mut insert = tx.prepare_cached("INSERT INTO advisory VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
    for a in r.affected {
        let Some(p) = a.package.filter(|p| eco.is(&p.ecosystem)) else {
            continue;
        };
        let (versions, severity) = match eco {
            Ecosystem::System(_) => {
                let fixed: Vec<&str> = a.versions.fixed().collect();
                (serde_json::to_string(&fixed)?, rating(&summary, a.database_specific.as_ref()))
            }
            _ => (serde_json::to_string(&a.versions)?, severity.unwrap_or("")),
        };
        insert.execute(params![eco.key(), p.name, r.id, aliases, severity, summary, versions])?;
    }
    Ok(r.modified)
}

fn skipped(eco: &Ecosystem, unreadable: usize, say: &mut impl FnMut(&str)) {
    if unreadable > 0 {
        say(&format!("{unreadable} records in the {} list could not be read", eco.key()));
    }
}

/// `mark` is the newest change we have, or the ETag for the exploited list.
fn checked(tx: &Connection, name: &str, mark: &str) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO source VALUES (?1, ?2, ?3)",
        params![name, mark, now() as i64],
    )?;
    Ok(())
}

impl Database {
    pub fn open(folder: &Path) -> Result<Self> {
        fs::create_dir_all(folder)?;
        Self::setup(Connection::open(folder.join("packages.db"))?, folder)
    }

    fn setup(sql: Connection, folder: &Path) -> Result<Self> {
        sql.busy_timeout(std::time::Duration::from_secs(60))?;
        sql.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS advisory (eco TEXT NOT NULL, name TEXT NOT NULL, id TEXT NOT NULL, aliases TEXT NOT NULL,
                severity TEXT NOT NULL, summary TEXT NOT NULL, versions TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS by_name ON advisory (eco, name);
             CREATE INDEX IF NOT EXISTS by_id ON advisory (id);
             CREATE TABLE IF NOT EXISTS exploited (cve TEXT PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS source (name TEXT PRIMARY KEY, mark TEXT NOT NULL, checked INTEGER NOT NULL);",
        )?;
        Ok(Self {
            sql,
            folder: folder.into(),
        })
    }

    fn source(&self, name: &str) -> Result<Option<(String, u64)>> {
        let row = self
            .sql
            .query_row("SELECT mark, checked FROM source WHERE name = ?1", [name], |r| {
                Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))
            })
            .optional()?;
        Ok(row)
    }

    /// Downloads missing lists, then only what changed. Returns a warning for each list that is out of date.
    pub fn update(&mut self, ecosystems: &[Ecosystem], mut say: impl FnMut(&str)) -> Result<Vec<String>> {
        let mut old = vec![];
        for eco in [None].into_iter().chain(ecosystems.iter().map(Some)) {
            let name = eco.map_or(EXPLOITED.into(), Ecosystem::key);
            let have = self.source(&name)?;
            if have.as_ref().is_some_and(|(_, t)| t + FRESH > now()) {
                continue;
            }
            let mark = have.as_ref().map(|(m, _)| m.as_str());
            let result = match eco {
                Some(e) => self.refresh(e, mark, &mut say),
                None => self.refresh_exploited(mark),
            };
            match result {
                Ok(()) => {}
                Err(e) if have.is_some() => old.push(format!("the {name} list could not be updated: {e:#}")),
                Err(e) => return Err(e),
            }
        }
        Ok(old)
    }

    fn refresh(&mut self, eco: &Ecosystem, since: Option<&str>, say: &mut impl FnMut(&str)) -> Result<()> {
        if let Ecosystem::System(d) = eco
            && d.family == Family::Fedora
        {
            return self.refresh_fedora(eco, &d.version, since);
        }
        if let Some(since) = since
            && let Some(new) = download::changed(eco, since)?
        {
            return self.apply(eco, new, since);
        }
        say(&format!("Downloading the {} list. Later updates are small.", eco.key()));
        if let Ecosystem::System(_) = eco {
            // Most of these lists is records we don't want: 940 of Ubuntu's 970 MB.
            let unreadable = self.load(eco, download::Remote::open(&download::full_list(eco))?)?;
            skipped(eco, unreadable, say);
            return Ok(());
        }
        let temp = self.folder.join(format!("download-{}.tmp", std::process::id()));
        let done = match download::file(&download::full_list(eco), None, &temp) {
            Ok(Some((file, _))) => self.load(eco, file).map(|unreadable| skipped(eco, unreadable, say)),
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        };
        let _ = fs::remove_file(temp);
        done
    }

    /// Fedora's list is small, so it is replaced whole whenever it changes.
    fn refresh_fedora(&mut self, eco: &Ecosystem, version: &str, have: Option<&str>) -> Result<()> {
        let Some((mark, notices)) = fedora::fetch(version, have)? else {
            return checked(&self.sql, &eco.key(), have.unwrap_or_default());
        };
        let tx = self.sql.transaction()?;
        tx.execute("DELETE FROM advisory WHERE eco = ?1", [eco.key()])?;
        let mut insert = tx.prepare("INSERT INTO advisory VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")?;
        for n in notices {
            let (cves, summary) = (serde_json::to_string(&n.cves)?, clean(&n.summary));
            for (name, fixed) in n.packages {
                insert.execute(params![
                    eco.key(),
                    name,
                    n.id,
                    cves,
                    n.severity,
                    summary,
                    serde_json::to_string(&[fixed])?
                ])?;
            }
        }
        drop(insert);
        checked(&tx, &eco.key(), &mark)?;
        Ok(tx.commit()?)
    }

    fn refresh_exploited(&mut self, etag: Option<&str>) -> Result<()> {
        let temp = self.folder.join(format!("download-{}.tmp", std::process::id()));
        let done = match download::file(KEV, etag, &temp) {
            Ok(Some((file, etag))) => self.load_exploited(file, &etag),
            Ok(None) => checked(&self.sql, EXPLOITED, etag.unwrap_or_default()),
            Err(e) => Err(e),
        };
        let _ = fs::remove_file(temp);
        done
    }

    fn apply(&mut self, eco: &Ecosystem, new: download::Changes, since: &str) -> Result<()> {
        let tx = self.sql.transaction()?;
        let mut newest = since.to_string();
        for r in new.records {
            newest = newest.max(store(&tx, eco, r)?);
        }
        checked(&tx, &eco.key(), if new.complete { &newest } else { since })?;
        Ok(tx.commit()?)
    }

    fn load(&mut self, eco: &Ecosystem, file: impl Read + Seek) -> Result<usize> {
        let mut zip = zip::ZipArchive::new(file).context("the download is damaged")?;
        // One transaction, so a failure leaves the old list in place.
        let tx = self.sql.transaction()?;
        tx.execute("DELETE FROM advisory WHERE eco = ?1", [eco.key()])?;
        let (mut newest, mut unreadable) = (String::new(), 0);
        for i in 0..zip.len() {
            if !zip.name_for_index(i).is_some_and(|n| n.is_ok_and(|n| eco.wants(&n))) {
                continue;
            }
            let mut text = String::new();
            zip.by_index(i)?.take(download::MAX_RECORD).read_to_string(&mut text)?;
            // One odd record must not hide the rest.
            match serde_json::from_str(&text) {
                Ok(r) => newest = newest.max(store(&tx, eco, r)?),
                Err(_) => unreadable += 1,
            }
        }
        // A release too new to be listed must not look as if nothing is wrong with it.
        let any = tx.prepare("SELECT 1 FROM advisory WHERE eco = ?1")?.exists([eco.key()])?;
        ensure!(!newest.is_empty() && any, "the {} list is empty", eco.key());
        checked(&tx, &eco.key(), &newest)?;
        tx.commit()?;
        Ok(unreadable)
    }

    fn load_exploited(&mut self, file: impl Read, etag: &str) -> Result<()> {
        let list: serde_json::Value = serde_json::from_reader(std::io::BufReader::new(file))?;
        let rows = list["vulnerabilities"]
            .as_array()
            .context("the exploited list has changed format")?;
        let tx = self.sql.transaction()?;
        tx.execute("DELETE FROM exploited", [])?;
        for cve in rows.iter().filter_map(|r| r["cveID"].as_str()) {
            tx.execute("INSERT OR IGNORE INTO exploited VALUES (?1)", [cve])?;
        }
        checked(&tx, EXPLOITED, etag)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn advisories(&self, p: &Package) -> Result<Vec<Advisory>> {
        let mut q = self
            .sql
            .prepare_cached("SELECT id, aliases, severity, summary, versions FROM advisory WHERE eco = ?1 AND name = ?2")?;
        let rows = q.query_map([&p.ecosystem.key(), &p.name], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (id, aliases, severity, summary, versions) = row?;
            let versions: Versions = serde_json::from_str(&versions)?;
            if !versions.affects(&p.version) {
                continue;
            }
            let aliases: Vec<String> = serde_json::from_str(&aliases)?;
            let level = self.level(&id, &aliases, &severity)?;
            out.push(Advisory {
                id,
                aliases,
                level,
                summary,
            });
        }
        Ok(out)
    }

    fn level(&self, id: &str, aliases: &[String], severity: &str) -> Result<Level> {
        Ok(if id.starts_with("MAL-") || aliases.iter().any(|a| a.starts_with("MAL-")) {
            Level::Malicious
        } else if self.exploited(id, aliases)? {
            Level::Exploited
        } else {
            match severity {
                "CRITICAL" => Level::Critical,
                "HIGH" => Level::High,
                _ => Level::Other,
            }
        })
    }

    /// Every update the distro published for one package, installed or not.
    pub(crate) fn fixes(&self, distro: &Distro, name: &str) -> Result<Vec<Fix>> {
        let mut q = self
            .sql
            .prepare_cached("SELECT id, aliases, severity, summary, versions FROM advisory WHERE eco = ?1 AND name = ?2")?;
        let mut rows = q.query([&Ecosystem::System(distro.clone()).key(), name])?;
        let mut out = vec![];
        while let Some(r) = rows.next()? {
            let (id, severity): (String, String) = (r.get(0)?, r.get(2)?);
            let aliases: Vec<String> = serde_json::from_str(&r.get::<_, String>(1)?)?;
            let fixed: Vec<String> = serde_json::from_str(&r.get::<_, String>(4)?)?;
            let level = match self.level(&id, &aliases, &severity)? {
                Level::Other if severity.is_empty() => Level::Unrated,
                l => l,
            };
            let summary: String = r.get(3)?;
            out.extend(fixed.into_iter().map(|fixed| Fix {
                id: id.clone(),
                level,
                summary: summary.clone(),
                fixed,
            }));
        }
        Ok(out)
    }

    fn exploited(&self, id: &str, aliases: &[String]) -> Result<bool> {
        let mut q = self.sql.prepare_cached("SELECT 1 FROM exploited WHERE cve = ?1")?;
        for cve in aliases.iter().map(String::as_str).chain([id]) {
            if q.exists([cve])? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Lockfile, check};
    use std::io::{Cursor, Write};

    fn database(records: &[&str]) -> Result<Database> {
        let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
        for (i, r) in records.iter().enumerate() {
            z.start_file(format!("{i}.json"), zip::write::SimpleFileOptions::default())?;
            z.write_all(r.as_bytes())?;
        }
        let mut d = Database::setup(Connection::open_in_memory()?, Path::new("/nowhere"))?;
        d.load_exploited(Cursor::new(r#"{"vulnerabilities":[{"cveID":"CVE-1"}]}"#), "")?;
        d.load(&Ecosystem::Npm, z.finish()?)?;
        Ok(d)
    }

    fn record(id: &str, alias: &str, name: &str, extra: &str) -> String {
        format!(
            r#"{{"id":"{id}","modified":"2026-01-01T00:00:00Z","aliases":["{alias}"],"summary":"bad\u001b[31m","affected":[{{"package":{{"name":"{name}","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"2.0.0"}}]}}]}}]{extra}}}"#
        )
    }

    #[test]
    fn ranks_dedupes_and_skips_withdrawn() {
        let all = [
            record("GHSA-a", "CVE-9", "plain", r#","database_specific":{"severity":"HIGH"}"#),
            record("CVE-9", "GHSA-a", "plain", ""),
            record("GHSA-b", "CVE-1", "used", ""),
            record("MAL-1", "", "evil", ""),
            record("GHSA-c", "", "plain", r#","withdrawn":"2026-01-01T00:00:00Z""#),
            "not json".to_string(),
        ];
        let d = database(&all.iter().map(String::as_str).collect::<Vec<_>>()).unwrap();
        let p = |name: &str, version: &str| Package {
            ecosystem: Ecosystem::Npm,
            name: name.into(),
            version: version.into(),
        };
        let lock = Lockfile {
            path: "/a/package-lock.json".into(),
            packages: vec![p("plain", "1.0.0"), p("used", "1.0.0"), p("evil", "1.0.0"), p("evil", "2.0.0")],
        };
        let found = check(&d, &[lock]).unwrap();
        let short: Vec<_> = found.iter().map(|f| (f.level, f.id.as_str())).collect();
        assert_eq!(
            short,
            [(Level::Malicious, "MAL-1"), (Level::Exploited, "GHSA-b"), (Level::High, "GHSA-a")]
        );
        assert_eq!(found[0].summary, "bad[31m");
    }

    #[test]
    fn an_update_replaces_and_withdraws() {
        let mut d = database(&[&record("MAL-1", "", "evil", ""), &record("MAL-2", "", "fine", "")]).unwrap();
        let new = [
            record("MAL-1", "", "worse", ""),
            record("MAL-2", "", "fine", r#","withdrawn":"2026-02-01T00:00:00Z""#),
        ];
        let new = new.iter().map(|r| serde_json::from_str(r).unwrap()).collect();
        let new = download::Changes {
            records: new,
            complete: true,
        };
        d.apply(&Ecosystem::Npm, new, "2025-01-01T00:00:00Z").unwrap();
        assert_eq!(d.source("npm").unwrap().unwrap().0, "2026-01-01T00:00:00Z");
        let late = download::Changes {
            records: vec![],
            complete: false,
        };
        d.apply(&Ecosystem::Npm, late, "2025-01-01T00:00:00Z").unwrap();
        assert_eq!(d.source("npm").unwrap().unwrap().0, "2025-01-01T00:00:00Z", "asks again");
        let hits = |name: &str| {
            let p = Package {
                ecosystem: Ecosystem::Npm,
                name: name.into(),
                version: "1.0.0".into(),
            };
            d.advisories(&p).unwrap().len()
        };
        assert_eq!((hits("evil"), hits("worse"), hits("fine")), (0, 1, 0));
    }

    #[test]
    fn a_bad_download_keeps_the_old_list() {
        let mut d = database(&[&record("MAL-1", "", "evil", "")]).unwrap();
        assert!(d.load(&Ecosystem::Npm, Cursor::new(b"oops".to_vec())).is_err());
        let empty = zip::ZipWriter::new(Cursor::new(vec![])).finish().unwrap();
        assert!(d.load(&Ecosystem::Npm, empty).is_err());
        let p = Package {
            ecosystem: Ecosystem::Npm,
            name: "evil".into(),
            version: "1.0.0".into(),
        };
        assert_eq!(d.advisories(&p).unwrap().len(), 1);
    }

    #[test]
    fn finds_system_updates() {
        use crate::{Family, System};
        let notice = |id: &str, cve: &str, name: &str, fixed: &str, eco: &str| {
            format!(
                r#"{{"id":"{id}","modified":"2026-01-01T00:00:00Z","upstream":["{cve}"],"summary":"{name} - security update","affected":[{{"package":{{"name":"{name}","ecosystem":"{eco}"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}],"versions":["1"]}}]}}"#
            )
        };
        let records = [
            ("DSA-1-1", notice("DSA-1-1", "CVE-1", "openssl", "3.0.15-1", "Debian:13")),
            ("DSA-2-1", notice("DSA-2-1", "CVE-2", "openssl", "3.0.16-1", "Debian:13")),
            ("DSA-3-1", notice("DSA-3-1", "CVE-2", "bash", "5.2-1", "Debian:13")),
            ("DSA-4-1", notice("DSA-4-1", "CVE-2", "curl", "9", "Debian:12")),
            ("DEBIAN-CVE-5", notice("DEBIAN-CVE-5", "CVE-2", "curl", "9", "Debian:13")),
            ("DLA-6-1", notice("DLA-6-1", "CVE-2", "zlib", "2", "Debian:13")),
        ];
        let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
        for (id, r) in &records {
            z.start_file(format!("{id}.json"), zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(r.as_bytes()).unwrap();
        }
        let mut d = database(&[&record("MAL-1", "", "openssl", "")]).unwrap();
        let distro = Distro {
            family: Family::Debian,
            version: "13".into(),
        };
        d.load(&Ecosystem::System(distro.clone()), z.finish().unwrap()).unwrap();
        let status = ["openssl 3.0.14-1", "bash 5.2-1", "curl 8", "zlib 1"].map(|p| {
            let (name, version) = p.split_once(' ').unwrap();
            format!("Package: {name}\nStatus: install ok installed\nVersion: {version}\n")
        });
        let found = System::from_dpkg(distro, &status.join("\n")).check(&d).unwrap();
        let short: Vec<_> = found
            .iter()
            .map(|o| (o.level, o.name.as_str(), o.fixed.as_str(), o.notices.join(" ")))
            .collect();
        assert_eq!(
            short,
            [
                (Level::Exploited, "openssl", "3.0.16-1", "DSA-1-1 DSA-2-1".to_string()),
                (Level::Unrated, "zlib", "2", "DLA-6-1".to_string()),
            ]
        );
    }
}
