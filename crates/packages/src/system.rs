//! Reads which packages the operating system has installed, and finds the ones with a security update waiting.
use std::{cmp::Ordering, collections::BTreeMap, fs, process::Command};

use anyhow::{Context, Result, bail, ensure};

use crate::{Database, Ecosystem, Level, compare, database::Fix};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    Debian,
    Ubuntu,
    RedHat,
    Alma,
    Rocky,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Distro {
    pub family: Family,
    /// As the public lists write it: `13`, `24.04`, `10`.
    pub version: String,
}

impl Family {
    pub(crate) fn osv(self) -> &'static str {
        match self {
            Self::Debian => "Debian",
            Self::Ubuntu => "Ubuntu",
            Self::RedHat => "Red Hat",
            Self::Alma => "AlmaLinux",
            Self::Rocky => "Rocky Linux",
        }
    }

    /// The distro's own security notices. Each one comes with an update to install. Records about
    /// problems without an update are left out: there are tens of thousands, and nothing to do about them.
    pub(crate) fn notices(self) -> &'static [&'static str] {
        match self {
            Self::Debian => &["DSA-", "DLA-"],
            Self::Ubuntu => &["USN-"],
            Self::RedHat => &["RHSA-"],
            Self::Alma => &["ALSA-"],
            Self::Rocky => &["RLSA-"],
        }
    }

    fn rpm(self) -> bool {
        !matches!(self, Self::Debian | Self::Ubuntu)
    }
}

impl Distro {
    /// From the text of `/etc/os-release`.
    fn detect(text: &str) -> Result<Self> {
        let field = |key: &str| {
            let line = text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
            line.map(|v| v.trim().trim_matches(['"', '\'']).to_string()).unwrap_or_default()
        };
        let (id, version) = (field("ID"), field("VERSION_ID"));
        let family = match id.as_str() {
            "debian" => Family::Debian,
            "ubuntu" => Family::Ubuntu,
            "rhel" => Family::RedHat,
            "almalinux" => Family::Alma,
            "rocky" => Family::Rocky,
            "fedora" => bail!("Fedora isn't in the public lists that Sluice uses. Run `dnf updateinfo list --security` instead"),
            _ => bail!("system packages can be checked on Debian, Ubuntu, RHEL, AlmaLinux and Rocky Linux only"),
        };
        ensure!(
            !version.is_empty(),
            "this is an unreleased version of {}, which has no security notices",
            family.osv()
        );
        // The rpm systems number their lists by major version.
        let version = match version.split_once('.') {
            Some((major, _)) if family.rpm() => major.to_string(),
            _ => version,
        };
        Ok(Self { family, version })
    }

    /// Whether a record's ecosystem, such as `Ubuntu:24.04:LTS`, means this system.
    pub(crate) fn is(&self, ecosystem: &str) -> bool {
        // Red Hat writes `enterprise_linux:10.2` and `enterprise_linux:9::baseos`.
        let name = if self.family == Family::RedHat {
            "Red Hat:enterprise_linux"
        } else {
            self.family.osv()
        };
        let rest = ecosystem
            .strip_prefix(name)
            .and_then(|r| r.strip_prefix(':'))
            .and_then(|r| r.strip_prefix(self.version.as_str()));
        match self.family {
            Family::RedHat => rest.is_some_and(|r| r.is_empty() || r.starts_with(['.', ':'])),
            Family::Ubuntu => matches!(rest, Some("" | ":LTS")),
            _ => rest == Some(""),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Installed {
    /// What the public list calls it: the source package for dpkg, the package itself for rpm.
    listed: String,
    /// What people are told: the source package, so one update is one line.
    source: String,
    version: String,
    /// The module stream, such as `nodejs:20`. Each stream has its own versions.
    module: Option<String>,
}

pub struct System {
    pub distro: Distro,
    packages: Vec<Installed>,
}

/// A package with a security update that isn't installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outdated {
    pub level: Level,
    pub name: String,
    pub version: String,
    pub fixed: String,
    /// The distro's notices, worst first.
    pub notices: Vec<String>,
    pub summary: String,
}

/// Builds of the running kernel. Headers and tools come from the same source but can't be attacked the same way.
fn is_kernel(package: &str) -> bool {
    package.starts_with("linux-image-") || package == "kernel-core"
}

fn dpkg(text: &str) -> Vec<(String, Installed)> {
    let paragraph = |p: &str| {
        let field = |key: &str| p.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(": ")).map(str::trim);
        let state = field("Status")?.rsplit(' ').next()?;
        if matches!(state, "not-installed" | "config-files") {
            return None;
        }
        let (name, version) = (field("Package")?, field("Version")?);
        // `Source: glibc (2.36-9)` when the versions differ, plain `glibc` when they don't.
        let (source, version) = match field("Source") {
            None => (name, version),
            Some(s) => s.split_once(" (").map_or((s, version), |(s, v)| (s, v.trim_end_matches(')'))),
        };
        let mut source = source.to_string();
        // Signed kernels are built from the plain ones, which the notices name.
        if let Some(rest) = source.strip_prefix("linux-signed") {
            let flavour = if matches!(rest, "-amd64" | "-arm64" | "-i386") { "" } else { rest };
            source = format!("linux{flavour}");
        }
        let from_kernel = source == "linux" || name.starts_with("linux-") && name != source;
        if from_kernel && !is_kernel(name) {
            return None;
        }
        Some((
            name.to_string(),
            Installed {
                listed: source.clone(),
                source,
                version: version.into(),
                module: None,
            },
        ))
    };
    text.split("\n\n").filter_map(paragraph).collect()
}

const RPM_FORMAT: &str = "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\t%{SOURCERPM}\\t%{MODULARITYLABEL}\\n";

fn rpm(text: &str) -> Vec<(String, Installed)> {
    let row = |l: &str| {
        let mut f = l.split('\t');
        let (name, version, source, label) = (f.next()?, f.next()?, f.next()?, f.next()?);
        // `openssl-3.2.2-6.el9.src.rpm`
        let source = source.rsplitn(3, '-').nth(2).unwrap_or(name);
        if source == "kernel" && !is_kernel(name) {
            return None;
        }
        // `nodejs:20:9040020240807145403:rhel9`
        let module = (label != "(none)" && !label.is_empty()).then(|| label.splitn(3, ':').take(2).collect::<Vec<_>>().join(":"));
        Some((
            name.to_string(),
            Installed {
                listed: name.into(),
                source: source.into(),
                version: version.into(),
                module,
            },
        ))
    };
    text.lines().filter_map(row).collect()
}

/// Several versions can be installed at once. For kernels the newest is the one that starts next.
/// For the rest the oldest counts, since a library may have been held back.
fn one_each(all: Vec<(String, Installed)>, order: fn(&str, &str) -> Ordering) -> Vec<Installed> {
    let mut out: BTreeMap<String, Installed> = BTreeMap::new();
    for (name, p) in all {
        let better = if is_kernel(&name) { Ordering::Greater } else { Ordering::Less };
        match out.get(&p.listed) {
            Some(have) if order(&p.version, &have.version) != better => {}
            _ => {
                out.insert(p.listed.clone(), p);
            }
        }
    }
    out.into_values().collect()
}

impl System {
    /// Reads this machine. Fails on systems without a usable public list.
    pub fn read() -> Result<Self> {
        let about = fs::read_to_string("/etc/os-release").context("system packages can only be checked on Linux")?;
        let distro = Distro::detect(&about)?;
        let all = if distro.family.rpm() {
            let out = Command::new("/usr/bin/rpm")
                .args(["-qa", "--qf", RPM_FORMAT])
                .env_clear()
                .output()
                .context("cannot run rpm")?;
            ensure!(out.status.success(), "rpm could not list the installed packages");
            rpm(&String::from_utf8_lossy(&out.stdout))
        } else {
            dpkg(&String::from_utf8_lossy(
                &fs::read("/var/lib/dpkg/status").context("cannot read the dpkg database")?,
            ))
        };
        ensure!(!all.is_empty(), "no installed packages were found");
        Ok(Self {
            packages: one_each(all, order(distro.family)),
            distro,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_dpkg(distro: Distro, status: &str) -> Self {
        Self {
            distro,
            packages: one_each(dpkg(status), compare::dpkg),
        }
    }

    pub fn count(&self) -> usize {
        self.packages.len()
    }

    pub fn ecosystem(&self) -> Ecosystem {
        Ecosystem::System(self.distro.clone())
    }

    /// Worst first, one entry for each source package.
    pub fn check(&self, db: &Database) -> Result<Vec<Outdated>> {
        let order = order(self.distro.family);
        let mut found: BTreeMap<&str, (&Installed, Vec<Fix>)> = BTreeMap::new();
        for p in &self.packages {
            let mut fixes = db.fixes(&self.distro, &p.listed)?;
            fixes.retain(|f| p.concerns(f));
            // A notice can list one package for several minor versions. Having any of them is enough.
            let done: Vec<String> = fixes.iter().filter(|f| !p.misses(f, order)).map(|f| f.id.clone()).collect();
            fixes.retain(|f| !done.contains(&f.id));
            if !fixes.is_empty() {
                found.entry(&p.source).or_insert_with(|| (p, vec![])).1.append(&mut fixes);
            }
        }
        let mut out: Vec<Outdated> = vec![];
        for (name, (p, mut fixes)) in found {
            fixes.sort_by(|a, b| (a.level, &b.id).cmp(&(b.level, &a.id)));
            fixes.dedup_by(|a, b| a.id == b.id);
            let newest = fixes.iter().map(|f| f.fixed.as_str()).max_by(|a, b| order(a, b));
            let (Some(worst), Some(newest)) = (fixes.first(), newest) else {
                continue;
            };
            out.push(Outdated {
                level: worst.level,
                name: name.into(),
                version: p.version.trim_start_matches("0:").into(),
                fixed: newest.trim_start_matches("0:").into(),
                notices: fixes.iter().map(|f| f.id.clone()).collect(),
                summary: worst.summary.clone(),
            });
        }
        out.sort_by(|a, b| (a.level, &a.name).cmp(&(b.level, &b.name)));
        Ok(out)
    }
}

fn order(family: Family) -> fn(&str, &str) -> Ordering {
    if family.rpm() { compare::rpm } else { compare::dpkg }
}

impl Installed {
    /// Streams of one module have separate notices, told apart by the title.
    fn concerns(&self, f: &Fix) -> bool {
        match &self.module {
            Some(m) => f.summary.split([' ', ',']).any(|w| w == m),
            None => !f.fixed.contains("module"),
        }
    }

    fn misses(&self, f: &Fix, order: fn(&str, &str) -> Ordering) -> bool {
        order(&self.version, &f.fixed) == Ordering::Less
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn distro(text: &str) -> Distro {
        Distro::detect(text).unwrap()
    }

    #[test]
    fn knows_which_lists_apply() {
        let u = distro("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n");
        assert!(u.is("Ubuntu:24.04:LTS") && u.is("Ubuntu:24.04"));
        // Those updates need a subscription.
        assert!(!u.is("Ubuntu:Pro:24.04:LTS") && !u.is("Ubuntu:22.04:LTS") && !u.is("Ubuntu:24.04:LTS:for:NVIDIA:BlueField"));
        let r = distro("ID=\"rhel\"\nVERSION_ID=\"10.1\"\n");
        assert!(r.is("Red Hat:enterprise_linux:10.2") && r.is("Red Hat:enterprise_linux:10::baseos"));
        assert!(!r.is("Red Hat:enterprise_linux_eus:10.0") && !r.is("Red Hat:enterprise_linux:1"));
        assert!(!distro("ID=debian\nVERSION_ID=\"1\"").is("Debian:13"));
        assert!(distro("ID=rocky\nVERSION_ID=\"10.1\"").is("Rocky Linux:10"));
        for (bad, why) in [
            ("ID=fedora\nVERSION_ID=45", "dnf updateinfo"),
            ("ID=debian\n", "unreleased"),
            ("ID=arch\n", "only"),
        ] {
            assert!(Distro::detect(bad).unwrap_err().to_string().contains(why), "{bad}");
        }
    }

    #[test]
    fn reads_dpkg() {
        let text = "Package: libc6\nStatus: install ok installed\nSource: glibc\nVersion: 2.36-9\nDescription: x\n Package: fake\n\n\
            Package: libgcc-s1\nStatus: hold ok installed\nSource: gcc-12 (12.2.0-14)\nVersion: 12.2.0-14+b1\n\n\
            Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n\n\
            Package: linux-image-6.12.57+deb13-arm64\nStatus: install ok installed\nSource: linux-signed-arm64 (6.12.57+1)\nVersion: 6.12.57-1\n\n\
            Package: linux-image-6.12.48+deb13-arm64\nStatus: install ok installed\nSource: linux-signed-arm64 (6.12.48+1)\nVersion: 6.12.48-1\n\n\
            Package: linux-libc-dev\nStatus: install ok installed\nSource: linux\nVersion: 6.12.1-1\n\n\
            Package: linux-image-6.8.0-1-aws\nStatus: install ok installed\nSource: linux-signed-aws\nVersion: 6.8.0-1.1\n\n\
            Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.1-1\n\n\
            Package: openssl\nStatus: install ok installed\nVersion: 3.0.2-1\n";
        let found = one_each(dpkg(text), compare::dpkg);
        let short: Vec<_> = found.iter().map(|p| (p.listed.as_str(), p.version.as_str())).collect();
        assert_eq!(
            short,
            [
                ("gcc-12", "12.2.0-14"),
                ("glibc", "2.36-9"),
                ("linux", "6.12.57+1"),
                ("linux-aws", "6.8.0-1.1"),
                ("openssl", "3.0.1-1"),
            ]
        );
    }

    #[test]
    fn reads_rpm() {
        let text = "openssl-libs\t1:3.2.2-6.el9\topenssl-3.2.2-6.el9.src.rpm\t(none)\n\
            npm\t1:10.8.1-1.module+el9\tnodejs-20.16.0-1.module+el9.src.rpm\tnodejs:20:904:rhel9\n\
            kernel-core\t0:5.14.0-1.el9\tkernel-5.14.0-1.el9.src.rpm\t(none)\n\
            kernel-core\t0:5.14.0-2.el9\tkernel-5.14.0-2.el9.src.rpm\t(none)\n\
            kernel-headers\t0:5.14.0-0.el9\tkernel-5.14.0-0.el9.src.rpm\t(none)\n\
            gpg-pubkey\t0:1-1\t(none)\t(none)\n";
        let found = one_each(rpm(text), compare::rpm);
        let short: Vec<_> = found
            .iter()
            .map(|p| (p.listed.as_str(), p.source.as_str(), p.version.as_str()))
            .collect();
        assert_eq!(
            short,
            [
                ("gpg-pubkey", "gpg-pubkey", "0:1-1"),
                ("kernel-core", "kernel", "0:5.14.0-2.el9"),
                ("npm", "nodejs", "1:10.8.1-1.module+el9"),
                ("openssl-libs", "openssl", "1:3.2.2-6.el9"),
            ]
        );
        assert_eq!(found[2].module.as_deref(), Some("nodejs:20"));
        let fix = |summary: &str, fixed: &str| Fix {
            id: "X".into(),
            level: Level::High,
            summary: summary.into(),
            fixed: fixed.into(),
        };
        assert!(found[2].concerns(&fix("Important: nodejs:20 security update", "1:10.9-1.module+el9")));
        assert!(!found[2].concerns(&fix("Important: nodejs:22 security update", "1:11.0-1.module+el9")));
        assert!(!found[3].concerns(&fix("x", "1:9-1.module+el9")));
        assert!(found[3].misses(&fix("x", "1:3.2.2-6.el9_5.1"), compare::rpm));
    }
}
