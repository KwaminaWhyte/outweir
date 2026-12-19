//! Fedora isn't in the public lists, but its own update repository says which updates fix security problems.
use std::io::Read;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

const MIRROR: &str = "https://dl.fedoraproject.org/pub/fedora/linux/updates";
/// The list for Fedora 45 is 1.5 MB, and 31 MB unpacked.
const MAX_PACKED: u64 = 64 << 20;
const MAX_UNPACKED: u64 = 512 << 20;

/// One security update.
#[derive(Debug, PartialEq)]
pub(crate) struct Notice {
    pub id: String,
    /// In OSV's words. Empty when Fedora doesn't say.
    pub severity: &'static str,
    pub summary: String,
    pub cves: Vec<String>,
    /// Name, and the version that has the fix, as `epoch:version-release`.
    pub packages: Vec<(String, String)>,
}

fn unescape(s: &str) -> String {
    let named = [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&amp;", "&")];
    named.iter().fold(s.to_string(), |s, (from, to)| s.replace(from, to))
}

/// The value of `name="..."` in one tag.
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    Some(&tag[start..start + tag[start..].find('"')?])
}

/// The text between `<name>` and `</name>`.
fn inside<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("<{name}>"))? + name.len() + 2;
    Some(&text[start..start + text[start..].find(&format!("</{name}>"))?])
}

/// Every `<name ...>` tag, without the brackets.
fn tags<'a>(text: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    let open = format!("<{name} ");
    let mut rest = text;
    std::iter::from_fn(move || {
        let start = rest.find(&open)?;
        let end = start + rest[start..].find('>')?;
        let tag = &rest[start + 1..end];
        rest = &rest[end..];
        Some(tag)
    })
}

fn cves(text: &str) -> Vec<String> {
    let mut found: Vec<String> = text
        .split("CVE-")
        .skip(1)
        .filter_map(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_digit() && c != '-').unwrap_or(rest.len());
            let (year, number) = rest[..end].split_once('-')?;
            (year.len() == 4 && number.len() >= 4 && !number.contains('-')).then(|| format!("CVE-{year}-{number}"))
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// Where the list of updates is, and its SHA-256, from the repository's `repomd.xml`.
pub(crate) fn locate(index: &str) -> Result<(String, String)> {
    let entry = index
        .split("<data ")
        .find(|d| d.starts_with("type=\"updateinfo\""))
        .context("Fedora's repository has no list of updates")?;
    let sum = entry.split("<checksum type=\"sha256\">").nth(1).and_then(|s| s.split('<').next());
    let place = tags(entry, "location").find_map(|t| attr(t, "href"));
    let (Some(sum), Some(place)) = (sum, place) else {
        anyhow::bail!("Fedora's repository index has changed format");
    };
    let plain = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b)) && !s.contains("..");
    ensure!(
        plain(place) && place.ends_with(".xml.zst"),
        "Fedora's list of updates is in a format Outweir can't read"
    );
    ensure!(
        sum.len() == 64 && sum.bytes().all(|b| b.is_ascii_hexdigit()),
        "bad checksum in Fedora's repository index"
    );
    Ok((place.into(), sum.to_ascii_lowercase()))
}

/// The security updates that have a package for this kind of processor.
pub(crate) fn parse(xml: &str, arch: &str) -> Vec<Notice> {
    let update = |u: &str| {
        let head = &u[..u.find('>')?];
        if attr(head, "type") != Some("security") {
            return None;
        }
        let packages: Vec<(String, String)> = tags(u, "package")
            .filter_map(|p| {
                let (name, at) = (attr(p, "name")?, attr(p, "arch")?);
                let debug = name.ends_with("-debuginfo") || name.ends_with("-debugsource");
                (!debug && (at == arch || at == "noarch")).then_some(())?;
                let version = format!(
                    "{}:{}-{}",
                    attr(p, "epoch").unwrap_or("0"),
                    attr(p, "version")?,
                    attr(p, "release")?
                );
                Some((unescape(name), unescape(&version)))
            })
            .collect();
        let bug = tags(u, "reference")
            .find_map(|r| attr(r, "title"))
            .map(|t| t.replace(" [fedora-all]", ""));
        let severity = match inside(u, "severity") {
            Some("Critical") => "CRITICAL",
            Some("Important") => "HIGH",
            Some("Moderate" | "Low") => "MODERATE",
            _ => "",
        };
        Some(Notice {
            id: unescape(inside(u, "id")?),
            severity,
            summary: unescape(bug.as_deref().or(inside(u, "summary")).unwrap_or_default()),
            cves: cves(u),
            packages,
        })
    };
    xml.split("<update ")
        .skip(1)
        .filter_map(update)
        .filter(|n| !n.packages.is_empty())
        .collect()
}

fn get(url: &str, most: u64) -> Result<Vec<u8>> {
    let reply = crate::download::web()
        .get(url)
        .call()
        .with_context(|| format!("cannot download {url}"))?;
    let mut body = vec![];
    reply.into_body().into_with_config().limit(most).reader().read_to_end(&mut body)?;
    Ok(body)
}

fn unpack(packed: &[u8], sum: &str) -> Result<String> {
    let real: String = Sha256::digest(packed).iter().map(|b| format!("{b:02x}")).collect();
    ensure!(real == sum, "Fedora's list of updates doesn't match its checksum");
    let mut text = String::new();
    let decoder = ruzstd::decoding::StreamingDecoder::new(packed).map_err(|e| anyhow::anyhow!("the download is damaged: {e}"))?;
    decoder
        .take(MAX_UNPACKED)
        .read_to_string(&mut text)
        .context("the download is damaged")?;
    Ok(text)
}

/// Returns None when `have`, the checksum of our copy, is still current. A version that Fedora has stopped
/// updating, or hasn't released yet, is an error.
pub(crate) fn fetch(version: &str, have: Option<&str>) -> Result<Option<(String, Vec<Notice>)>> {
    let arch = std::env::consts::ARCH;
    ensure!(version.bytes().all(|b| b.is_ascii_digit()), "`{version}` isn't a Fedora version");
    let base = format!("{MIRROR}/{version}/Everything/{arch}");
    let index = get(&format!("{base}/repodata/repomd.xml"), 1 << 20)
        .with_context(|| format!("Fedora {version} has no updates to compare with. It may be too old or not released yet"))?;
    let (place, sum) = locate(&String::from_utf8_lossy(&index))?;
    if have == Some(sum.as_str()) {
        return Ok(None);
    }
    let text = unpack(&get(&format!("{base}/{place}"), MAX_PACKED)?, &sum)?;
    let notices = parse(&text, arch);
    ensure!(!notices.is_empty(), "Fedora's list of updates is empty");
    Ok(Some((sum, notices)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = include_str!("../testdata/fedora-updateinfo.xml");

    #[test]
    fn only_security_updates_for_this_processor_are_kept() {
        let found = parse(LIST, "aarch64");
        assert_eq!(found.len(), 1, "{found:?}");
        let n = &found[0];
        assert_eq!((n.id.as_str(), n.severity), ("FEDORA-2026-1b60a5536e", "HIGH"));
        assert_eq!(n.cves, ["CVE-2026-109090", "CVE-2026-94282"]);
        assert_eq!(n.summary, "CVE-2026-94282 libXi: out-of-bounds read in \"XI2\" <events>");
        let fixed = |name: &str, v: &str| (name.to_string(), v.to_string());
        assert_eq!(n.packages, [fixed("libXi", "0:1.8.4-1.fc45"), fixed("libXi-doc", "2:1.8.4-1.fc45")]);
        assert_eq!(parse(LIST, "riscv64")[0].packages, [fixed("libXi-doc", "2:1.8.4-1.fc45")]);
    }

    #[test]
    fn damaged_lists_are_survived() {
        for bad in outweir_testkit::damaged(LIST, 3000) {
            let _ = parse(&bad, "aarch64");
            let _ = locate(&bad);
        }
        let index = "<repomd><data type=\"updateinfo\"><checksum type=\"sha256\">00</checksum><location href=\"repodata/u-updateinfo.xml.zst\"/></data></repomd>";
        for bad in outweir_testkit::damaged(index, 3000) {
            let _ = locate(&bad);
        }
        for bad in outweir_testkit::junk(300, 400) {
            assert!(unpack(&bad, "00").is_err());
        }
    }

    #[test]
    fn the_list_is_found_and_checked() {
        let sum = "1155d7546d6f5e868f1552ab7a53553c2096a04a1155d7546d6f5e868f1552ab";
        let index = |href: &str| {
            format!(
                "<repomd><data type=\"primary\"><checksum type=\"sha256\">00</checksum><location href=\"repodata/p.xml.zst\"/></data>\
                 <data type=\"updateinfo\"><checksum type=\"sha256\">{sum}</checksum><location href=\"{href}\"/></data></repomd>"
            )
        };
        assert_eq!(
            locate(&index("repodata/u-updateinfo.xml.zst")).unwrap(),
            ("repodata/u-updateinfo.xml.zst".into(), sum.into())
        );
        assert!(locate(&index("../../elsewhere.xml.zst")).is_err());
        assert!(locate(&index("https://example.com/u.xml.zst")).is_err());
        assert!(locate("<repomd></repomd>").is_err());
        assert!(unpack(b"not the list", sum).is_err());
    }
}
