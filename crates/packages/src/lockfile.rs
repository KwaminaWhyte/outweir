//! Finds lockfiles and reads exact package versions from them.
use std::{
    fs,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use rustix::fs::OFlags;
use serde_json::Value;

use crate::{Ecosystem, Package};

const MAX_DEPTH: u8 = 12;
const MAX_SIZE: u64 = 64 << 20;
const SKIP: [&str; 6] = ["node_modules", "target", "vendor", "venv", "dist", "build"];

#[derive(Clone, Debug)]
pub struct Lockfile {
    pub path: PathBuf,
    pub packages: Vec<Package>,
}

type Reader = fn(&str) -> Result<Vec<(String, String)>>;

fn reader(file: &str) -> Option<(Ecosystem, Reader)> {
    Some(match file {
        "package-lock.json" | "npm-shrinkwrap.json" => (Ecosystem::Npm, npm),
        "yarn.lock" => (Ecosystem::Npm, yarn),
        "pnpm-lock.yaml" => (Ecosystem::Npm, pnpm),
        "bun.lock" => (Ecosystem::Npm, bun),
        "Cargo.lock" => (Ecosystem::Cargo, cargo),
        "composer.lock" => (Ecosystem::Composer, composer),
        "poetry.lock" | "uv.lock" | "pdm.lock" => (Ecosystem::PyPI, python),
        "requirements.txt" => (Ecosystem::PyPI, requirements),
        "go.mod" => (Ecosystem::Go, go),
        _ => return None,
    })
}

/// Returns what was read, and a warning for each file that could not be.
pub fn find(root: &Path) -> (Vec<Lockfile>, Vec<String>) {
    let (mut found, mut problems) = (vec![], vec![]);
    let unread = walk(root, &mut |path, name| {
        let Some((eco, read)) = reader(name) else { return };
        match load(&path, eco, read) {
            Ok(packages) => found.push(Lockfile { path, packages }),
            Err(e) => problems.push(format!("{}: {e}", path.display())),
        }
    });
    problems.extend(unread);
    found.sort_by(|a, b| a.path.cmp(&b.path));
    (found, problems)
}

/// Calls `each` with every plain file, skipping hidden folders and installed packages.
/// Returns a warning for each folder that could not be read.
pub fn walk(root: &Path, each: &mut dyn FnMut(PathBuf, &str)) -> Vec<String> {
    let mut problems = vec![];
    step(root, MAX_DEPTH, each, &mut problems);
    problems
}

fn step(dir: &Path, depth: u8, each: &mut dyn FnMut(PathBuf, &str), problems: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => return problems.push(format!("{}: {e}", dir.display())),
    };
    for entry in entries.flatten() {
        let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
        // Links aren't followed, so this can't loop or leave the folder.
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if depth > 0 && !name.starts_with('.') && !SKIP.contains(&name.as_str()) {
                step(&path, depth - 1, each, problems);
            }
        } else if kind.is_file() {
            each(path, &name);
        }
    }
}

fn load(path: &Path, ecosystem: Ecosystem, read: Reader) -> Result<Vec<Package>> {
    // The folder may belong to someone else, who could swap the file for a link or a pipe at any moment.
    let file = fs::File::options()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let about = file.metadata()?;
    anyhow::ensure!(about.is_file(), "not a plain file");
    anyhow::ensure!(about.len() <= MAX_SIZE, "too large");
    let mut content = String::new();
    file.take(MAX_SIZE).read_to_string(&mut content)?;
    // Parser errors can quote the file, so they are not passed on.
    let mut all: Vec<Package> = read(&content)
        .map_err(|_| anyhow::anyhow!("not in the expected format"))?
        .into_iter()
        .map(|(name, version)| Package {
            ecosystem: ecosystem.clone(),
            name: if ecosystem == Ecosystem::PyPI { python_name(&name) } else { name },
            version,
        })
        .collect();
    all.sort_unstable();
    all.dedup();
    Ok(all)
}

/// PyPI treats `Foo_Bar`, `foo.bar` and `foo-bar` as one package.
fn python_name(s: &str) -> String {
    let parts: Vec<&str> = s.split(['-', '_', '.']).filter(|p| !p.is_empty()).collect();
    parts.join("-").to_lowercase()
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

/// Splits `name@version`, where the name may itself start with `@`.
fn split_at(s: &str) -> Option<(&str, &str)> {
    s.char_indices()
        .skip(1)
        .find(|(_, c)| *c == '@')
        .map(|(i, _)| (&s[..i], &s[i + 1..]))
}

fn npm(t: &str) -> Result<Vec<(String, String)>> {
    let root: Value = serde_json::from_str(t)?;
    let mut out = vec![];
    if let Some(packages) = root["packages"].as_object() {
        for (path, p) in packages {
            let Some((_, name)) = path.rsplit_once("node_modules/") else {
                continue;
            };
            // An alias keeps its real name in `name`.
            let name = text(&p["name"]).unwrap_or_else(|| name.to_string());
            out.extend(text(&p["version"]).map(|v| (name, v)));
        }
        return Ok(out);
    }
    fn old(v: &Value, out: &mut Vec<(String, String)>) {
        for (name, p) in v["dependencies"].as_object().into_iter().flatten() {
            let version = p["version"].as_str().unwrap_or_default();
            match version.strip_prefix("npm:").and_then(split_at) {
                Some((real, v)) => out.push((real.into(), v.into())),
                None => out.push((name.clone(), version.into())),
            }
            old(p, out);
        }
    }
    old(&root, &mut out);
    Ok(out)
}

fn yarn(t: &str) -> Result<Vec<(String, String)>> {
    let (mut out, mut current) = (vec![], None);
    for line in t.lines().filter(|l| !l.starts_with('#')) {
        if !line.starts_with(' ') {
            let first = line.trim_end_matches(':').split(", ").next().unwrap_or("").trim_matches('"');
            current = split_at(first).map(|(name, range)| {
                let real = range.strip_prefix("npm:").and_then(split_at).map(|(n, _)| n);
                real.unwrap_or(name).to_string()
            });
        } else if let Some(v) = line.strip_prefix("  version").filter(|v| v.starts_with([' ', ':'])) {
            let v = v.trim_start_matches(':').trim().trim_matches('"');
            // Workspace members use this placeholder.
            out.extend(current.take().filter(|_| v != "0.0.0-use.local").map(|n| (n, v.to_string())));
        }
    }
    Ok(out)
}

fn pnpm(t: &str) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    let section = t.lines().skip_while(|l| *l != "packages:").skip(1);
    for line in section.take_while(|l| l.is_empty() || l.starts_with(' ')) {
        let Some(key) = line.strip_prefix("  ").filter(|k| !k.starts_with(' ')) else {
            continue;
        };
        let key = key.split("':").next().unwrap_or(key).trim_end_matches(':').trim_matches('\'');
        let key = key.trim_start_matches('/').split('(').next().unwrap_or("");
        let pair = split_at(key).or_else(|| key.rsplit_once('/'));
        out.extend(pair.map(|(n, v)| (n.to_string(), v.split('_').next().unwrap_or(v).to_string())));
    }
    Ok(out)
}

fn bun(t: &str) -> Result<Vec<(String, String)>> {
    let entries = t.lines().skip_while(|l| !l.trim_start().starts_with("\"packages\"")).skip(1);
    let pairs = entries.filter_map(|l| {
        let spec = l.split_once(": [\"")?.1.split('"').next()?;
        split_at(spec).filter(|(_, v)| v.starts_with(|c: char| c.is_ascii_digit()))
    });
    Ok(pairs.map(|(n, v)| (n.to_string(), v.to_string())).collect())
}

fn toml_packages(t: &str, keep: impl Fn(&toml::Value) -> bool) -> Result<Vec<(String, String)>> {
    let root: toml::Value = toml::from_str(t)?;
    let list = root.get("package").and_then(|p| p.as_array()).map(Vec::as_slice).unwrap_or(&[]);
    let pair = |p: &toml::Value| Some((p.get("name")?.as_str()?.to_string(), p.get("version")?.as_str()?.to_string()));
    Ok(list.iter().filter(|p| keep(p)).filter_map(pair).collect())
}

fn cargo(t: &str) -> Result<Vec<(String, String)>> {
    // Path and Git packages share names with unrelated ones on crates.io.
    toml_packages(t, |p| {
        p.get("source")
            .and_then(|s| s.as_str())
            .is_some_and(|s| s.contains("crates.io") || s.contains("index.crates.io"))
    })
}

fn python(t: &str) -> Result<Vec<(String, String)>> {
    toml_packages(t, |p| {
        let local = |k: &str| p.get("source").and_then(|s| s.get(k)).is_some();
        !(local("editable") || local("virtual") || local("directory"))
    })
}

fn composer(t: &str) -> Result<Vec<(String, String)>> {
    let root: Value = serde_json::from_str(t)?;
    root["packages"].as_array().context("no package list")?;
    let all = ["packages", "packages-dev"]
        .into_iter()
        .filter_map(|k| root[k].as_array())
        .flatten();
    Ok(all
        .filter_map(|p| Some((text(&p["name"])?.to_lowercase(), text(&p["version"])?)))
        .collect())
}

fn requirements(t: &str) -> Result<Vec<(String, String)>> {
    let pairs = t.lines().filter_map(|l| {
        let (name, rest) = l.split('#').next()?.split_once("==")?;
        let name = name.split('[').next()?.trim();
        let version = rest.trim_start_matches('=').split([';', ' ', ',', '\\']).find(|v| !v.is_empty())?;
        (!name.is_empty() && !version.contains('*')).then(|| (name.to_string(), version.trim().to_string()))
    });
    Ok(pairs.collect())
}

fn go(t: &str) -> Result<Vec<(String, String)>> {
    let pairs = t.lines().filter_map(|l| {
        let l = l.trim().trim_start_matches("require ").split("//").next()?;
        let mut words = l.split_whitespace();
        let (name, version) = (words.next()?, words.next()?);
        let real = name.contains('.') && version.starts_with('v') && words.next().is_none();
        real.then(|| (name.to_string(), version.trim_start_matches('v').to_string()))
    });
    Ok(pairs.collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(read: Reader, text: &str, want: &[(&str, &str)]) {
        let got = read(text).unwrap();
        let got: Vec<_> = got.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn links_and_contents_stay_private() {
        let dir = std::env::temp_dir().join(format!("outweir-lock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (secret, link) = (dir.join("secret"), dir.join("go.mod"));
        fs::write(&secret, "require example.com/x v1.0.0").unwrap();
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(load(&link, Ecosystem::Go, go).is_err(), "a link put there after the check");
        fs::write(dir.join("Cargo.lock"), "password = hunter2").unwrap();
        let (found, problems) = find(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(found.is_empty() && problems.len() == 1);
        assert!(!problems[0].contains("hunter2"), "{}", problems[0]);
    }

    #[test]
    fn damaged_lockfiles_are_survived() {
        let good: [(Reader, &str); 9] = [
            (
                npm,
                r#"{"packages":{"":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/x":{"name":"real","version":"3.0.0"}},"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"npm:@s/real@2.0.0"}}}}}"#,
            ),
            (
                yarn,
                "# yarn\n\n\"@s/a@^1\", \"@s/a@^1.2\":\n  version \"1.2.3\"\n  dependencies:\n    version \"9\"\n\nb@^2:\n  version \"2.0.0\"\n\"c@npm:^3\":\n  version: 3.0.0\n",
            ),
            (
                pnpm,
                "lockfileVersion: '9.0'\npackages:\n  '@s/a@1.2.3':\n    resolution: {integrity: x}\n  /b@2.0.0(peer@1):\n    dev: true\n",
            ),
            (
                bun,
                "{\n  \"packages\": {\n    \"a\": [\"a@1.0.0\", \"\", {}],\n    \"@s/b\": [\"@s/b@2.0.0\"],\n  }\n}\n",
            ),
            (
                cargo,
                "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            ),
            (
                python,
                "[[package]]\nname = \"idna\"\nversion = \"3.4\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            ),
            (
                composer,
                r#"{"packages":[{"name":"Laravel/framework","version":"v8.0.0"}],"packages-dev":[]}"#,
            ),
            (
                requirements,
                "Foo_Bar[x]==1.2 ; python_version > '3'\nbaz>=1\nqux==2.* # no\nhash==3.0 \\\n",
            ),
            (
                go,
                "module example.com/me\ngo 1.22\nrequire (\n\tgolang.org/x/net v0.1.0 // indirect\n)\nrequire github.com/a/b v1.2.3\n",
            ),
        ];
        for (read, text) in good {
            assert!(read(text).is_ok_and(|found| !found.is_empty()), "{text}");
            for bad in outweir_testkit::damaged(text, 3000) {
                let _ = read(&bad);
            }
        }
    }

    #[test]
    fn javascript() {
        same(
            npm,
            r#"{"packages":{"":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/x":{"name":"real","version":"3.0.0"},"node_modules/link":{"link":true}}}"#,
            &[("@s/b", "2.0.0"), ("real", "3.0.0")],
        );
        same(
            npm,
            r#"{"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"npm:@s/real@2.0.0"}}}}}"#,
            &[("a", "1.0.0"), ("@s/real", "2.0.0")],
        );
        same(
            yarn,
            "# yarn\n\n\"@s/a@^1\", \"@s/a@^1.2\":\n  version \"1.2.3\"\n  dependencies:\n    version \"9\"\n\nb@^2:\n  version \"2.0.0\"\n",
            &[("@s/a", "1.2.3"), ("b", "2.0.0")],
        );
        same(
            yarn,
            "\"a@npm:^1\":\n  version: 1.0.0\n\"me@workspace:.\":\n  version: 0.0.0-use.local\n\"x@npm:real@^2\":\n  version: 2.1.0\n",
            &[("a", "1.0.0"), ("real", "2.1.0")],
        );
        same(
            pnpm,
            "lockfileVersion: '9.0'\npackages:\n\n  '@s/a@1.0.0':\n    resolution: {integrity: x}\n\n  b@2.0.0(peer@1.0.0):\n    dev: true\n  /c/3.0.0:\n    dev: true\n  /@s/d@4.0.0:\n    x: y\nsnapshots:\n  z@1.0.0: {}\n",
            &[("@s/a", "1.0.0"), ("b", "2.0.0"), ("c", "3.0.0"), ("@s/d", "4.0.0")],
        );
        same(
            bun,
            "{\n  \"workspaces\": {\n    \"\": [\"no@1\"],\n  },\n  \"packages\": {\n    \"a\": [\"@s/a@1.0.0\", \"\", {}, \"sha\"],\n    \"w\": [\"w@workspace:x\"],\n  }\n}",
            &[("@s/a", "1.0.0")],
        );
    }

    #[test]
    fn everything_else() {
        same(
            cargo,
            "[[package]]\nname = \"mine\"\nversion = \"0.1.0\"\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            &[("serde", "1.0.0")],
        );
        same(
            python,
            "[[package]]\nname = \"me\"\nversion = \"1\"\nsource = { virtual = \".\" }\n[[package]]\nname = \"idna\"\nversion = \"3.4\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            &[("idna", "3.4")],
        );
        same(
            requirements,
            "Foo_Bar[x]==1.2 ; python_version > '3'\nbaz>=1\nqux==2.* # no\nhash==3.0 \\\n",
            &[("Foo_Bar", "1.2"), ("hash", "3.0")],
        );
        same(
            composer,
            r#"{"packages":[{"name":"Laravel/framework","version":"v8.0.0"}],"packages-dev":[]}"#,
            &[("laravel/framework", "v8.0.0")],
        );
        same(
            go,
            "module example.com/me\ngo 1.22\nrequire (\n\tgolang.org/x/net v0.1.0 // indirect\n)\nrequire github.com/a/b v1.2.3\nreplace a.b/c => ../c\n",
            &[("golang.org/x/net", "0.1.0"), ("github.com/a/b", "1.2.3")],
        );
        assert_eq!(python_name("Foo_.Bar"), "foo-bar");
    }
}
