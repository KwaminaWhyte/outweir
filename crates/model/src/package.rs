//! Tells which installed package a program or script belongs to, from where its file is.

fn plain(name: &str) -> bool {
    let ok = |c: char| c.is_ascii_alphanumeric() || "@_.-".contains(c);
    !name.is_empty() && name.len() <= 100 && name.chars().all(ok) && name.chars().any(|c| c.is_ascii_alphanumeric())
}

/// Cuts a version or build hash off the end: `rack-3.1.8` becomes `rack`.
fn without_version(folder: &str, starts: impl Fn(char) -> bool) -> &str {
    match folder.rsplit_once('-') {
        Some((name, end)) if end.starts_with(starts) => name,
        _ => folder,
    }
}

fn of_path(path: &str) -> Option<String> {
    // The last one wins, because packages are installed inside each other.
    let after = |folder: &str| path.rsplit_once(folder).map(|(_, rest)| rest);
    let first = |rest: &str| rest.split_once('/').map(|(name, _)| name.to_string());
    if let Some(rest) = after("/node_modules/") {
        let mut parts = rest.split('/');
        let one = parts.next()?;
        let name = if one.starts_with('@') {
            format!("{one}/{}", parts.next()?)
        } else {
            one.to_string()
        };
        return (parts.next().is_some() && name.split('/').all(plain)).then(|| format!("npm {name}"));
    }
    if let Some(rest) = after("/site-packages/").or_else(|| after("/dist-packages/")) {
        let name = rest.split('/').next()?;
        return Some(name.strip_suffix(".py").unwrap_or(name))
            .filter(|n| plain(n))
            .map(|n| format!("Python module {n}"));
    }
    if let Some(name) = after("/gems/").and_then(first) {
        return Some(without_version(&name, |c| c.is_ascii_digit()))
            .filter(|n| plain(n))
            .map(|n| format!("Ruby gem {n}"));
    }
    if path.ends_with("/build-script-build") {
        let name = after("/build/").and_then(first)?;
        return Some(without_version(&name, |c| c.is_ascii_hexdigit()))
            .filter(|n| plain(n))
            .map(|n| format!("Rust crate {n}"));
    }
    None
}

/// `program` is a path, and for interpreters also a script after a space.
pub(crate) fn of_program(program: &str) -> Option<String> {
    let script = program.split_once(' ').and_then(|(_, script)| of_path(script));
    script.or_else(|| of_path(program))
}

#[cfg(test)]
mod tests {
    use super::of_program;

    #[test]
    fn packages_are_found_by_folder() {
        for (program, package) in [
            ("/usr/bin/node /srv/shop/node_modules/left-pad2/postinstall.js", "npm left-pad2"),
            ("/usr/bin/node /srv/a/node_modules/@evil/kit/dist/x.js", "npm @evil/kit"),
            ("/usr/bin/node /a/node_modules/.pnpm/x@1.0.0/node_modules/x/i.js", "npm x"),
            ("/srv/a/node_modules/esbuild/bin/esbuild", "npm esbuild"),
            (
                "/usr/bin/python3 /srv/venv/lib/python3.13/site-packages/ctx/main.py",
                "Python module ctx",
            ),
            ("/usr/bin/python3 /usr/lib/python3/dist-packages/six.py", "Python module six"),
            (
                "/usr/bin/ruby /var/lib/gems/3.3.0/gems/rest-client-1.6.13/lib/x.rb",
                "Ruby gem rest-client",
            ),
            (
                "/src/target/debug/build/faster_log-9f1c02ab/build-script-build",
                "Rust crate faster_log",
            ),
        ] {
            assert_eq!(of_program(program).as_deref(), Some(package), "{program}");
        }
        for program in [
            "/usr/bin/curl",
            "/usr/bin/node server.js",
            "/usr/bin/node /a/node_modules/x.js",
            "/a/node_modules/a b;c/x",
        ] {
            assert_eq!(of_program(program), None, "{program}");
        }
    }
}
