use super::*;

struct Made {
    root: (String, String),
    key: (String, String),
}

fn made() -> Made {
    Made {
        root: new_key().unwrap(),
        key: new_key().unwrap(),
    }
}

fn release(version: &str, sequence: u64) -> Release {
    Release {
        version: version.into(),
        sequence,
        expires: 2000,
        share: 100,
        files: vec![Entry {
            name: "outweir_1.2.3_arm64.deb".into(),
            package: "outweir".into(),
            kind: "deb".into(),
            arch: "aarch64".into(),
            size: 3,
            sha256: "0".repeat(64),
        }],
    }
}

fn list(m: &Made, release: &Release) -> String {
    let keys = Keys {
        sequence: 5,
        expires: 2000,
        release_keys: vec![m.key.1.clone()],
    };
    sign_release(&m.key.0, sign_keys(&m.root.0, &keys).unwrap(), release).unwrap()
}

fn why(text: &str, roots: &[String], seen: Seen, now: u64) -> String {
    verify(text, roots, seen, now).err().map(|e| e.to_string()).unwrap_or_default()
}

#[test]
fn damaged_lists_are_never_trusted() {
    let m = made();
    let good = list(&m, &release("1.2.3", 9));
    let roots = [m.root.1.clone()];
    assert!(verify(&good, &roots, Seen::default(), 1000).is_ok());
    for bad in outweir_testkit::damaged(&good, 3000) {
        // Damage outside the signed text can leave a list that still checks out. Then it must say the same.
        if let Ok((found, _)) = verify(&bad, &roots, Seen::default(), 1000) {
            assert_eq!((found.version.as_str(), found.sequence, found.share), ("1.2.3", 9, 100), "{bad}");
            assert_eq!(found.files.len(), 1, "{bad}");
            assert_eq!(found.files[0].sha256, "0".repeat(64), "{bad}");
        }
    }
}

#[test]
fn a_signed_list_is_accepted_and_remembered() {
    let m = made();
    let roots = [m.root.1.clone()];
    let (r, seen) = verify(&list(&m, &release("1.2.3", 9)), &roots, Seen::default(), 1000).unwrap();
    assert_eq!(r.version, "1.2.3");
    assert_eq!(seen, Seen { keys: 5, release: 9 });
    assert_eq!(r.file("outweir", "deb", "aarch64").unwrap().size, 3);
    assert!(r.file("outweir", "rpm", "aarch64").is_err());
}

#[test]
fn anything_altered_or_wrongly_signed_is_refused() {
    let m = made();
    let roots = [m.root.1.clone()];
    let good = list(&m, &release("1.2.3", 9));
    let altered = good.replace("1.2.3", "1.2.4");
    assert!(why(&altered, &roots, Seen::default(), 1000).contains("isn't signed by a current release key"));
    // Signed by a key the root never named.
    let other = made();
    let mut forged: Signed = serde_json::from_str(&list(&other, &release("1.2.3", 9))).unwrap();
    let ours: Signed = serde_json::from_str(&good).unwrap();
    forged.keys = ours.keys.clone();
    forged.keys_signature = ours.keys_signature.clone();
    let forged = serde_json::to_string(&forged).unwrap();
    assert!(why(&forged, &roots, Seen::default(), 1000).contains("isn't signed by a current release key"));
    // Another root altogether.
    assert!(why(&list(&other, &release("1.2.3", 9)), &roots, Seen::default(), 1000).contains("isn't signed by a root key"));
    // A release signature can't stand in for one over the keys.
    let mut swapped: Signed = serde_json::from_str(&good).unwrap();
    swapped.keys = swapped.release.clone();
    swapped.keys_signature = swapped.release_signature.clone();
    assert!(
        !why(
            &serde_json::to_string(&swapped).unwrap(),
            std::slice::from_ref(&m.key.1),
            Seen::default(),
            1000
        )
        .is_empty()
    );
    assert!(why(&good, &[], Seen::default(), 1000).contains("no root key"));
    assert!(why("{}", &roots, Seen::default(), 1000).contains("can't be read"));
}

#[test]
fn old_and_expired_lists_are_refused() {
    let m = made();
    let roots = [m.root.1.clone()];
    let good = list(&m, &release("1.2.3", 9));
    assert!(why(&good, &roots, Seen::default(), 2000).contains("expired"));
    assert!(why(&good, &roots, Seen { keys: 5, release: 10 }, 1000).contains("older than one this machine has seen"));
    assert!(why(&good, &roots, Seen { keys: 6, release: 0 }, 1000).contains("release keys is older"));
    assert!(why(&good, &roots, Seen { keys: 5, release: 9 }, 1000).is_empty());
}

#[test]
fn file_names_can_not_leave_the_folder() {
    let m = made();
    let roots = [m.root.1.clone()];
    for name in ["../x.deb", "a/b.deb", ".hidden", ""] {
        let mut r = release("1.2.3", 9);
        r.files[0].name = name.into();
        assert!(
            why(&list(&m, &r), &roots, Seen::default(), 1000).contains("bad file name"),
            "{name}"
        );
    }
}

#[test]
fn only_a_newer_version_counts() {
    let r = release("1.2.3", 9);
    assert!(r.newer_than("1.2.2").unwrap());
    assert!(!r.newer_than("1.2.3").unwrap());
    assert!(!r.newer_than("1.10.0").unwrap());
}

#[test]
fn a_staged_release_reaches_its_share_of_machines() {
    let mut r = release("1.2.3", 9);
    let reached = |r: &Release| (0..1000).filter(|i| r.reached(&format!("machine {i}"))).count();
    assert_eq!(reached(&r), 1000);
    r.share = 0;
    assert_eq!(reached(&r), 0);
    r.share = 20;
    assert!((120..280).contains(&reached(&r)), "{}", reached(&r));
}

#[test]
fn package_files_are_described_by_their_names() {
    let dir = std::env::temp_dir().join(format!("outweir-update-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("outweir-desktop-0.1.0-1.x86_64.rpm");
    std::fs::write(&path, b"abc").unwrap();
    let e = describe(&path).unwrap();
    assert_eq!(
        (e.package.as_str(), e.kind.as_str(), e.arch.as_str(), e.size),
        ("outweir-desktop", "rpm", "x86_64", 3)
    );
    assert_eq!(e.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(describe(&dir.join("notes.txt")).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
