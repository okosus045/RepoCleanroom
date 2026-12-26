use repocleanroom::{categories, scan, Options, Report};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
fn temp() -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "cleanroom-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::create_dir_all(&p);
    if cfg!(windows) {
        p
    } else {
        p.canonicalize().unwrap()
    }
}
fn write(p: &std::path::Path, n: &str, data: &[u8]) {
    let f = p.join(n);
    if let Some(d) = f.parent() {
        fs::create_dir_all(d).unwrap()
    }
    fs::write(f, data).unwrap()
}
fn run(p: &std::path::Path) -> Report {
    scan(p, Options::default(), &AtomicBool::new(false), |_| {}).unwrap()
}
fn has(r: &Report, k: &str) -> bool {
    r.findings.iter().any(|f| f.category == k)
}
#[test]
fn token_prefixes_no_values() {
    let p = temp();
    let fixture = format!(
        "ghp_{}\nglpat-{}\nxoxb-{}\nsk-{}",
        "FIXTURE_ONLY_123456789",
        "FIXTURE_ONLY_123456789",
        "FIXTURE-ONLY-123456789",
        "FIXTURE_ONLY_123456789"
    );
    write(&p, "fixture.txt", fixture.as_bytes());
    let r = run(&p);
    for k in [
        "GITHUB_TOKEN_LIKE",
        "GITLAB_TOKEN_LIKE",
        "SLACK_TOKEN_LIKE",
        "API_TOKEN_PREFIX",
    ] {
        assert!(has(&r, k), "{k}");
    }
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("FIXTURE_ONLY"));
    assert!(!json.contains("FIXTURE-ONLY"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn generic_assignments() {
    let cats = categories("password=FIXTURE_ONLY", true);
    assert!(cats.contains("SECRET_LIKE_ASSIGNMENT"));
    assert!(categories("clientSecret=\"FIXTURE_ONLY\"", false).contains("SECRET_LIKE_ASSIGNMENT"));
    assert!(categories("пароль = \"FIXTURE_ONLY\"", false).contains("SECRET_LIKE_ASSIGNMENT"));
}
#[test]
fn placeholders() {
    for s in [
        "password=changeme",
        "token=YOUR_TOKEN",
        "secret=${ENV}",
        "api_key=process.env.API_KEY",
        "password=\"example\"",
    ] {
        assert!(
            !categories(s, true).contains("SECRET_LIKE_ASSIGNMENT"),
            "{s}"
        );
    }
}
#[test]
fn header_and_auth() {
    assert!(categories("-----BEGIN PRIVATE KEY-----", false).contains("PRIVATE_KEY_HEADER"));
    assert!(
        categories("Authorization: Bearer FIXTURE_ONLY_123456", false).contains("AUTH_HEADER_LIKE")
    );
}
#[test]
fn email_and_paths() {
    assert!(categories("fixture@private.invalid", false).contains("EMAIL_ADDRESS"));
    assert!(
        !categories("a@example.com 123@users.noreply.github.com", false).contains("EMAIL_ADDRESS")
    );
    assert!(categories(r#"C:\Users\FixtureName"#, false).contains("USER_HOME_PATH"));
    assert!(categories(r#"C:\\Users\\FixtureName"#, false).contains("USER_HOME_PATH"));
    assert!(categories("/opt/fixture/data", false).contains("ABSOLUTE_LOCAL_PATH"));
}
#[test]
fn credential_url() {
    assert!(
        categories("https://fixture:FIXTURE_ONLY@example.invalid/", false)
            .contains("CREDENTIAL_URL_LIKE")
    );
}
#[test]
fn metadata_only() {
    let p = temp();
    write(&p, ".env", b"password=FIXTURE_ONLY");
    write(&p, "key.pem", b"-----BEGIN PRIVATE KEY-----");
    write(&p, ".ssh/id_rsa", b"secret");
    write(&p, ".git/config", b"token=secret");
    write(&p, ".env.example", b"password=changeme");
    let r = run(&p);
    assert_eq!(r.scanned_files, 1);
    assert_eq!(r.skipped_sensitive, 3);
    assert_eq!(r.skipped_history, 1);
    assert!(!has(&r, "PRIVATE_KEY_HEADER"));
    assert!(!serde_json::to_string(&r).unwrap().contains("FIXTURE_ONLY"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn sensitive_name_redaction() {
    let p = temp();
    write(&p, "password=FIXTURE_ONLY_123.txt", b"PRIVATE_CONTENT");
    write(&p, "ghp_FIXTURE_ONLY_123456789.txt", b"PRIVATE_CONTENT");
    write(&p, "fixture@private.invalid/child.txt", b"PRIVATE_CONTENT");
    let r = run(&p);
    assert_eq!(r.scanned_files, 0);
    assert_eq!(r.skipped_sensitive, 3);
    assert!(has(&r, "SENSITIVE_NAME_REDACTED"));
    let j = serde_json::to_string(&r).unwrap();
    assert!(
        !j.contains("FIXTURE_ONLY")
            && !j.contains("private.invalid")
            && !j.contains("PRIVATE_CONTENT")
    );
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn utf16() {
    let p = temp();
    let mut b = vec![0xff, 0xfe];
    for c in "one\rpassword=\"FIXTURE_ONLY\"\r".encode_utf16() {
        b.extend(c.to_le_bytes())
    }
    write(&p, "file.txt", &b);
    let r = run(&p);
    assert!(r
        .findings
        .iter()
        .any(|x| x.category == "SECRET_LIKE_ASSIGNMENT" && x.line == Some(2)));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn bounds() {
    let p = temp();
    write(&p, "large.txt", b"0123456789");
    let r = scan(
        &p,
        Options {
            max_file: 3,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.skipped_large, 1);
    assert_eq!(r.code(true), 2);
    let r = scan(
        &p,
        Options {
            max_total: 3,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert!(r.truncated);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cap_cancel() {
    let p = temp();
    write(&p, "file.json", b"password=FIXTURE1\npassword=FIXTURE2\n");
    let r = scan(
        &p,
        Options {
            max_findings: 1,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert_eq!(r.total_findings, 2);
    assert!(r.findings_truncated);
    assert!(
        scan(&p, Options::default(), &AtomicBool::new(true), |_| {})
            .unwrap()
            .cancelled
    );
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn entry_limit_progress() {
    let p = temp();
    for i in 0..110 {
        write(&p, &format!("file{i}.txt"), b"x")
    }
    let mut n = 0;
    let c = AtomicBool::new(false);
    let r = scan(&p, Options::default(), &c, |v| {
        n = v;
        c.store(true, Ordering::Relaxed)
    })
    .unwrap();
    assert!(r.cancelled && n >= 100);
    let r = scan(
        &p,
        Options {
            max_entries: 1,
            ..Default::default()
        },
        &AtomicBool::new(false),
        |_| {},
    )
    .unwrap();
    assert!(r.truncated);
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn binary_archive_skipped() {
    let p = temp();
    write(&p, "binary.txt", &[0, 255, 1]);
    write(&p, "archive.zip", b"password=FIXTURE_ONLY");
    let r = run(&p);
    assert_eq!(r.scanned_files, 0);
    assert_eq!(r.total_findings, 0);
    fs::remove_dir_all(p).unwrap();
}
#[cfg(unix)]
#[test]
fn link_excluded() {
    let p = temp();
    write(&p, "outside.txt", b"x");
    std::os::unix::fs::symlink(p.join("outside.txt"), p.join("link.txt")).unwrap();
    let r = run(&p);
    assert_eq!(r.skipped_links, 1);
    assert_eq!(r.scanned_files, 1);
    assert!(has(&r, "LINK_EXCLUDED"));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cli_status_and_export() {
    let p = temp();
    write(&p, "file.json", b"password=FIXTURE_ONLY");
    let out = p.join("report.json");
    let r = Command::new(env!("CARGO_BIN_EXE_repocleanroom"))
        .args([
            p.to_str().unwrap(),
            "--fail-on-findings",
            "--json",
            "--output",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1), "{:?}", r.stderr);
    let j = fs::read_to_string(&out).unwrap();
    assert!(!j.contains("FIXTURE_ONLY"));
    assert!(!j.contains(p.to_str().unwrap()));
    let r = Command::new(env!("CARGO_BIN_EXE_repocleanroom"))
        .args([p.to_str().unwrap(), "--output", out.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn cli_incomplete_exit() {
    let p = temp();
    write(&p, "file.txt", b"fixture");
    let r = Command::new(env!("CARGO_BIN_EXE_repocleanroom"))
        .args([
            p.to_str().unwrap(),
            "--fail-on-findings",
            "--max-file-bytes",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));
    fs::remove_dir_all(p).unwrap();
}
#[test]
fn adjacent_example_and_private_email() {
    assert!(
        categories("example@example.com,fixture@private.invalid", false).contains("EMAIL_ADDRESS")
    );
}
#[test]
fn aws_jwt_and_stripe_shapes() {
    assert!(categories("AKIAFIXTUREONLY1234", false).contains("AWS_ACCESS_KEY_LIKE") == false);
    let aws = format!("AKIA{}", "FIXTUREONLY12345");
    assert!(categories(&aws, false).contains("AWS_ACCESS_KEY_LIKE"));
    assert!(
        categories("eyJFIXTURE123.FIXTUREPAYLOAD.FIXTURESIGNATURE", false).contains("JWT_LIKE")
    );
    assert!(categories("sk_test_FIXTUREONLY123456", false).contains("STRIPE_KEY_LIKE"));
}
