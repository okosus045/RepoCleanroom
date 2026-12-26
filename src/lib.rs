pub mod fileguard;
pub mod local;
use regex::{Regex, RegexSet};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
};
use unicode_casefold::UnicodeCaseFold;
#[derive(Clone, Copy)]
pub struct Options {
    pub max_entries: usize,
    pub max_file: u64,
    pub max_total: u64,
    pub max_findings: usize,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            max_entries: 50000,
            max_file: 1024 * 1024,
            max_total: 64 * 1024 * 1024,
            max_findings: 10000,
        }
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: Option<usize>,
    pub category: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub categories: BTreeMap<String, usize>,
    pub total_findings: usize,
    pub visited: usize,
    pub scanned_files: usize,
    pub scanned_bytes: u64,
    pub skipped_history: usize,
    pub skipped_sensitive: usize,
    pub skipped_dependencies: usize,
    pub skipped_unsupported: usize,
    pub skipped_large: usize,
    pub skipped_links: usize,
    pub skipped_unreadable: usize,
    pub truncated: bool,
    pub findings_truncated: bool,
    pub cancelled: bool,
    pub notes: Vec<String>,
}
impl Report {
    fn new() -> Self {
        Self{findings:vec![],categories:BTreeMap::new(),total_findings:0,visited:0,scanned_files:0,scanned_bytes:0,skipped_history:0,skipped_sensitive:0,skipped_dependencies:0,skipped_unsupported:0,skipped_large:0,skipped_links:0,skipped_unreadable:0,truncated:false,findings_truncated:false,cancelled:false,notes:vec!["Working-tree preflight only; Git history, metadata, archives and binaries not inspected.".into(),"Sensitive names are metadata-only findings; contents not opened.".into(),"Heuristics are review signals, not proof of exposure or publication readiness.".into(),"Relative paths, line numbers and categories only; matching scalar values/snippets never included.".into()]}
    }
    fn finding(&mut self, parts: &[String], line: Option<usize>, category: &str, limit: usize) {
        self.total_findings += 1;
        *self.categories.entry(category.into()).or_default() += 1;
        if self.findings.len() < limit {
            self.findings.push(Finding {
                file: safe_path(parts),
                line,
                category: category.into(),
            })
        } else {
            self.findings_truncated = true
        }
    }
    pub fn code(&self, fail: bool) -> u8 {
        if !fail {
            0
        } else if self.truncated
            || self.cancelled
            || self.findings_truncated
            || self.skipped_unreadable > 0
            || self.skipped_large > 0
        {
            2
        } else if self.total_findings > 0 {
            1
        } else {
            0
        }
    }
}
const PATTERNS: [(&str, &str); 11] = [
    (
        "PRIVATE_KEY_HEADER",
        r"-----BEGIN [A-Z0-9 ]{0,70}PRIVATE KEY-----",
    ),
    (
        "GITHUB_TOKEN_LIKE",
        r"(?:^|[^A-Za-z0-9])(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,255}",
    ),
    (
        "GITLAB_TOKEN_LIKE",
        r"(?:^|[^A-Za-z0-9])glpat-[A-Za-z0-9_-]{16,255}",
    ),
    (
        "SLACK_TOKEN_LIKE",
        r"(?:^|[^A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{12,255}",
    ),
    (
        "API_TOKEN_PREFIX",
        r"(?:^|[^A-Za-z0-9])sk-(?:(?:proj|svcacct|live|test)[_-])?[A-Za-z0-9_-]{16,255}",
    ),
    (
        "STRIPE_KEY_LIKE",
        r"(?:^|[^A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,255}",
    ),
    (
        "AWS_ACCESS_KEY_LIKE",
        r"(?:^|[^A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?:$|[^A-Z0-9])",
    ),
    (
        "JWT_LIKE",
        r"(?:^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{5,512}\.[A-Za-z0-9_-]{5,2048}\.[A-Za-z0-9_-]{3,2048}",
    ),
    (
        "AUTH_HEADER_LIKE",
        r"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_.=-]{12,512}",
    ),
    (
        "CREDENTIAL_URL_LIKE",
        r"\b[A-Za-z][A-Za-z0-9+.-]{0,20}://[^/\s?#@:]{1,256}:[^/\s?#@]{1,512}@",
    ),
    (
        "DISCORD_TOKEN_LIKE",
        r"(?:^|[^A-Za-z0-9_.-])(?:[A-Za-z0-9_-]{23,30}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{26,64}|mfa\.[A-Za-z0-9_-]{40,128})(?:$|[^A-Za-z0-9_.-])",
    ),
];
struct Matcher {
    patterns: RegexSet,
    email: Regex,
    home: Regex,
    win: Regex,
    posix: Regex,
    assign: Regex,
    entropy: Regex,
    placeholder: Regex,
}
fn matcher() -> &'static Matcher {
    static CELL: OnceLock<Matcher> = OnceLock::new();
    CELL.get_or_init(||Matcher{
  patterns:RegexSet::new(PATTERNS.iter().map(|x|x.1)).expect("fixed patterns"),
  email:Regex::new(r"([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9.\-]{1,200}\.[A-Za-z]{2,24})").unwrap(),
  home:Regex::new(r#"(?i)(?:\b[A-Z]:[\\/]{1,3}Users[\\/]{1,3}[^\\/\s"'<>|]{1,100}|(?:^|[^:\w/])/(?:home|Users)/[^/\s"'<>]{1,100}|(?:^|[^:\w/])/root/)"#).unwrap(),
  win:Regex::new(r#"(?i)(?:^|[^A-Za-z0-9_])\b[A-Z]:[\\/]{1,3}[^\\/\s"'<>|]{1,80}"#).unwrap(),
  posix:Regex::new(r#"(?:^|[^:\w/])/(?:opt|var|etc|tmp|mnt|srv|usr|workspace)/[^/\s"'<>]{1,100}"#).unwrap(),
  assign:Regex::new(r#"(?:^|[^\w.\-/])["']?([A-Za-zА-Яа-яЁё0-9_.-]{1,128})["']?\s*[:=]\s*(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s,;}#]{1,256}))"#).unwrap(),
  entropy:Regex::new(r"^[A-Za-z0-9_-]{32,}(?:\.[A-Za-z0-9]{1,8})?$").unwrap(),
  placeholder:Regex::new(r"^(?:paste|replace|insert|your|example|dummy|placeholder)(?:[_\- :]|$)").unwrap(),
 })
}
fn fold(s: &str) -> String {
    s.case_fold().collect()
}
fn ext(n: &str) -> &str {
    n.rsplit_once('.').map(|x| x.1).unwrap_or("")
}
fn contains(list: &str, n: &str) -> bool {
    list.split_whitespace().any(|x| x == n)
}
fn history(n: &str) -> bool {
    contains(".git .hg .svn", n)
}
fn secret_dir(n: &str) -> bool {
    contains(
        ".ssh .gnupg .aws .azure .kube .password-store .docker secrets credentials",
        n,
    )
}
fn dependency(n: &str) -> bool {
    contains(
        "node_modules .venv venv __pycache__ .gradle .cache .tox .nox",
        n,
    )
}
fn env_template(n: &str) -> bool {
    contains(".env.example .env.sample .env.template .env.dist", n)
}
fn sensitive_file(n: &str) -> bool {
    let n = fold(n);
    !env_template(&n)&&(n.starts_with(".env.")||contains(".env .npmrc .pypirc .netrc _netrc .envrc .htpasswd credentials.json secrets.json token.json tokens.json service-account.json kubeconfig id_rsa id_dsa id_ecdsa id_ed25519 access_token private_key",&n)||contains("pem key pfx p12 kdbx jks keystore",ext(&n))||n.starts_with("id_")&&!n.ends_with(".pub"))
}
fn text_file(n: &str) -> bool {
    contains("dockerfile makefile cmakelists.txt .gitignore .gitattributes .gitmodules .editorconfig license readme gemfile rakefile procfile requirements.txt",n)||env_template(n)||contains("txt md rst adoc json jsonc xml yaml yml ini cfg conf toml properties gradle kts cmake iml csproj vcxproj sln props targets ps1 psm1 bat cmd sh py js jsx ts tsx mjs cjs java kt c h cpp hpp go rs rb php cs sql html htm css lua gd godot tscn tres csv log lock dockerfile tf tfvars nix sample template example",ext(n))
}
fn secret_key(key: &str) -> bool {
    let mut camel = String::new();
    let mut prev = ' ';
    for ch in key.chars() {
        if prev.is_ascii_lowercase() || prev.is_ascii_digit() {
            if ch.is_ascii_uppercase() {
                camel.push(' ')
            }
        }
        camel.push(ch);
        prev = ch
    }
    let folded = fold(&camel);
    let tokens = folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>();
    let compact = tokens.join("");
    let k="password passwd pwd passphrase secret token authorization credential credentials apikey accesskey privatekey cookie jwt dsn bearer пароль секрет токен ключ";
    let compounds="apikey apitoken accesstoken refreshtoken clientsecret privatekey sshkey accesskeyid secretaccesskey authkey authtoken signingkey encryptionkey connectionstring databaseurl redisurl discordtoken bottoken webhooksecret";
    tokens.iter().any(|x| contains(k, x))
        || contains(compounds, &compact)
        || compounds
            .split_whitespace()
            .any(|x| x.len() >= 6 && compact.ends_with(x))
}
fn placeholder(value: &str) -> bool {
    let s = value.trim();
    let lower = fold(s);
    let n = lower.trim_matches(['<', '>', '"', '\'']);
    n.is_empty()||contains("none null false true undefined nil redacted example dummy test changeme change-me your-token secret password xxx xxxxx",n)||
 s.len()>=3&&s.chars().all(|c|matches!(c,'x'|'X'|'*'|'_'|'-'))||matcher().placeholder.is_match(n)||
 ["$","{{","<","process.env.","os.getenv(","os.environ","getenv(","ENV[","env."].iter().any(|x|s.starts_with(x))
}
pub fn categories(text: &str, config: bool) -> BTreeSet<&'static str> {
    let m = matcher();
    let mut found = m
        .patterns
        .matches(text)
        .into_iter()
        .map(|i| PATTERNS[i].0)
        .collect::<BTreeSet<_>>();
    if m.email.captures_iter(text).any(|c| {
        let span = c.get(0).unwrap();
        let before = text[..span.start()].chars().next_back();
        let after = text[span.end()..].chars().next();
        if before.is_some_and(|c| c.is_alphanumeric() || "_.%+-".contains(c))
            || after.is_some_and(|c| c.is_alphanumeric() || "_.-".contains(c))
        {
            return false;
        }
        let d = fold(c.get(2).unwrap().as_str());
        !contains(
            "example.com example.org example.net localhost users.noreply.github.com",
            d.trim_end_matches('.'),
        )
    }) {
        found.insert("EMAIL_ADDRESS");
    }
    if m.home.is_match(text) {
        found.insert("USER_HOME_PATH");
    } else if m.win.is_match(text) || m.posix.is_match(text) {
        found.insert("ABSOLUTE_LOCAL_PATH");
    }
    for c in m.assign.captures_iter(text) {
        if !secret_key(c.get(1).unwrap().as_str()) {
            continue;
        }
        let quoted = c.get(2).is_some() || c.get(3).is_some();
        let value = (2..=4)
            .find_map(|i| c.get(i))
            .map(|x| x.as_str())
            .unwrap_or("");
        if placeholder(value) {
            continue;
        }
        if quoted
            || config
            || value.len() >= 12
                && value.bytes().any(|b| b.is_ascii_digit())
                && value.bytes().any(|b| b.is_ascii_alphabetic())
        {
            found.insert("SECRET_LIKE_ASSIGNMENT");
        }
    }
    found
}
pub fn safe_component(component: &str) -> String {
    let m = matcher();
    let lower = fold(component);
    if m.email.is_match(component)
        || m.patterns.is_match(component)
        || m.home.is_match(component)
        || categories(component, true).contains("SECRET_LIKE_ASSIGNMENT")
        || m.entropy.is_match(component) && component.bytes().any(|b| b.is_ascii_digit())
        || [
            "github_pat_",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "glpat-",
            "xoxb-",
            "sk-",
        ]
        .iter()
        .any(|x| lower.contains(x))
    {
        return "<redacted-name>".into();
    }
    local::clean(component)
}
fn safe_path(parts: &[String]) -> String {
    let p = parts
        .iter()
        .map(|x| safe_component(x))
        .collect::<Vec<_>>()
        .join("/");
    if p.chars().count() > 2048 {
        let chars = p.chars().collect::<Vec<_>>();
        format!(
            "{}/<path clipped>/{}",
            chars[..1000].iter().collect::<String>(),
            chars[chars.len() - 1000..].iter().collect::<String>()
        )
    } else if p.is_empty() {
        ".".into()
    } else {
        p
    }
}
pub fn scan(
    root: &Path,
    o: Options,
    c: &AtomicBool,
    mut progress: impl FnMut(usize),
) -> Result<Report, String> {
    if !(1..=300000).contains(&o.max_entries)
        || !(1..=4 * 1024 * 1024).contains(&o.max_file)
        || !(1..=256 * 1024 * 1024).contains(&o.max_total)
        || !(1..=50000).contains(&o.max_findings)
    {
        return Err("Invalid scan bounds".into());
    }
    if root.to_string_lossy().starts_with("//") || root.to_string_lossy().starts_with("\\\\") {
        return Err("Choose local working tree, not network path".into());
    }
    fileguard::ordinary_tree(root)?;
    let root = std::path::absolute(root).map_err(|_| "Invalid folder")?;
    if root.parent().is_none()
        || root.ancestors().any(|p| {
            p.file_name().and_then(|x| x.to_str()).is_some_and(|x| {
                let n = fold(x);
                history(&n) || secret_dir(&n) || safe_component(x) == "<redacted-name>"
            })
        })
    {
        return Err("Choose working-tree folder outside history/sensitive directories".into());
    }
    if fs::symlink_metadata(&root).is_ok_and(|m| local::offline(&m)) {
        return Err("Offline folder outside scope".into());
    }
    let mut r = Report::new();
    let mut stack = vec![(root, Vec::<String>::new())];
    let mut budget = o.max_total;
    'dirs: while let Some((dir, parent)) = stack.pop() {
        if c.load(Ordering::Relaxed) {
            r.cancelled = true;
            break;
        }
        if fs::symlink_metadata(&dir)
            .map(|m| fileguard::linked(&m) || !m.is_dir() || local::offline(&m))
            .unwrap_or(true)
        {
            r.skipped_links += 1;
            r.finding(&parent, None, "LINK_EXCLUDED", o.max_findings);
            continue;
        }
        let list = match fs::read_dir(&dir) {
            Ok(x) => x,
            Err(_) => {
                r.skipped_unreadable += 1;
                continue;
            }
        };
        for e in list {
            if c.load(Ordering::Relaxed) {
                r.cancelled = true;
                break 'dirs;
            }
            if r.visited >= o.max_entries {
                r.truncated = true;
                break 'dirs;
            }
            r.visited += 1;
            if r.visited % 100 == 0 {
                progress(r.visited)
            }
            let e = match e {
                Ok(x) => x,
                Err(_) => {
                    r.skipped_unreadable += 1;
                    continue;
                }
            };
            let name = match e.file_name().into_string() {
                Ok(x) => x,
                Err(_) => {
                    r.skipped_unreadable += 1;
                    r.finding(&parent, None, "NON_UNICODE_NAME_EXCLUDED", o.max_findings);
                    continue;
                }
            };
            let lower = fold(&name);
            let mut parts = parent.clone();
            parts.push(name.clone());
            let m = match fs::symlink_metadata(e.path()) {
                Ok(m) => m,
                Err(_) => {
                    r.skipped_unreadable += 1;
                    continue;
                }
            };
            if fileguard::linked(&m) || local::offline(&m) {
                r.skipped_links += 1;
                r.finding(&parts, None, "LINK_EXCLUDED", o.max_findings);
                continue;
            }
            if safe_component(&name) == "<redacted-name>" {
                r.skipped_sensitive += 1;
                r.finding(&parts, None, "SENSITIVE_NAME_REDACTED", o.max_findings);
                continue;
            }
            if history(&lower) {
                r.skipped_history += 1;
                continue;
            }
            if m.is_dir() {
                if secret_dir(&lower) {
                    r.skipped_sensitive += 1;
                    r.finding(&parts, None, "SENSITIVE_DIRECTORY_NAME", o.max_findings)
                } else if dependency(&lower) {
                    r.skipped_dependencies += 1
                } else if parts.len() >= 64 {
                    r.skipped_unreadable += 1;
                    r.finding(&parts, None, "DEPTH_EXCLUDED", o.max_findings)
                } else {
                    stack.push((e.path(), parts))
                }
                continue;
            }
            if !m.is_file() {
                r.skipped_unsupported += 1;
                continue;
            }
            if sensitive_file(&lower) {
                r.skipped_sensitive += 1;
                r.finding(&parts, None, "SENSITIVE_FILENAME", o.max_findings);
                continue;
            }
            if !text_file(&lower) {
                r.skipped_unsupported += 1;
                continue;
            }
            if m.len() > o.max_file {
                r.skipped_large += 1;
                continue;
            }
            if m.len() > budget {
                r.truncated = true;
                break 'dirs;
            }
            let raw = local::read_bounded(&e.path(), &m, o.max_file, c, &mut budget);
            r.scanned_bytes = o.max_total - budget;
            let raw = match raw {
                Ok(x) => x,
                Err(_) => {
                    if c.load(Ordering::Relaxed) {
                        r.cancelled = true;
                        break 'dirs;
                    }
                    r.skipped_unreadable += 1;
                    continue;
                }
            };
            let text = match local::decode(&raw) {
                Some(s) => s,
                None => {
                    r.skipped_unsupported += 1;
                    continue;
                }
            };
            r.scanned_files += 1;
            let config = contains(
                "json jsonc toml yaml yml ini cfg conf properties tfvars",
                ext(&lower),
            ) || env_template(&lower);
            for (i, line) in local::lines(&text).enumerate() {
                if c.load(Ordering::Relaxed) {
                    r.cancelled = true;
                    break 'dirs;
                }
                for cat in categories(line, config) {
                    r.finding(&parts, Some(i + 1), cat, o.max_findings)
                }
            }
        }
    }
    r.findings.sort_by(|a, b| {
        a.file
            .to_lowercase()
            .cmp(&b.file.to_lowercase())
            .then(a.line.cmp(&b.line))
            .then(a.category.cmp(&b.category))
    });
    Ok(r)
}
pub fn save(path: &Path, r: &Report) -> Result<(), String> {
    local::save(r, path)
}
