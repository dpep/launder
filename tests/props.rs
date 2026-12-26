//! Seeded property tests: random compositions of the shapes that have broken
//! before, checked against an invariant rather than a gold output. A fixed
//! xorshift seed keeps every run identical.

use launder::config::Config;
use launder::detect::Kind;
use launder::engine::{Engine, Finding};

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }
}

/// Whether a secret finding covers `start..end` (bytes; the lines are ASCII,
/// so columns are bytes too).
fn scrubbed(findings: &[Finding], start: usize, end: usize) -> bool {
    findings.iter().any(|f| {
        let s = f.col - 1;
        f.kind == Kind::Secret && s <= start && end <= s + f.len
    })
}

fn overlaps_secret(findings: &[Finding], start: usize, end: usize) -> bool {
    findings.iter().any(|f| {
        let s = f.col - 1;
        f.kind == Kind::Secret && s < end && start < s + f.len
    })
}

/// Secrets in every key context and next to every kind of run-on: a secret
/// whose detector knows its extent is always scrubbed whole, a value under a
/// credential key is scrubbed, and a URL password never takes its host.
#[test]
fn overlapping_secrets_are_scrubbed_whole() {
    const HOST: &str = "@db.example.com/path";
    // (text, found by its shape alone)
    let secrets = [
        (
            concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"),
            true,
        ),
        (concat!("AKIA", "ZZZZYYYYXXXXWWWW"), true),
        (
            concat!(
                "eyJhbGciOiJIUzI1NiJ9",
                ".eyJzdWIiOiIxMjM0In0",
                ".abcDEFghiJKLmnoPQRstu"
            ),
            true,
        ),
        (concat!("sk-proj-", "Zq8vN2kLp4RxQm7TzY3wAbCd"), true),
        ("Zq8vN2kLp4RxQm7TzY3wAbQ", false),
    ];
    let keys = [
        "token=",
        "password=",
        "api_key: ",
        "\"secret\":\"",
        "Authorization: Bearer ",
        "--password ",
        "x-access-token:",
        "https://user:",
        "https://",
        "",
    ];
    let tails = [
        HOST,
        ":42",
        ".",
        " | grep x",
        "\"",
        "&next=1",
        ";",
        ".Zx9Q",
        ":hunter2",
        "\\n",
        "",
    ];

    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut failures = Vec::new();
    for _ in 0..10_000 {
        let mut line = String::new();
        // (secret span, must be scrubbed, host span that must survive)
        let mut checks = Vec::new();
        let mut quoted = false;
        for _ in 0..1 + rng.below(3) {
            let key = rng.pick(&keys);
            let (secret, shaped) = secrets[rng.below(secrets.len())];
            let tail = rng.pick(&tails);
            line.push_str(key);
            let start = line.len();
            line.push_str(secret);
            let end = line.len();
            line.push_str(tail);
            line.push(' ');
            let url = key.starts_with("https://");
            let keyed = !key.is_empty() && !url;
            let must = shaped || keyed || (url && tail == HOST);
            // An open quoted value may run over a later URL, host and all.
            let host = (key == "https://user:" && tail == HOST && !quoted)
                .then_some((end, end + HOST.len()));
            checks.push(((start, end), must, host));
            quoted |= key == "\"secret\":\"";
        }
        let findings = Engine::new(Config::default()).process_line(&line).findings;
        for ((start, end), must, host) in checks {
            if must && !scrubbed(&findings, start, end) {
                failures.push(format!("raw secret: {line:?}"));
            }
            if host.is_some_and(|(s, e)| overlaps_secret(&findings, s, e)) {
                failures.push(format!("host taken: {line:?}"));
            }
        }
    }
    failures.dedup();
    assert!(
        failures.is_empty(),
        "{} failure(s), first:\n{}",
        failures.len(),
        failures[..failures.len().min(5)].join("\n")
    );
}
