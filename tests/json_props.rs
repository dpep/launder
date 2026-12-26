//! Seeded property tests: random compositions of the shapes that have broken
//! before, checked against an invariant rather than a gold output. A fixed
//! xorshift seed keeps every run identical.

use launder::config::Config;
use launder::engine::Engine;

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

/// Text fragments whose neighbours have broken JSON before: escapes, keys at
/// the end of a string, headers, quotes, and everything launder scrubs.
const FRAGMENTS: &[&str] = &[
    "a",
    "Z",
    "0",
    " ",
    "\t",
    "\n",
    "\r",
    "\x1b[31m",
    "\u{e9}",
    "\u{1F980}",
    ":",
    "=",
    "/",
    "\\",
    "\"",
    "'",
    ",",
    ";",
    "&",
    "@",
    "|",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    "<",
    ">",
    "%40",
    "token",
    "password",
    "password:",
    "Password: ",
    "secret=",
    "api_key=",
    "--password ",
    "Authorization: Bearer ",
    "Cookie: ",
    "Set-Cookie: ",
    "sid=",
    "; ",
    "https://",
    "user:",
    "curl -u ",
    "::add-mask::",
    "<password>",
    "</password>",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----END RSA PRIVATE KEY-----",
    "/Users/dpep/",
    "/home/alice/x.rb",
    "C:\\Users\\alice\\",
    "ops@dpep.io",
    "8.8.8.8",
    "10.0.0.1",
    "aa:bb:cc:dd:ee:ff",
    "api.example.com",
    concat!("ghp_", "abcdefghijklmnopqrstuvwxyz0123456789"),
    concat!("AKIA", "ZZZZYYYYXXXXWWWW"),
    concat!("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxIn0", ".c2lnbmF0dXJl"),
    "Zq8vN2kLp4RxQm7T",
];

/// A JSON line in is a JSON line out, whatever its strings hold.
#[test]
fn json_stays_json() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let mut failures = Vec::new();
    for _ in 0..10_000 {
        let mut fields = serde_json::Map::new();
        for key in ["k", "out", "password"].iter().take(1 + rng.below(3)) {
            let s: String = (0..1 + rng.below(10))
                .map(|_| rng.pick(FRAGMENTS))
                .collect();
            fields.insert(key.to_string(), s.into());
        }
        let line = serde_json::Value::Object(fields).to_string();
        let mut engine = Engine::new(Config::default());
        let Some(out) = engine.process_line(&line).output else {
            continue;
        };
        if serde_json::from_str::<serde_json::Value>(&out).is_err() {
            failures.push(format!("{line}\n  → {out}"));
        }
    }
    failures.sort_by_key(String::len);
    failures.dedup();
    assert!(
        failures.is_empty(),
        "{} broke JSON, shortest:\n{}",
        failures.len(),
        failures[..failures.len().min(5)].join("\n")
    );
}
