//! Secrets / tokens. Highest stakes: bias toward over-detection.
//!
//! Two layers: high-precision known-prefix / structural credentials that are
//! always redacted, and a contextual check that fires only on the value of a
//! suspicious key. Private-key blocks span lines and are handled by the engine.

use std::cmp::Reverse;
use std::sync::LazyLock;

use regex::Regex;

use super::{Action, Candidate, Kind, Label};

/// Known-prefix / structurally-shaped credentials. All map to `<TOKEN_N>`.
struct Prefix {
    re: Regex,
    subtype: &'static str,
    /// Reject all-lowercase matches: kebab-case names share the shape.
    needs_upper: bool,
}

static PREFIX_TOKENS: LazyLock<Vec<Prefix>> = LazyLock::new(|| {
    let p = |pat: &str, subtype| Prefix {
        re: Regex::new(pat).unwrap(),
        subtype,
        needs_upper: false,
    };
    vec![
        p(
            r"(?-u:\b)(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})(?-u:\b)",
            "github",
        ),
        // OpenAI and Anthropic: `sk-…`, `sk-proj-…`, `sk-ant-api03-…`. The body
        // carries `-` and `_`, and may end in one, so there is no trailing `\b`.
        Prefix {
            needs_upper: true,
            ..p(r"(?-u:\b)sk-[A-Za-z0-9_\-]{20,}", "openai")
        },
        p(r"(?-u:\b)(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)", "aws"),
        p(r"(?-u:\b)AIza[A-Za-z0-9_\-]{35}(?-u:\b)", "google"),
        p(r"(?-u:\b)xox[baprs]-[A-Za-z0-9-]{10,}(?-u:\b)", "slack"),
        p(
            r"(?-u:\b)(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}(?-u:\b)",
            "stripe",
        ),
        p(r"(?-u:\b)glpat-[A-Za-z0-9_\-]{20,}(?-u:\b)", "gitlab"),
        p(r"(?-u:\b)npm_[A-Za-z0-9]{36}(?-u:\b)", "npm"),
        p(r"(?-u:\b)dckr_pat_[A-Za-z0-9_\-]{20,}", "docker"),
        p(
            r"(?-u:\b)SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?-u:\b)",
            "sendgrid",
        ),
        p(r"(?-u:\b)hf_[A-Za-z0-9]{30,}(?-u:\b)", "huggingface"),
        // A macaroon whose base64 always opens with `AgE`.
        p(r"(?-u:\b)pypi-AgE[A-Za-z0-9_\-]{50,}", "pypi"),
        p(r"(?-u:\b)do[opr]_v1_[a-f0-9]{64}(?-u:\b)", "digitalocean"),
        p(
            r"(?-u:\b)shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}(?-u:\b)",
            "shopify",
        ),
        p(r"(?-u:\b)key-[0-9a-z]{32}(?-u:\b)", "mailgun"),
        p(r"(?-u:\b)SK[0-9a-f]{32}(?-u:\b)", "twilio"),
    ]
});

/// Webhook URLs whose path is the credential: everything after the fixed
/// prefix (group 1), IDs included.
static WEBHOOKS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            Regex::new(
                r"(?-u:\b)hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9_/\-]+)",
            )
            .unwrap(),
            "slack_webhook",
        ),
        (
            Regex::new(r"(?-u:\b)discord(?:app)?\.com/api/webhooks/([0-9]+/[A-Za-z0-9_\-]+)")
                .unwrap(),
            "discord_webhook",
        ),
    ]
});

/// JWT: three base64url segments. → `<JWT_N>`.
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+(?-u:\b)").unwrap()
});

/// `Authorization:` header value (opaque token after an optional scheme word).
static AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?-u:\b)Authorization\s*:\s*(?:Bearer\s+|Basic\s+|Token\s+)?([A-Za-z0-9._\-+/=]+)",
    )
    .unwrap()
});

/// Credentials in a URL / connection string: redact only the password. The
/// user may be empty, as in `redis://:pass@host`. The password runs to the
/// last `@` of the authority, so an unencoded `@` in it can't leak its tail.
static URL_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[a-zA-Z][a-zA-Z0-9+.\-]*://([^:/@\s'"]*):([^/?#\s'"]+)@"#).unwrap()
});

/// Login names that name a role, not a person: kept, since they identify no one.
const ROLE_USERS: [&str; 11] = [
    "postgres",
    "root",
    "admin",
    "user",
    "guest",
    "anonymous",
    "default",
    "token",
    "oauth2",
    "x-access-token",
    "x-oauth-basic",
];

/// A credential's login as an identity → `<USER_N>`. Short names share the
/// bare-username floor: too generic (`sa`, `app`, `git`) to identify anyone.
/// An API key passed as the login (`curl -u KEY:`) is a token instead.
fn login(
    line: &str,
    (start, end): (usize, usize),
    subtype: &'static str,
    out: &mut Vec<Candidate>,
) {
    let name = &line[start..end];
    if token_login(line, (start, end), subtype, out) {
        return;
    }
    if name.len() < 4 || ROLE_USERS.iter().any(|r| name.eq_ignore_ascii_case(r)) {
        return;
    }
    out.push(Candidate {
        start,
        end,
        subtype: Some(subtype),
        action: Action::BareUser {
            user: name.to_string(),
        },
        rank: 0,
        greedy: false,
    });
}

/// Logins are short names; a long one that doesn't read as a name is a key.
const TOKEN_LOGIN_MIN_LEN: usize = 16;

/// Push a login that is a key (`<TOKEN_N>`), returning whether it was one.
fn token_login(
    line: &str,
    (start, end): (usize, usize),
    subtype: &'static str,
    out: &mut Vec<Candidate>,
) -> bool {
    let name = &line[start..end];
    if name.len() < TOKEN_LOGIN_MIN_LEN || is_identifier_shaped(name) {
        return false;
    }
    out.push(Candidate {
        start,
        end,
        subtype: Some(subtype),
        action: Action::Number {
            label: Label::Token,
            value: name.to_string(),
        },
        rank: 40,
        greedy: false,
    });
    true
}

/// A URL's userinfo with no password (`https://KEY@host`, a Sentry DSN). Only
/// a key-shaped one is redacted here; `alice@host` is left to the email rule.
static URL_USER_ONLY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[a-zA-Z][a-zA-Z0-9+.\-]*://([^:/@\s'"]+)@"#).unwrap());

/// A password in a credential's userinfo → `<PASSWORD_N>`.
fn userinfo_password(
    line: &str,
    (start, end): (usize, usize),
    subtype: &'static str,
    out: &mut Vec<Candidate>,
) {
    // A trailing `\` escapes the quote after it, as in `\"curl -u u:pw\"`.
    let end = start + line[start..end].trim_end_matches('\\').len();
    // `curl -u KEY:` sends an empty password.
    if start == end {
        return;
    }
    out.push(Candidate {
        start,
        end,
        subtype: Some(subtype),
        action: Action::Number {
            label: Label::Password,
            value: line[start..end].to_string(),
        },
        rank: 40,
        greedy: false,
    });
}

/// The scheme of a percent-encoded URL (`https%3A%2F%2F`), as in a
/// `redirect=` parameter. [`encoded_url_credential`] reads the authority.
static ENCODED_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?-u:\b)[a-z][a-z0-9+.\-]*%3a%2f%2f").unwrap());

/// Credentials in a percent-encoded URL, by the same rule as a plain one:
/// the authority ends at an encoded `/`, `?` or `#`, the password runs to its
/// last `%40`, and the user ends at the first `%3A`.
fn encoded_url_credential(line: &str, at: usize, out: &mut Vec<Candidate>) {
    let rest = &line[at..];
    let lower = rest.to_ascii_lowercase();
    let run = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '&' | '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = ["%2f", "%3f", "%23"]
        .iter()
        .filter_map(|t| lower[..run].find(t))
        .min()
        .unwrap_or(run);
    let Some(userinfo) = lower[..authority].rfind("%40") else {
        return;
    };
    let Some(colon) = lower[..userinfo].find("%3a") else {
        return;
    };
    if colon + 3 < userinfo {
        login(line, (at, at + colon), "url_credential", out);
        userinfo_password(line, (at + colon + 3, at + userinfo), "url_credential", out);
    }
}

/// `curl -u user:pass` / `--user user:pass`. Only after `curl`: elsewhere
/// `-u 1000:1000` is a uid:gid.
static CURL_USER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?-u:\b)curl(?-u:\b).*?\s(?:-u|--user)(?:\s+|=)['"]?([^\s:'"]+):([^\s'"]*)"#)
        .unwrap()
});

/// `docker login -p PASS`. Only after `docker login`: elsewhere `-p` is a
/// port, a path, a profile.
static DOCKER_LOGIN_P: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)docker\s+login(?-u:\b).*?\s-p(?:\s+|=)").unwrap());

/// A `.netrc` entry, and its `login` / `password` tokens.
static NETRC_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:machine\s+\S+|default)\s").unwrap());
static NETRC_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:\b)(login|password)\s+(\S+)").unwrap());

/// The words that make a key a credential key. Bare `key` is not one:
/// `sort_key`, `cache_key` are not secrets, and `auth` is spelled out so
/// `author` is not.
const CREDENTIAL_WORDS: &str = r"password|passwd|passphrase|pass|pwd|secret|token|credentials?|signature|sig|session(?:[_-]?id)?|(?:api|access|account|private|master|encryption|signing|secret)[_-]?key|secret[_-]?key[_-]?base|auth(?:orization|[_-]?key|[_-]?code)?";

/// A long CLI flag naming a credential, then its value after a space:
/// `--password X`, `--db-pass X`, `--api-key X`.
static CLI_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|\s)(--(?:[a-z0-9]+-)*)(password|passwd|passphrase|pass|token|secret|api-?key)\s+")
        .unwrap()
});

/// `<password>…</password>`; the closing tag is checked to match.
static XML_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)<(([a-z0-9_\-]*)({CREDENTIAL_WORDS}))>([^<]*)</([^>\s]*)>"
    ))
    .unwrap()
});

/// A suspicious key whose value should be checked (contextual scan).
/// The key may carry a prefix (`access_token`, `refreshToken`, `SECRET_KEY_BASE`)
/// and a closing quote (`"password"=>`, `"api_key":`), escaped or not
/// (`\"token\":`). A quoted key may be followed by a comma, as in a Rails SQL
/// bind `["token", "…"]`. The match ends where the value begins;
/// [`value_span`] reads the value.
static KEYED_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?-u:\b)(([a-z0-9_\-]*)({CREDENTIAL_WORDS}))(?-u:\b)(?:\\*["']\s*,|\\*["']?\s*(?:=>|[=:]|%3[ad]))\s*"#
    ))
    .unwrap()
});

/// Every `KEYED_VALUE` key contains one of these. The leading class in that
/// pattern defeats the regex crate's literal prefilter, so check these first.
/// A regex, not an ASCII scan, so case folding matches `KEYED_VALUE` exactly.
static KEYED_HINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)pass|pwd|secret|token|cred|sig|session|key|auth").unwrap());

/// `Cookie:` / `Set-Cookie:` header, or the same as a quoted key
/// (`"cookie":"…"`); its `name=value` pairs are split below.
static COOKIE_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?-u:\b)(?:set-)?cookie\\*["']?\s*:\s*"#).unwrap());

/// One `name=value` pair (or a bare flag like `HttpOnly`) at the start of the
/// text. A value holds only RFC 6265 cookie octets, optionally quoted, so it
/// ends at a quote, `,` or `\` as well as `;` or whitespace.
static COOKIE_PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^([^=;,\s"\\]+)(?:=(?:"([^";,\s\\]*)"|([^";,\s\\]*)))?"#).unwrap()
});

/// The `;` between pairs.
static COOKIE_SEPARATOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*;\s*").unwrap());

/// `Set-Cookie` attributes, which carry no secret.
const COOKIE_ATTRIBUTES: [&str; 5] = ["path", "domain", "expires", "max-age", "samesite"];

const KEYED_MIN_LEN: usize = 8;

/// A value that reads as a name rather than a credential: words joined in one
/// case (`my_secret_name`, `deploy_token_v2`, `GITHUB_TOKEN`, `REDACTED`),
/// letter-only camel humps (`TokenProvider`), a date or duration, or a path
/// or reference (`/run/secrets/db`, `$VAR`, `%VAR%`, `{{tmpl}}`). A word after
/// the first may end in a short number; a longer digit run (`sess_5f4e3d…`),
/// an all-digit PIN, or a URL (which can carry a session) is not a name. A
/// path's segments are words too, so base64 that opens with `/` is no path.
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    let word = r"(?:(?:[A-Z]?[a-z]+)+[0-9]{0,3}|[A-Z]+[0-9]{0,3}|[0-9]+)";
    let segment = format!(r"\.?{word}(?:[_.\-]{word})*");
    let path = format!(r"(?:\.\.?)?/(?:{segment}(?:/{segment})*/?)?");
    // A date has a four-digit year first or last; `1234-5678-9012-3456` is a key.
    let date = r"(?:[0-9]{4}[-.][0-9]{1,2}[-.][0-9]{1,2}|[0-9]{1,2}[-.][0-9]{1,2}[-.][0-9]{4})";
    let time = r"[0-9]{1,2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]+)?)?";
    let when = format!(r"(?:{date}(?:T{time})?|{time})(?:Z|[-+][0-9]{{2}}:?[0-9]{{2}})?");
    let names = concat!(
        r"\.?[a-z]+(?:[_.\-](?:[a-z]+[0-9]{0,3}|[0-9]{1,3}))*",
        r"|[A-Z]+(?:_(?:[A-Z]+[0-9]{0,3}|[0-9]{1,3}))*",
        r"|[a-z]*(?:[A-Z][a-z]{2,})+",
        r"|[0-9]+(?:\.[0-9]+)+",
        r"|[a-z0-9]+(?:/[a-z0-9_.\-]+)+",
        r"|\$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)|\$\{[A-Za-z_][^}]*\}",
        r"|%[A-Za-z_]+%|\{\{.*\}\}",
    );
    Regex::new(&format!("^(?:{names}|{when}|{path})$")).unwrap()
});

fn is_identifier_shaped(s: &str) -> bool {
    IDENTIFIER.is_match(s)
}

/// A value shaped like generated secret material rather than a word or name,
/// so it is safe to scrub wherever it appears.
pub fn looks_generated(s: &str) -> bool {
    !is_identifier_shaped(s) || is_random_letters(s)
}

/// One word in one case too long to be a name: identifiers that long have
/// several words (`user_profile_cache`), random letters have one.
const LETTER_RUN_MIN_LEN: usize = 16;

/// Letters that pass as a name but are generated: a long one-word run, or
/// Apple's app-specific password shape (`abcd-efgh-ijkl-mnop`).
fn is_random_letters(s: &str) -> bool {
    let one_case =
        s.bytes().all(|b| b.is_ascii_lowercase()) || s.bytes().all(|b| b.is_ascii_uppercase());
    (one_case && s.len() >= LETTER_RUN_MIN_LEN) || APP_PASSWORD.is_match(s)
}

static APP_PASSWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z]{4}(?:-[a-z]{4}){3}$").unwrap());

/// Cookie values are opaque session material, so there is no shape gate —
/// only the length floor, which keeps preferences like `locale=en` readable.
fn cookies(line: &str, out: &mut Vec<Candidate>) {
    let headers: Vec<_> = COOKIE_HEADER.find_iter(line).collect();
    for (i, m) in headers.iter().enumerate() {
        // A quoted value ends at its quote; a header at the next one.
        let quoted = line[m.end()..]
            .trim_start_matches('\\')
            .starts_with(['"', '\'']);
        let (mut at, end) = if quoted {
            value_span(line, m.end())
        } else {
            (
                m.end(),
                headers.get(i + 1).map_or(line.len(), |n| n.start()),
            )
        };
        // Pairs run on while `;` joins them.
        while let Some(pair) = COOKIE_PAIR.captures(&line[at..end]) {
            let name = &pair[1];
            if let Some(val) = pair.get(2).or(pair.get(3))
                && val.len() >= KEYED_MIN_LEN
                && !is_redaction_marker(val.as_str())
                && !COOKIE_ATTRIBUTES
                    .iter()
                    .any(|a| name.eq_ignore_ascii_case(a))
            {
                let start = at + val.start();
                out.push(Candidate {
                    start,
                    end: start + val.len(),
                    subtype: Some("cookie"),
                    action: Action::Number {
                        label: Label::Token,
                        value: val.as_str().to_string(),
                    },
                    rank: 30,
                    greedy: true,
                });
            }
            at += pair.get(0).unwrap().end();
            let Some(sep) = COOKIE_SEPARATOR.find(&line[at..end]) else {
                break;
            };
            at += sep.end();
        }
    }
}

/// [`scan`], plus `known`: copies of secrets already seen. Overlaps are left
/// for [`combine`].
pub fn detect(line: &str, known: Vec<Candidate>, out: &mut Vec<Candidate>) {
    out.extend(known);
    scan(line, out);
}

/// The one place overlapping secret candidates are combined, whichever
/// detector found them: each overlapping run becomes one span over their
/// union, so no member is left partly raw. See [`merge`].
pub fn combine(line: &str, candidates: &mut Vec<Candidate>) {
    let (mut secrets, rest): (Vec<_>, Vec<_>) = candidates
        .drain(..)
        .partition(|c| c.kind() == Some(Kind::Secret));
    *candidates = rest;
    secrets.sort_by_key(|c| (c.start, Reverse(c.end)));
    let mut runs: Vec<Vec<Candidate>> = Vec::new();
    let mut reach = 0;
    for c in secrets {
        match runs.last_mut() {
            Some(run) if c.start < reach => {
                reach = reach.max(c.end);
                run.push(c);
            }
            _ => {
                reach = c.end;
                runs.push(vec![c]);
            }
        }
    }
    for run in runs {
        // A value from the environment is held, so real, whatever it says.
        let held = run.iter().any(|c| c.subtype == Some("env"));
        let c = merge(line, run);
        let text = &line[c.start..c.end];
        // A placeholder, launder's own included, is already scrubbed.
        if held || !(is_marked_fake(text) || is_redaction_marker(text)) {
            candidates.push(c);
        }
    }
}

/// A secret its author marked as made up, for docs and tests: it holds
/// `fake`, `example` or `dummy` in one case (`FAKE`, `fake`, `Fake`).
/// Mixed case doesn't count, so a random token rarely carries one by chance;
/// none of the words is hex. A domain (`example.com`) is not a marker.
pub fn is_marked_fake(s: &str) -> bool {
    ["fake", "example", "dummy"].iter().any(|w| {
        let capital = format!("{}{}", w[..1].to_uppercase(), &w[1..]);
        [w.to_string(), w.to_uppercase(), capital]
            .iter()
            .any(|form| {
                s.match_indices(form.as_str())
                    .any(|(i, m)| s.as_bytes().get(i + m.len()) != Some(&b'.'))
            })
    })
}

/// One span for an overlapping run (sorted by start), labeled by its
/// highest-rank member (an env name only for its own exact value). Only a greedy value's run-on past every other member
/// may be dropped, and only when it reads as diagnostic text: a member whose
/// extent its detector knows is never cut, nor a value whose key comes after
/// the top member.
fn merge(line: &str, run: Vec<Candidate>) -> Candidate {
    let start = run[0].start;
    let mut end = run.iter().map(|c| c.end).max().unwrap_or(start);
    let top = best(run.iter()).expect("a run has a member");
    let keep = run
        .iter()
        .filter(|c| !c.greedy || c.start >= top.end)
        .map(|c| c.end)
        .fold(top.end, usize::max);
    if end > keep && is_diagnostic_tail(&line[keep..end]) {
        end = keep;
    }
    // Greedy unless members of known extent cover the whole span: a later
    // copy of it is then cut like the value it was read from.
    let exact = run.iter().filter(|c| !c.greedy);
    let covered = exact.clone().map(|c| c.start).min() == Some(start)
        && exact.map(|c| c.end).max() >= Some(end);
    // An env placeholder names one exact value; a span past it is some other
    // secret, so the best other member names it, or a numbered token.
    let mut merged = if top.subtype == Some("env") && (top.start, top.end) != (start, end) {
        best(run.iter().filter(|c| c.subtype != Some("env")))
            .cloned()
            .unwrap_or_else(|| Candidate {
                subtype: None,
                action: Action::Number {
                    label: Label::Token,
                    value: String::new(),
                },
                ..top.clone()
            })
    } else {
        top.clone()
    };
    merged.start = start;
    merged.end = end;
    merged.greedy = !covered;
    if let Action::Number { value, .. } = &mut merged.action {
        *value = line[start..end].to_string();
    }
    merged
}

/// The highest-rank candidate, the widest on a tie.
fn best<'a>(run: impl Iterator<Item = &'a Candidate>) -> Option<&'a Candidate> {
    run.reduce(|top, c| {
        if (c.rank, c.width()) > (top.rank, top.width()) {
            c
        } else {
            top
        }
    })
}

/// Text a greedy value ran on into past the secret it holds: a sentence end
/// (`.`), a line number (`:42`), a shell pipe/separator (`|grep`), the host
/// after a credential (`@db.example.com/path`), or an escaped line break
/// ending a string (`\n`). Anything else (`:hunter2`,
/// `.Zx9Q`, `%2B…`) may be secret material and stays merged.
fn is_diagnostic_tail(tail: &str) -> bool {
    let rest = tail.trim_start_matches(|c: char| {
        c.is_ascii_punctuation() && !matches!(c, '+' | '/' | '=' | '%' | '-' | '_')
    });
    let punct = &tail[..tail.len() - rest.len()];
    !punct.is_empty()
        && (rest.is_empty()
            || ESCAPED_BREAKS.is_match(tail)
            || rest.bytes().all(|b| b.is_ascii_digit())
            || punct.contains(['|', ';', '&', '>', '<', ')'])
            || (punct == "@" && HOST_TAIL.is_match(rest)))
}

static ESCAPED_BREAKS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:\\+[nr])+$").unwrap());

/// A host, with optional port and path, as after a URL's `user:pass@`.
static HOST_TAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::[0-9]+)?(?:[/?#]\S*)?$")
        .unwrap()
});

/// Push the secret candidates `line` holds, and its logins.
pub fn scan(line: &str, out: &mut Vec<Candidate>) {
    cookies(line, out);
    let mut read = 0;
    for prefix in PREFIX_TOKENS.iter() {
        for m in prefix.re.find_iter(line) {
            if prefix.needs_upper && !m.as_str().bytes().any(|b| b.is_ascii_uppercase()) {
                continue;
            }
            out.push(Candidate {
                start: m.start(),
                end: m.end(),
                subtype: Some(prefix.subtype),
                action: Action::Number {
                    label: Label::Token,
                    value: m.as_str().to_string(),
                },
                rank: 50,
                greedy: false,
            });
        }
    }
    if out.iter().any(|c| c.subtype == Some("aws")) {
        aws_secret_keys(line, out);
    }
    for (re, subtype) in WEBHOOKS.iter() {
        for caps in re.captures_iter(line) {
            let path = caps.get(1).unwrap();
            out.push(Candidate {
                start: path.start(),
                end: path.end(),
                subtype: Some(subtype),
                action: Action::Number {
                    label: Label::Token,
                    value: path.as_str().to_string(),
                },
                rank: 50,
                greedy: false,
            });
        }
    }

    for m in JWT.find_iter(line) {
        out.push(Candidate {
            start: m.start(),
            end: m.end(),
            subtype: Some("jwt"),
            action: Action::Number {
                label: Label::Jwt,
                value: m.as_str().to_string(),
            },
            rank: 60,
            greedy: false,
        });
    }

    for caps in AUTH_HEADER.captures_iter(line) {
        let tok = caps.get(1).unwrap();
        // A scheme alone (`Bearer <TOKEN>`, the value already a placeholder)
        // is no credential: the optional scheme let the match settle on it.
        if ["bearer", "basic", "token"]
            .iter()
            .any(|w| tok.as_str().eq_ignore_ascii_case(w))
        {
            continue;
        }
        out.push(Candidate {
            start: tok.start(),
            end: tok.end(),
            subtype: Some("authorization"),
            action: Action::Number {
                label: Label::Token,
                value: tok.as_str().to_string(),
            },
            rank: 30,
            greedy: false,
        });
    }

    // A login that names a credential (`x-access-token`) is not a key: its
    // value would run on past the `@` and take the host with it.
    let mut logins = Vec::new();
    for (re, subtype) in [
        (&*URL_CREDENTIAL, "url_credential"),
        (&*CURL_USER, "curl_user"),
    ] {
        for caps in re.captures_iter(line) {
            let span = |i| {
                caps.get(i)
                    .map(|m: regex::Match| (m.start(), m.end()))
                    .unwrap()
            };
            logins.push(span(1));
            login(line, span(1), subtype, out);
            userinfo_password(line, span(2), subtype, out);
        }
    }
    for caps in URL_USER_ONLY.captures_iter(line) {
        let user = caps.get(1).unwrap();
        token_login(line, (user.start(), user.end()), "url_credential", out);
    }
    for m in ENCODED_URL.find_iter(line) {
        encoded_url_credential(line, m.end(), out);
    }
    for m in DOCKER_LOGIN_P.find_iter(line) {
        let span = value_span(line, m.end());
        keyed(line, "password", "", "password", span, &mut read, out);
    }
    // GitHub Actions' `::add-mask::VALUE` declares its value a secret.
    for (at, _) in line.match_indices("::add-mask::") {
        let (start, end) = unquoted_span(line, at + "::add-mask::".len());
        if !is_placeholder_value(&line[start..end]) {
            out.push(Candidate {
                start,
                end,
                subtype: Some("add_mask"),
                action: Action::Number {
                    label: Label::Secret,
                    value: line[start..end].to_string(),
                },
                rank: 20,
                greedy: true,
            });
        }
    }

    if !KEYED_HINT.is_match(line) {
        return;
    }
    for caps in KEYED_VALUE.captures_iter(line) {
        let key = caps.get(1).unwrap();
        if logins.contains(&(key.start(), key.end())) {
            continue;
        }
        let span = value_span(line, caps.get(0).unwrap().end());
        keyed(line, &caps[1], &caps[2], &caps[3], span, &mut read, out);
    }
    for caps in CLI_FLAG.captures_iter(line) {
        let at = caps.get(0).unwrap().end();
        if !line[at..].starts_with('-') {
            let span = value_span(line, at);
            keyed(line, &caps[2], &caps[1], &caps[2], span, &mut read, out);
        }
    }
    for caps in XML_ELEMENT.captures_iter(line) {
        let val = caps.get(4).unwrap();
        if caps[1] == caps[5] {
            keyed(
                line,
                &caps[1],
                &caps[2],
                &caps[3],
                (val.start(), val.end()),
                &mut read,
                out,
            );
        }
    }
    if NETRC_LINE.is_match(line) {
        for caps in NETRC_TOKEN.captures_iter(line) {
            let val = caps.get(2).unwrap();
            if &caps[1] == "login" {
                login(line, (val.start(), val.end()), "netrc_login", out);
            } else {
                let span = value_span(line, val.start());
                keyed(line, "password", "", "password", span, &mut read, out);
            }
        }
    }
}

static BASE64_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9/+]+").unwrap());

/// An AWS secret access key needs no key name when its access key ID shares
/// the line (CSV exports, pasted pairs): any standalone 40-char base64 run.
/// All-hex runs are git SHAs.
fn aws_secret_keys(line: &str, out: &mut Vec<Candidate>) {
    for m in BASE64_RUN.find_iter(line) {
        let s = m.as_str();
        if s.len() != 40 || s.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        out.push(Candidate {
            start: m.start(),
            end: m.end(),
            subtype: Some("aws_secret"),
            action: Action::Number {
                label: Label::Secret,
                value: s.to_string(),
            },
            rank: 20,
            greedy: false,
        });
    }
}

/// Judge the value of a credential key at `start..end` and push it if it is
/// one. `prefix` and `word` split the key (`DB_` + `PASSWORD`). `read` is how
/// far the line has been read for string arguments.
fn keyed(
    line: &str,
    key: &str,
    prefix: &str,
    word: &str,
    (start, end): (usize, usize),
    read: &mut usize,
    out: &mut Vec<Candidate>,
) {
    let Some(gated) = shape_gated(prefix, word) else {
        return;
    };
    let text = &line[start..end];
    // A UUID or SHA here is a credential: many services issue them as tokens.
    if is_placeholder_value(text) || is_shell_cwd(key, text) {
        return;
    }
    let quoted = is_quoted(line, start);
    let literal = if quoted {
        is_prose(text) || is_pattern(text)
    } else {
        REGEXP_LITERAL.is_match(text) || HEREDOC.is_match(text)
    };
    if gated && (literal || TEMPLATE.is_match(text)) && words(text).all(is_code_word) {
        return;
    }
    // `Token::Punct`, `token::{A, B}`: the first colon was read as the key's
    // separator.
    let scoped = text
        .strip_prefix(':')
        .filter(|_| line[..start].ends_with(':'))
        .map(|p| p.trim_start_matches('{'));
    if !quoted
        && (gated || is_assigned_code(line, start, word, text))
        && (is_expression(scoped.unwrap_or(text)) || scoped.is_some_and(is_scoped_name))
    {
        // A call nested in one already read was read with it.
        if start >= *read {
            *read = literal_arguments(line, start, out);
        }
        return;
    }
    if gated
        && (text.chars().count() < KEYED_MIN_LEN
            || (is_identifier_shaped(text) && !is_random_letters(text)))
    {
        return;
    }
    // An ungated word names a password, which shares its placeholder with the
    // same password in a URL.
    let label = if gated {
        Label::Secret
    } else {
        Label::Password
    };
    out.push(Candidate {
        start,
        end,
        subtype: Some("keyed"),
        action: Action::Number {
            label,
            value: text.to_string(),
        },
        rank: 20,
        greedy: true,
    });
}

/// A regexp literal: `%r{…}`, or `/…/` holding a metacharacter base64 lacks,
/// with flags or a method call after it.
static REGEXP_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:%r[{(\[]|/[^/]*[\[\](){}\\^$*?|][^/]*/[a-z]*(?:\.[a-z_]+)*$)").unwrap()
});

/// A heredoc's opening: `<<~SQL`.
static HEREDOC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^<<[-~]?[A-Z][A-Z_]*$").unwrap());

/// A reference some other program fills in: `${{ secrets.X }}`, `#{user.id}`.
static TEMPLATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:\$\{\{[^{}"']*\}\}|#\{[^{}"']*\}|%\{[a-z_]+\})$"#).unwrap());

/// A regexp written as a string: it holds a group or class opener.
fn is_pattern(s: &str) -> bool {
    ["(?:", "(?<", "[[:", "[a-z", "[A-Z", "[0-9"]
        .iter()
        .any(|p| s.contains(p))
}

/// The fewest words in a sentence; a shorter one could be a passphrase.
const PROSE_MIN_WORDS: usize = 3;

/// The shortest recovery phrase; a longer text needs a short word to be prose.
const PHRASE_MIN_WORDS: usize = 12;

/// A sentence, as in a translation file. A recovery phrase, grouped key or
/// passphrase has words too, but not the small ones (`is`, `de`, `for`)
/// a sentence is built with; text in another script may lack them.
fn is_prose(s: &str) -> bool {
    let words = || {
        s.split_whitespace()
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()))
            .filter(|w| !w.is_empty())
    };
    let count = words().count();
    let plain = words().all(|w| {
        !(w.contains(|c: char| c.is_ascii_digit()) && w.contains(char::is_alphabetic))
            && !is_random_letters(w)
    });
    let width = |w: &str| w.chars().count();
    let first = words().next().map_or(0, width);
    let short = words().any(|w| {
        (width(w) <= 2 && w.chars().all(char::is_lowercase))
            || ["the", "for", "and", "your"]
                .iter()
                .any(|f| w.eq_ignore_ascii_case(f))
    });
    count >= PROSE_MIN_WORDS
        && plain
        && words().any(|w| width(w) != first)
        && (short || (!s.is_ascii() && count < PHRASE_MIN_WORDS))
}

/// A variable, or a path of names to one: `foo`, `@a.b`, `Foo::BAR`, `a&.b`.
static NAME_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^@{0,2}[A-Za-z_][A-Za-z0-9_]*[!?]?(?:(?:&?\.#?|\?\.|::|->)[A-Za-z_][A-Za-z0-9_]*[!?]?)*",
    )
    .unwrap()
});

/// Source code rather than a credential: a path of names (`Token::STRING`),
/// one that is called, indexed or generic (`foo(a`, `items[i]`, `Option<T>`),
/// a Ruby symbol (`:tSTRING_BEG`), or the start of an array or a reference to
/// these. A generated secret can hold brackets too (Django's `SECRET_KEY`), so
/// every word in the expression must read as a name or a number.
fn is_expression(s: &str) -> bool {
    let s = trim_outer_closers(s);
    if is_name_path(s) || SYMBOL.is_match(s) || TYPE_NAME.is_match(s) {
        return true;
    }
    let item = s.trim_start_matches(['[', '(', '&']);
    let Some(path) = NAME_PATH.find(item) else {
        return false;
    };
    let rest = &item[path.end()..];
    // A turbofish: `parse::<T>()`.
    let rest = rest
        .strip_prefix("::")
        .filter(|r| r.starts_with('<'))
        .unwrap_or(rest);
    if rest.is_empty() {
        return item.len() < s.len() && words(item).all(is_name);
    }
    rest.starts_with(['(', '[', '<'])
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_()[]<>.:&@!?+-*=".contains(c))
        && words(item).all(is_code_word)
        && brackets_nest(s)
        && !WORD_AND_NUMBER.is_match(item)
}

/// A password someone chose, rather than a call: `Winter(2024)`.
static WORD_AND_NUMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Za-z]*[(\[][0-9]+[^A-Za-z]*$").unwrap());

/// Drop what follows an expression that is an argument: `a)?`, `a):`.
fn trim_outer_closers(s: &str) -> &str {
    let count = |c| s.matches(c).count();
    let mut extra = [(')', '('), (']', '['), ('}', '{')]
        .map(|(close, open)| (close, count(close).saturating_sub(count(open))));
    s.trim_end_matches(|c| {
        matches!(c, '?' | ':' | '`')
            || extra.iter_mut().any(|(close, n)| {
                let trim = *close == c && *n > 0;
                *n -= usize::from(trim);
                trim
            })
    })
}

/// Names joined by `.` or `::`, and nothing else.
fn is_name_path(s: &str) -> bool {
    words(s).count() > 1 && is_scoped_name(s)
}

/// A name that a `::` before it shows to be code, or a path of them.
fn is_scoped_name(s: &str) -> bool {
    let s = trim_outer_closers(s);
    NAME_PATH.find(s).is_some_and(|m| m.end() == s.len()) && words(s).all(is_name)
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
}

/// A name by the value gate's rule, or one it is strict about in a value
/// alone: `_authkey`, `md5`, `SessionId`.
fn is_name(w: &str) -> bool {
    let w = w.trim_start_matches('_');
    let base = w.trim_end_matches(|c: char| c.is_ascii_digit());
    let digits = w.len() - base.len();
    // `Rain42` is how people write passwords.
    (digits == 0 || (digits <= 3 && base.bytes().all(|b| b.is_ascii_lowercase())))
        && (base.is_empty() || !looks_generated(base) || TYPE_NAME.is_match(base))
}

/// `:name`, and the `t` a Ruby parser's token types start with.
static SYMBOL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^:(?:[a-z]+|t?[A-Z]+)(?:_(?:[a-z]+|[A-Z]+))*$").unwrap());

static TYPE_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][a-z]{2,}(?:[A-Z][a-z]+)+$").unwrap());

/// Whether code is assigned to a key that is a password in config but often
/// not in source: `pwd = Dir.pwd`, `range_to_pass = f(x)`. Source puts spaces
/// around `=`, but so does some config, so the value must name a working
/// directory or be a call or index that isn't just a word and a number.
fn is_assigned_code(line: &str, start: usize, word: &str, text: &str) -> bool {
    static CALL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^@{0,2}[a-z_][^(\[]*[(\[](?:[)\]]|.*[A-Za-z])").unwrap());
    ["pwd", "pass"].iter().any(|w| word.eq_ignore_ascii_case(w))
        && line[..start].ends_with(" = ")
        && (text.ends_with(".pwd") || CALL.is_match(text))
}

/// Whether each closing bracket matches the last one opened; brackets may be
/// left open, since a value can stop partway through an expression.
fn brackets_nest(s: &str) -> bool {
    let mut open = Vec::new();
    s.chars().all(|c| match c {
        '(' | '[' => {
            open.push(c);
            true
        }
        ')' => open.pop() == Some('('),
        ']' => open.pop() == Some('['),
        _ => true,
    })
}

/// A number, or a name with at most one run of digits (`base64_decode`).
fn is_code_word(w: &str) -> bool {
    let digit_runs = w
        .split(|c: char| !c.is_ascii_digit())
        .filter(|r| !r.is_empty())
        .count();
    w.bytes().all(|b| b.is_ascii_digit())
        || (!w.starts_with(|c: char| c.is_ascii_digit())
            && digit_runs <= 1
            && w.split('_')
                .all(|part| part.len() < LETTER_RUN_MIN_LEN || CAMEL_NAME.is_match(part)))
}

/// Camel humps, which long random letters rarely form.
static CAMEL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z]*(?:[A-Z][a-z]+)+[0-9]{0,3}$").unwrap());

/// The characters of a generated token, so not a URL, a pattern or prose.
static TOKEN_ALPHABET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/=_.\-]+$").unwrap());

/// A header name: `X-Auth-Token`.
static HEADER_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][a-z]*(?:-[A-Z][a-z]*)+$").unwrap());

/// Push the string literals that hold a secret in the expression at `at`:
/// `decode("…")`. It runs to the end of the line, or to whitespace, `,` or `;`
/// outside its brackets. Returns where it stopped.
fn literal_arguments(line: &str, mut at: usize, out: &mut Vec<Candidate>) -> usize {
    let bytes = line.as_bytes();
    let mut depth = 0usize;
    while let Some(&b) = bytes.get(at) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' | b';' if depth == 0 => return at,
            _ if depth == 0 && b.is_ascii_whitespace() => return at,
            b'"' | b'\'' | b'\\' => {
                let escapes = bytes[at..].iter().take_while(|&&b| b == b'\\').count();
                let quote = at + escapes;
                at = quote + 1;
                if !matches!(bytes.get(quote), Some(b'"' | b'\'')) {
                    at = quote;
                    continue;
                }
                let Some(len) =
                    closing_quote(&line[at..], &line[quote - escapes..quote + 1], bytes[quote])
                else {
                    continue;
                };
                let text = &line[at..at + len];
                if len >= KEYED_MIN_LEN
                    && TOKEN_ALPHABET.is_match(text)
                    && !HEADER_NAME.is_match(text)
                    && looks_generated(text)
                {
                    out.push(Candidate {
                        start: at,
                        end: at + len,
                        subtype: Some("keyed"),
                        action: Action::Number {
                            label: Label::Secret,
                            value: text.to_string(),
                        },
                        rank: 20,
                        greedy: false,
                    });
                }
                at += len + escapes;
            }
            _ => {}
        }
        at += 1;
    }
    at
}

fn is_quoted(line: &str, start: usize) -> bool {
    line[..start].ends_with(['"', '\''])
}

/// How far past a value to look for the bracket that closes it.
const CLOSER_REACH: usize = 1024;

/// An unquoted value that is a piece of code, not a whole secret: a bracket it
/// opens closes later on the line (`foo(a` from `foo(a, b)`).
pub fn is_code_piece(line: &str, start: usize, end: usize) -> bool {
    let value = &line[start..end];
    if is_quoted(line, start) || !is_expression(value) {
        return false;
    }
    let mut depth = 0i32;
    let mut step = |b: u8| {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            _ => {}
        }
        depth
    };
    let open = value.bytes().fold(0, |_, b| step(b));
    open > 0 && line[end..].bytes().take(CLOSER_REACH).any(|b| step(b) == 0)
}

/// Whether a keyed value needs the shape gate, by the key's credential
/// word: a password is redacted whatever it looks like, but `token`, `secret`
/// and `key` also name non-secrets (`token_type=bearer`). `None`: not a key.
fn shape_gated(prefix: &str, word: &str) -> Option<bool> {
    let separated = prefix.is_empty()
        || prefix.ends_with(['_', '-'])
        || (prefix.ends_with(|c: char| c.is_ascii_lowercase())
            && word.starts_with(|c: char| c.is_ascii_uppercase()));
    match word.to_ascii_lowercase().as_str() {
        "password" | "passwd" | "passphrase" => Some(false),
        // A bare `pass` is as often a test tally (`pass: 12`); `bypass` is no key.
        "pass" if prefix.is_empty() => Some(true),
        "pass" => separated.then_some(false),
        // `OLDPWD` is the shell's, not a password.
        "pwd" => Some(!separated),
        _ => Some(true),
    }
}

/// A value that stands in for a secret rather than being one: empty, a
/// boolean or null, the nil UUID, a mask of `*`, or a redaction marker.
fn is_placeholder_value(s: &str) -> bool {
    s.is_empty()
        || ["true", "false", "null", "nil", "none"]
            .iter()
            .any(|w| s.eq_ignore_ascii_case(w))
        || s.bytes().all(|b| b == b'*')
        || s == "00000000-0000-0000-0000-000000000000"
        || is_redaction_marker(s)
}

/// The value that starts at `at`. A quoted value runs to the closing quote at
/// the same escape depth (`"…"`, `\"…\"`), spaces and commas included, or to
/// a line-break escape before it; an unclosed one is read as unquoted.
fn value_span(line: &str, at: usize) -> (usize, usize) {
    let rest = &line[at..];
    let escapes = rest.bytes().take_while(|&b| b == b'\\').count();
    if let Some(q @ (b'"' | b'\'')) = rest.as_bytes().get(escapes).copied() {
        let body = at + escapes + 1;
        // The quote closes the string the key sat in (`"Password: ",`).
        if matches!(
            line.as_bytes().get(body),
            None | Some(b',' | b'}' | b']' | b':')
        ) {
            return (at, at);
        }
        if let Some(len) = closing_quote(&line[body..], &rest[..=escapes], q) {
            let len = blanked_escape(&line[body..body + len]).unwrap_or(len);
            return (body + scheme_len(&line[body..body + len]), body + len);
        }
        return unquoted_span(line, body);
    }
    unquoted_span(line, at + scheme_len(rest))
}

/// Where the first escape [`super::detection_view`] blanked starts: a
/// backslash ending an odd run, then a space.
fn blanked_escape(value: &str) -> Option<usize> {
    let b = value.as_bytes();
    (1..b.len())
        .find(|&i| {
            b[i] == b' ' && b[..i].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 1
        })
        .map(|i| i - 1)
}

/// An auth scheme before the credential (`Bearer …`), which stays readable.
static AUTH_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:bearer|basic|token)\s+").unwrap());

fn scheme_len(value: &str) -> usize {
    AUTH_SCHEME.find(value).map_or(0, |m| m.end())
}

/// Offset of `close` (the opening quote with its escapes) in `body`. A bare
/// quote must not itself be escaped.
fn closing_quote(body: &str, close: &str, q: u8) -> Option<usize> {
    if close.len() > 1 {
        return body.find(close);
    }
    let bytes = body.as_bytes();
    (0..bytes.len()).find(|&i| bytes[i] == q && (i == 0 || bytes[i - 1] != b'\\'))
}

/// An unquoted value: up to whitespace, `,`, `;` or a quote, and before the
/// next query parameter (`&name=`).
fn unquoted_span(line: &str, at: usize) -> (usize, usize) {
    let rest = &line[at..];
    // A closer ends whatever the key sat in (`outToken:]_block…`); no value.
    if rest.starts_with([')', ']', '}', '>']) {
        return (at, at);
    }
    let len = rest
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
        .unwrap_or(rest.len());
    let text = &rest[..query_param_end(&rest[..len])];
    // A trailing `\` escapes the closing quote, as in `\"api_key\":\"…\"`.
    let text = trim_unbalanced_closers(text.trim_end_matches('\\'));
    (at, at + text.len())
}

/// Where a value ends at a following query parameter, `&name=`. A bare `&` is
/// part of the value.
fn query_param_end(s: &str) -> usize {
    QUERY_PARAM.find(s).map_or(s.len(), |m| m.start())
}

/// `&name=`, or URL-encoded as `%26name%3D`.
static QUERY_PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:&|%26)[a-z0-9_.\-]+(?:=|%3d)").unwrap());

/// Drop closing brackets that end the value but opened outside it, as in
/// `(--token=abc)`. A bracket inside the value stays, so no tail can leak.
fn trim_unbalanced_closers(mut s: &str) -> &str {
    while let Some(close) = s.chars().last() {
        let open = match close {
            ')' => '(',
            ']' => '[',
            '}' => '{',
            _ => break,
        };
        if s.matches(close).count() <= s.matches(open).count() {
            break;
        }
        s = &s[..s.len() - 1];
    }
    s
}

/// The shell's `PWD=/…` / `OLDPWD=~/…`: a working directory, left for the path
/// rules. ODBC's `Pwd=` is a password and rarely starts with a path.
fn is_shell_cwd(key: &str, value: &str) -> bool {
    ["pwd", "oldpwd"]
        .iter()
        .any(|k| key.eq_ignore_ascii_case(k))
        && (value.starts_with('/') || value.starts_with('~'))
}

/// A value already redacted upstream: Rails' `[FILTERED]`, Apple's `<private>`,
/// launder's `<SECRET_1>`.
fn is_redaction_marker(s: &str) -> bool {
    let inner = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .or_else(|| s.strip_prefix('<').and_then(|r| r.strip_suffix('>')));
    inner.is_some_and(|i| {
        !i.is_empty()
            && (i
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || i.bytes().all(|b| b.is_ascii_lowercase()))
    })
}

/// One rule for every armored private-key spelling — RSA, EC, DSA, OPENSSH,
/// PKCS#8's bare `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, and OpenPGP's
/// `PGP PRIVATE KEY BLOCK` (the trailing " BLOCK" is why a literal
/// `"PRIVATE KEY-----"` suffix match used to miss it) — instead of one literal
/// per key type. A substring check also keeps `CERTIFICATE` and `PUBLIC KEY`
/// armor (including `PGP PUBLIC KEY BLOCK`) out, since those aren't secrets.
fn label_is_private_key(label: &str) -> bool {
    label.contains("PRIVATE KEY")
}

/// Find the next `-----BEGIN`/`-----END` armor tag at or after `from`: its
/// label text and the byte position just past the tag's closing dashes.
fn find_tag<'a>(line: &'a str, tag: &str, from: usize) -> Option<(usize, &'a str, usize)> {
    let tag_start = from + line[from..].find(tag)?;
    let label_start = tag_start + tag.len();
    let label_end = label_start + line[label_start..].find("-----")?;
    Some((tag_start, &line[label_start..label_end], label_end + 5))
}

/// A PEM private key that starts on `line`: the byte span to redact, and
/// whether the block continues onto the following lines.
///
/// A key inlined in a string (`"-----BEGIN …-----\nMIIE…"`) ends at its END
/// marker, or at the closing quote when truncated; everything around it is
/// still scanned. `"-----BEGIN …-----\n" \` carries no key material after the
/// escape, so it is a multi-line block like a bare header.
pub fn private_key(line: &str) -> Option<(usize, usize, bool)> {
    let (start, label, header_end) = find_tag(line, "-----BEGIN", 0)?;
    if !label_is_private_key(label) {
        return None;
    }
    let rest = &line[header_end..];
    if let Some((_, end_label, end_at)) = find_tag(rest, "-----END", 0)
        && label_is_private_key(end_label)
    {
        return Some((start, header_end + end_at, false));
    }
    // A JSON line is whole: the key ends with its string.
    if super::is_json_line(line) {
        let b = rest.as_bytes();
        let end = (0..b.len())
            .find(|&i| {
                b[i] == b'"' && b[..i].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 0
            })
            .unwrap_or(b.len());
        return Some((start, header_end + end, false));
    }
    // A header alone in a string (`"-----BEGIN …-----"`) holds no key.
    if rest.trim_start_matches('\\').starts_with(['"', '\'']) {
        return Some((start, header_end, false));
    }
    let body = rest.trim_start_matches(['\\', 'r', 'n', ' ']);
    let escaped = rest.starts_with('\\') && body.len() < rest.len();
    if !escaped || !body.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/') {
        return Some((start, line.len(), true));
    }
    let end = rest.find(['"', '\'']).map_or(line.len(), |q| {
        header_end + rest[..q].trim_end_matches('\\').len()
    });
    Some((start, end, false))
}

/// If `line` closes an open PEM private-key block, the text following the
/// closing tag (e.g. a trailing literal `\n` that belongs to the next
/// logical line).
pub fn private_key_end(line: &str) -> Option<&str> {
    let (_, label, end) = find_tag(line, "-----END", 0)?;
    label_is_private_key(label).then(|| &line[end..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(start: usize, end: usize, action: Action, rank: u8, greedy: bool) -> Candidate {
        Candidate {
            start,
            end,
            subtype: None,
            action,
            rank,
            greedy,
        }
    }

    /// Any secret source can push a candidate and rely on `combine`: an exact
    /// match that only partly overlaps a keyed value takes the union, labeled
    /// by the higher rank, so neither leaves part of itself raw.
    #[test]
    fn partial_overlap_scrubs_the_union() {
        let line = "token=Aa1Bb2Cc3Dd4Bq7Zx9Lw,Cm4Kp2Rt";
        let keyed = Action::Number {
            label: Label::Secret,
            value: "Aa1Bb2Cc3Dd4Bq7Zx9Lw".into(),
        };
        let mut cands = vec![
            secret(6, 26, keyed, 20, true),
            secret(18, 35, Action::FixedSecret("<X_TOKEN>".into()), 254, false),
        ];
        combine(line, &mut cands);
        assert_eq!(cands.len(), 1);
        assert_eq!((cands[0].start, cands[0].end), (6, 35));
        assert!(matches!(&cands[0].action, Action::FixedSecret(p) if p == "<X_TOKEN>"));
    }
}
