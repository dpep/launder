//! Credentials from the environment (`--env`): the exact value of each
//! variable whose name marks it as a credential, scrubbed as `<NAME>` wherever
//! it appears. Shape can't tell a bare 40-hex token from a commit SHA; knowing
//! the value can.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use memchr::memmem::Finder;

use super::{Action, Candidate, Kind};
use crate::detect::secrets::looks_generated;

/// A name containing one of these, in any case, holds a credential.
const NAME_WORDS: [&str; 12] = [
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIAL",
    "APIKEY",
    "API_KEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "AUTHKEY",
    "AUTH_KEY",
];

/// Shorter values (`TOKENIZERS_PARALLELISM=false`, a PIN) are too likely to
/// occur by chance.
const MIN_LEN: usize = 16;

/// Above every other secret detector's rank, so a token found by shape too is
/// named for its variable.
const RANK: u8 = u8::MAX - 1;

/// The credentials to scrub, each value with its variable's name. Debug shows
/// the names only.
#[derive(Clone, Default)]
pub struct EnvSecrets {
    entries: Vec<Entry>,
}

#[derive(Clone)]
struct Entry {
    name: String,
    finder: Finder<'static>,
}

impl EnvSecrets {
    /// The credentials in this process's environment. A variable that isn't
    /// valid UTF-8 is skipped: input lines are read as UTF-8, so it can't match.
    pub fn from_env() -> Self {
        Self::from_vars(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))),
        )
    }

    /// The credentials among `(name, value)` pairs. A value held by several
    /// variables is named for the first in name order, so output doesn't
    /// depend on the environment's order.
    pub fn from_vars(vars: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut vars: Vec<(String, String)> = vars
            .into_iter()
            .filter(|(name, value)| is_credential_name(name) && is_secret_value(value))
            .collect();
        vars.sort();
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for (name, value) in vars {
            let encoded = percent_encode(&value);
            for form in [value, encoded] {
                if seen.insert(form.clone()) {
                    entries.push(Entry {
                        name: name.clone(),
                        finder: Finder::new(form.as_bytes()).into_owned(),
                    });
                }
            }
        }
        EnvSecrets { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every occurrence of a value in `text`, anywhere: a credential inside a
    /// longer run of characters is still the credential.
    pub fn detect(&self, text: &str, out: &mut Vec<Candidate>) {
        for entry in &self.entries {
            let len = entry.finder.needle().len();
            for start in entry.finder.find_iter(text.as_bytes()) {
                out.push(Candidate {
                    start,
                    end: start + len,
                    subtype: Some("env"),
                    action: Action::FixedSecret(Cow::Owned(format!("<{}>", entry.name))),
                    rank: RANK,
                });
            }
        }
    }
}

impl fmt::Debug for EnvSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.entries.iter().map(|e| &e.name))
            .finish()
    }
}

/// Drop each env match that lies inside a wider secret span: that span
/// scrubs the whole credential, and the env match would win on rank and leave
/// the rest of it raw.
pub fn yield_to_wider(candidates: &mut Vec<Candidate>) {
    let wider: Vec<(usize, usize)> = candidates
        .iter()
        .filter(|c| c.subtype != Some("env") && c.kind() == Some(Kind::Secret))
        .map(|c| (c.start, c.end))
        .collect();
    candidates.retain(|c| {
        c.subtype != Some("env")
            || !wider
                .iter()
                .any(|&(s, e)| s <= c.start && c.end <= e && e - s > c.width())
    });
}

fn is_credential_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    NAME_WORDS.iter().any(|w| upper.contains(w))
}

/// Long, one token, and generated-looking: not a path, URL, word, or flag
/// that a credential-sounding name happens to hold.
fn is_secret_value(value: &str) -> bool {
    value.len() >= MIN_LEN
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        && !value.starts_with(['/', '~', '.'])
        && !value.contains("://")
        && looks_generated(value)
}

/// `value` as it appears in a URL or form body: every byte outside RFC 3986's
/// unreserved set as `%XX`.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> EnvSecrets {
        EnvSecrets::from_vars(pairs.iter().map(|&(k, v)| (k.to_string(), v.to_string())))
    }

    fn names(env: &EnvSecrets) -> Vec<&str> {
        env.entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn picks_credential_names_with_secret_values() {
        let env = vars(&[
            ("GITHUB_TOKEN", "0123456789abcdef0123456789abcdef01234567"),
            ("AMP_API_KEY", "Zq8vN2kLp4RxQm7TzY3w"),
            ("ngrok_authtoken", "2abcDEF345ghiJKL678mno"),
            // Not a credential name.
            ("GIT_COMMIT", "0123456789abcdef0123456789abcdef7654321a"),
            // Credential names, but the value is no secret.
            (
                "SSH_AUTH_SOCK",
                "/private/tmp/com.apple.launchd.abc/Listeners",
            ),
            ("TOKENIZERS_PARALLELISM", "false"),
            ("GITHUB_TOKEN_URL", "https://api.github.com/token"),
            ("SECRET_HINT", "use the deploy secret"),
            ("PASSWORD_POLICY", "minimum_length_and_symbols"),
        ]);
        assert_eq!(
            names(&env),
            ["AMP_API_KEY", "GITHUB_TOKEN", "ngrok_authtoken"]
        );
    }

    #[test]
    fn shared_value_takes_the_first_name() {
        let token = "0123456789abcdef0123456789abcdef01234567";
        let env = vars(&[
            ("HOMEBREW_GITHUB_API_TOKEN", token),
            ("GITHUB_TOKEN", token),
        ]);
        assert_eq!(names(&env), ["GITHUB_TOKEN"]);
    }

    #[test]
    fn adds_the_url_encoded_form_when_it_differs() {
        let env = vars(&[("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCY")]);
        assert_eq!(names(&env), ["AWS_SECRET_ACCESS_KEY"; 2]);
        let mut out = Vec::new();
        env.detect("sig=wJalrXUtnFEMI%2FK7MDENG%2BbPxRfiCY&x=1", &mut out);
        assert_eq!((out.len(), out[0].start, out[0].end), (1, 4, 38));
    }

    #[test]
    fn debug_shows_names_not_values() {
        let env = vars(&[("GITHUB_TOKEN", "0123456789abcdef0123456789abcdef01234567")]);
        let shown = format!("{env:?}");
        assert_eq!(shown, r#"["GITHUB_TOKEN"]"#);
    }
}
