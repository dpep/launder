//! Per-line pipeline: detect → resolve → assign → emit.
//!
//! The engine owns the run-lifetime [`Registry`] and the small amount of
//! cross-line state (the PEM private-key block, secret values already seen,
//! so a later copy is scrubbed too). Identities discovered from a
//! home path are registered before standalone-username (bare) detection runs,
//! so `user=<name>` on the same line still maps.

use std::borrow::Cow;

use crate::config::Config;
use crate::detect::literal::{Boundary, Exact, Term};
use crate::detect::{self, Action, Candidate, Kind, resolve};
use crate::registry::Registry;

/// One detected, replaced region — the engine's resolved unit of work.
#[derive(Debug, Clone)]
pub struct Finding {
    pub kind: Kind,
    pub subtype: Option<&'static str>,
    pub line: usize,
    pub col: usize,
    pub len: usize,
    pub replacement: String,
    /// The raw matched text; `None` for a secret, so no output or `Debug`
    /// can show it. Read through [`crate::emit::revealable`].
    pub(crate) original: Option<String>,
    /// Byte span within the source line (internal; not serialized).
    byte_start: usize,
    byte_end: usize,
}

/// The outcome of laundering one input line.
pub struct LineResult {
    /// 1-based input line number, counted across all inputs.
    pub line: usize,
    /// The laundered line, or `None` when the line is fully suppressed
    /// (private-key body).
    pub output: Option<String>,
    pub findings: Vec<Finding>,
}

pub struct Engine {
    reg: Registry,
    cfg: Config,
    line_no: usize,
    /// An open PEM private-key block: the line it started on, and the body
    /// lines suppressed so far.
    open_key: Option<(usize, usize)>,
    /// Literal `$HOME` prefix and its owner, for collapsing non-standard homes.
    home: Option<(String, String)>,
    /// The machine's own hostnames.
    machine: Vec<Term>,
    watch: Vec<Term>,
    keep: Vec<Term>,
    /// Searchers for the registry's bare usernames, in the same order.
    bare: Vec<Term>,
    /// Secret values seen so far, each with the candidate that scrubs a copy.
    secrets: Exact<Candidate>,
    secret_count: usize,
}

/// The shortest secret value scrubbed again wherever it repeats; a shorter
/// one (`password=test`) is too likely to be prose.
const MIN_REPEAT_LEN: usize = 8;

impl Engine {
    pub fn new(cfg: Config) -> Self {
        let mut reg = Registry::new();
        // Signal, not pinning: enroll the tokens to watch for, but assign no
        // identity index up front — numbering follows first-seen order from
        // the log, so a remote machine's trace is unaffected by local names.
        for user in &cfg.watchlist.usernames {
            reg.enroll_bare(user);
        }
        let home = cfg.watchlist.home.as_ref().and_then(|h| {
            let owner = h.rsplit(['/', '\\']).next().filter(|s| !s.is_empty())?;
            Some((h.clone(), owner.to_string()))
        });
        let terms = |list: &[String], make: fn(&str) -> Option<Term>| {
            list.iter().filter_map(|t| make(t)).collect::<Vec<_>>()
        };
        Engine {
            machine: terms(&cfg.watchlist.hostnames, |t| Term::new(t, Boundary::Host)),
            watch: terms(&cfg.watch, Term::user),
            keep: terms(&cfg.keep, Term::user),
            bare: Vec::new(),
            secrets: Exact::default(),
            secret_count: 0,
            reg,
            cfg,
            line_no: 0,
            open_key: None,
            home,
        }
    }

    pub fn process_line(&mut self, line: &str) -> LineResult {
        self.line_no += 1;

        // PEM private-key blocks span lines; collapse the whole block to one
        // <PRIVATE_KEY> placeholder.
        if self.open_key.is_some() {
            return self.continue_private_key(line);
        }
        self.scan(line, 0)
    }

    /// Detect and replace over `line[skip..]`; findings and columns index the
    /// whole line, and the output is the laundered text from `skip` on.
    fn scan(&mut self, line: &str, skip: usize) -> LineResult {
        let known = self.secret_count;
        let result = self.scan_once(line, skip);
        // A secret first seen on this line may repeat later in it: now that
        // it is known, a second pass scrubs every copy.
        let scrubbed = |s: usize, e: usize| {
            result
                .findings
                .iter()
                .any(|f| f.byte_start <= s && e <= f.byte_end)
        };
        if self.secret_count > known
            && self
                .secrets
                .find(line)
                .iter()
                .any(|&(s, e, _)| !scrubbed(s, e))
        {
            return self.scan_once(line, skip);
        }
        result
    }

    fn scan_once(&mut self, line: &str, skip: usize) -> LineResult {
        // Phase A: every enabled detector except bare-username.
        // Detectors read the escape-blanked view; replacements index `line`.
        let mut view = detect::detection_view(line);
        if skip > 0 {
            view = Cow::Owned(" ".repeat(skip) + &view[skip..]);
        }
        let text = view.as_ref();
        // Literal terms match case-insensitively; folding keeps offsets.
        let lower = detect::literal::fold(text);
        let mut candidates = Vec::new();
        if let Some((start, end, continues)) = detect::secrets::private_key(text) {
            self.open_key = continues.then_some((self.line_no, 0));
            candidates.push(Candidate {
                start,
                end,
                subtype: Some("private_key"),
                action: Action::FixedSecret(Cow::Borrowed("<PRIVATE_KEY>")),
                rank: u8::MAX,
                greedy: false,
            });
        }
        // Path detection always runs: the identities it finds feed bare-username
        // matching even when paths themselves are left alone.
        let mut paths = Vec::new();
        detect::paths::detect(text, &mut paths);
        if let Some((prefix, owner)) = &self.home {
            detect::paths::detect_home_dir(text, prefix, owner, &mut paths);
        }
        if self.cfg.enabled(Kind::Path) {
            candidates.append(&mut paths);
        } else {
            self.learn_identities(paths);
        }
        // Secret detection always runs; it also finds logins (URL, curl,
        // .netrc), which are users.
        detect::secrets::detect(text, self.known_secrets(text), &mut candidates);
        if let Some(split) = detect::split_view(text) {
            detect::secrets::scan(&split, &mut candidates);
        }
        self.cfg.env.detect(text, &mut candidates);
        detect::secrets::combine(text, &mut candidates);
        // Diagnostic-ID preservation always runs (it only ever keeps text).
        detect::ids::detect(text, &mut candidates);
        if self.cfg.enabled(Kind::Email) {
            detect::net::email(text, &mut candidates);
        }
        if self.cfg.enabled(Kind::Ip) {
            detect::net::ip(text, self.cfg.keep_private_ips, &mut candidates);
        }
        if self.cfg.enabled(Kind::Host) {
            detect::net::host(text, &lower, &self.machine, &mut candidates);
        }
        if self.cfg.enabled(Kind::Mac) {
            detect::net::mac(text, &mut candidates);
        }

        detect::literal::watch(&self.watch, &lower, &mut candidates);

        // --only / --except judge each span by what it scrubs, whichever
        // detector found it; a --watch term was named outright, so it stays.
        let kept = self.kept_spans(&lower);
        candidates.retain(|c| {
            let wanted = c.subtype == Some("watch") || c.kind().is_none_or(|k| self.cfg.enabled(k));
            wanted && !is_kept(c, &kept)
        });
        let escapes = detect::json_escapes(line);
        candidates.retain_mut(|c| detect::fit_to_escapes(c, &escapes, text));
        let resolved = resolve(candidates);
        let covered: Vec<(usize, usize)> = resolved.iter().map(|c| (c.start, c.end)).collect();

        // Assign placeholders in first-seen (left-to-right) order. Home spans
        // register identities here, before bare-username detection.
        let mut findings: Vec<Finding> = resolved
            .iter()
            .filter_map(|c| self.assign(line, c))
            .collect();

        // Phase B: standalone usernames, over regions nothing else claimed.
        if self.cfg.enabled(Kind::User) {
            let mut bare = self.detect_bare_users(&lower, &covered);
            bare.retain_mut(|c| !is_kept(c, &kept) && detect::fit_to_escapes(c, &escapes, text));
            for c in resolve(bare) {
                findings.extend(self.assign(line, &c));
            }
        }

        findings.sort_by_key(|f| f.byte_start);
        set_columns(line, &mut findings);
        let mut output = render(line, &findings);
        LineResult {
            line: self.line_no,
            output: Some(output.split_off(skip)),
            findings,
        }
    }

    /// Mark the end of all input. An open private-key block is closed here,
    /// returning how many body lines it suppressed so the caller can warn. It
    /// spans files: a key split across two inputs must not leak its second half.
    pub fn finish(&mut self) -> Option<usize> {
        self.open_key.take().map(|(_, n)| n)
    }

    /// The line an open private-key block started on.
    pub fn private_key_start(&self) -> Option<usize> {
        self.open_key.map(|(start, _)| start)
    }

    /// Turn a resolved candidate into a finding with its concrete replacement.
    /// A kept ID yields no finding: its text passes through as is.
    fn assign(&mut self, line: &str, c: &Candidate) -> Option<Finding> {
        let kind = c.kind()?;
        let original = line[c.start..c.end].to_string();
        let replacement = match &c.action {
            Action::Number { label, value } => self.reg.placeholder(*label, value),
            Action::Home {
                user,
                bare_eligible,
            } => self.reg.home_prefix(user, *bare_eligible),
            Action::Tmpdir => "<TMPDIR>".to_string(),
            Action::PathUser { user } => self.reg.proven_user(user),
            // A login (often also a service or table name) scrubs only at its
            // own site; a bare match is of an already-enrolled name.
            Action::BareUser { user } => self.reg.user_placeholder(user),
            Action::FixedSecret(text) => text.to_string(),
            Action::Keep => return None,
        };
        // Spreading a piece of code would hide a method's name everywhere.
        let code =
            c.subtype == Some("keyed") && detect::secrets::is_code_piece(line, c.start, c.end);
        if kind.is_secret() && !code {
            self.enroll_secret(&original, c);
        }
        Some(Finding {
            kind,
            subtype: c.subtype,
            line: self.line_no,
            col: 0, // set by `set_columns`
            len: original.chars().count(),
            replacement,
            original: (!kind.is_secret()).then_some(original),
            byte_start: c.start,
            byte_end: c.end,
        })
    }

    /// Remember a secret's value so later copies of it are scrubbed too.
    fn enroll_secret(&mut self, value: &str, c: &Candidate) {
        // A word-shaped value (`password=disabled`) is scrubbed at its key
        // only; spreading it would mangle every later use of the word.
        if value.len() < MIN_REPEAT_LEN
            || !matches!(c.action, Action::Number { .. })
            || !detect::secrets::looks_generated(value)
        {
            return;
        }
        if self.secrets.insert(value, c.clone()) {
            self.secret_count += 1;
        }
    }

    /// Candidates for every copy of an already-seen secret in `text`.
    fn known_secrets(&self, text: &str) -> Vec<Candidate> {
        self.secrets
            .find(text)
            .into_iter()
            .map(|(start, end, c)| Candidate {
                start,
                end,
                rank: 0,
                ..c.clone()
            })
            .collect()
    }

    /// Register the identities path candidates reveal without replacing them,
    /// in first-seen order.
    fn learn_identities(&mut self, mut paths: Vec<Candidate>) {
        paths.sort_by_key(|c| c.start);
        for c in paths {
            match c.action {
                Action::Home {
                    user,
                    bare_eligible,
                } => {
                    self.reg.home_prefix(&user, bare_eligible);
                }
                Action::PathUser { user } => {
                    self.reg.proven_user(&user);
                }
                _ => {}
            }
        }
    }

    /// Find standalone occurrences of registered usernames outside `covered`
    /// (resolved spans, sorted by start).
    fn detect_bare_users(&mut self, lower: &str, covered: &[(usize, usize)]) -> Vec<Candidate> {
        // The registry only appends, so build searchers for the new names.
        let users = self.reg.bare_users();
        for user in &users[self.bare.len()..] {
            self.bare
                .push(Term::new(user, Boundary::Word).expect("enrolled names are non-empty"));
        }
        let mut out = Vec::new();
        for (user, term) in users.iter().zip(&self.bare) {
            for (start, end) in term.spans(lower.as_bytes()) {
                // `covered` is sorted and disjoint: only the last span starting
                // before `end` can overlap.
                let i = covered.partition_point(|&(s, _)| s < end);
                if i > 0 && covered[i - 1].1 > start {
                    continue;
                }
                out.push(Candidate {
                    start,
                    end,
                    subtype: None,
                    action: Action::BareUser { user: user.clone() },
                    rank: 0,
                    greedy: false,
                });
            }
        }
        out
    }

    /// Spans of `--keep` terms, which nothing but a secret may replace. Only
    /// the term itself: a domain's span would otherwise grow over subdomains.
    fn kept_spans(&self, lower: &str) -> Vec<(usize, usize)> {
        self.keep
            .iter()
            .flat_map(|t| {
                let width = t.width();
                t.spans(lower.as_bytes())
                    .into_iter()
                    .map(move |(_, e)| (e - width, e))
            })
            .collect()
    }

    fn continue_private_key(&mut self, line: &str) -> LineResult {
        if let Some(after) = detect::secrets::private_key_end(line) {
            self.open_key = None;
            if !after.trim().is_empty() {
                // The text after the END marker is ordinary log text.
                return self.scan(line, line.len() - after.len());
            }
            return LineResult {
                line: self.line_no,
                output: None,
                findings: vec![],
            };
        }
        // Body line: suppress entirely.
        if let Some((_, n)) = &mut self.open_key {
            *n += 1;
        }
        LineResult {
            line: self.line_no,
            output: None,
            findings: vec![],
        }
    }
}

/// Fill each finding's 1-based char column in one pass over the line, so a
/// line with many findings stays linear. Findings must be sorted by start.
fn set_columns(line: &str, findings: &mut [Finding]) {
    let (mut byte, mut col) = (0, 1);
    for f in findings {
        col += line[byte..f.byte_start].chars().count();
        byte = f.byte_start;
        f.col = col;
    }
}

/// Rebuild a line, substituting each finding's byte span with its replacement.
/// Findings arrive sorted by `byte_start` and are non-overlapping.
fn render(line: &str, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return line.to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut prev = 0;
    for f in findings {
        out.push_str(&line[prev..f.byte_start]);
        out.push_str(&f.replacement);
        prev = f.byte_end;
    }
    out.push_str(&line[prev..]);
    out
}

/// A scrub that lies within a `--keep` span. A secret is never kept, and a
/// wider match that merely contains the term (an email at a kept domain) is
/// still scrubbed.
fn is_kept(c: &Candidate, kept: &[(usize, usize)]) -> bool {
    c.kind().is_some_and(|k| !k.is_secret())
        && kept.iter().any(|&(s, e)| s <= c.start && c.end <= e)
}
