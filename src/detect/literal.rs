//! Literal-term matching: usernames and hostnames from the watchlist, and the
//! user's `--watch` / `--keep` terms. Case-insensitive (see [`fold`]),
//! boundary-checked, one prebuilt searcher per term.

use std::collections::{BTreeMap, HashMap};

use memchr::memmem::Finder;

use super::{Action, Candidate, Label};

/// Exact, case-sensitive strings matched as whole words ([`Boundary::Word`]).
/// Keys are bucketed by their first [`PREFIX`] bytes behind a bitmap, so a
/// start that begins no key costs one bit test, and one that does compares
/// only the keys sharing its prefix: cost per line stays linear however
/// many keys the input enrolls.
#[derive(Debug)]
pub struct Exact<T> {
    /// Keys of [`PREFIX`] bytes or more, by prefix, each bucket by length.
    long: HashMap<u64, Vec<(String, T)>>,
    /// Keys shorter than [`PREFIX`], by length.
    short: BTreeMap<usize, HashMap<String, T>>,
    /// A bit per hashed prefix in `long`.
    seen: Box<[u64]>,
}

const PREFIX: usize = 8;
const SEEN_BITS: u32 = 16;

fn prefix(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..PREFIX].try_into().unwrap())
}

fn slot(prefix: u64) -> usize {
    (prefix.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - SEEN_BITS)) as usize
}

impl<T> Default for Exact<T> {
    fn default() -> Self {
        Exact {
            long: HashMap::new(),
            short: BTreeMap::new(),
            seen: vec![0; 1 << (SEEN_BITS - 6)].into_boxed_slice(),
        }
    }
}

impl<T> Exact<T> {
    /// Add `s` unless already present; true if added.
    pub fn insert(&mut self, s: &str, value: T) -> bool {
        if s.len() < PREFIX {
            let set = self.short.entry(s.len()).or_default();
            if set.contains_key(s) {
                return false;
            }
            set.insert(s.to_string(), value);
            return true;
        }
        let p = prefix(s.as_bytes());
        let bucket = self.long.entry(p).or_default();
        if bucket.iter().any(|(k, _)| k == s) {
            return false;
        }
        let at = bucket.partition_point(|(k, _)| k.len() <= s.len());
        bucket.insert(at, (s.to_string(), value));
        let i = slot(p);
        self.seen[i >> 6] |= 1 << (i & 63);
        true
    }

    /// Every bounded occurrence in `text`, with its value, by start.
    pub fn find<'a>(&'a self, text: &str) -> Vec<(usize, usize, &'a T)> {
        let b = text.as_bytes();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let bounded_end =
            |end: usize| !b.get(end).copied().is_some_and(word) && text.is_char_boundary(end);
        let mut out = Vec::new();
        if self.long.is_empty() && self.short.is_empty() {
            return out;
        }
        for start in 0..b.len() {
            if (start > 0 && word(b[start - 1])) || !text.is_char_boundary(start) {
                continue;
            }
            for (&len, set) in &self.short {
                let end = start + len;
                if end > b.len() {
                    break;
                }
                if !bounded_end(end) {
                    continue;
                }
                if let Some(value) = set.get(&text[start..end]) {
                    out.push((start, end, value));
                }
            }
            if start + PREFIX > b.len() {
                continue;
            }
            let p = prefix(&b[start..]);
            let i = slot(p);
            if self.seen[i >> 6] & (1 << (i & 63)) == 0 {
                continue;
            }
            let Some(bucket) = self.long.get(&p) else {
                continue;
            };
            for (key, value) in bucket {
                let end = start + key.len();
                if end > b.len() {
                    break;
                }
                if bounded_end(end) && &b[start..end] == key.as_bytes() {
                    out.push((start, end, value));
                }
            }
        }
        out
    }
}

/// `--watch` terms: a domain → `<HOST_N>` (each distinct host its own number),
/// any other term → `<TERM_N>`.
pub fn watch(watch: &[Term], lower: &str, out: &mut Vec<Candidate>) {
    for term in watch {
        let label = if term.is_domain() {
            Label::Host
        } else {
            Label::Term
        };
        for (start, end) in term.spans(lower.as_bytes()) {
            out.push(Candidate {
                start,
                end,
                subtype: Some("watch"),
                action: Action::Number {
                    label,
                    value: lower[start..end].to_string(),
                },
                rank: 0,
                greedy: false,
            });
        }
    }
}

/// Lowercase `s` without moving a byte: a char whose lowercase is a single
/// char of the same UTF-8 length folds (`Ë` → `ë`), any other is left as is
/// (`İ`, whose lowercase is longer), so spans in the result index `s`.
pub fn fold(s: &str) -> String {
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }
    s.chars()
        .map(|c| {
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(l), None) if l.len_utf8() == c.len_utf8() => l,
                _ => c,
            }
        })
        .collect()
}

/// What may sit on either side of a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    /// Not a word character (alphanumeric or `_`): usernames, plain terms.
    Word,
    /// Not alphanumeric, `-`, or `.`: a machine hostname.
    Host,
    /// A domain and any subdomain of it; the span grows left over the
    /// subdomain labels (`web-03.prod.acme.com` for `acme.com`).
    Domain,
}

#[derive(Debug, Clone)]
pub struct Term {
    finder: Finder<'static>,
    boundary: Boundary,
}

impl Term {
    /// `None` for an empty term.
    pub fn new(term: &str, boundary: Boundary) -> Option<Self> {
        let lower = fold(term.trim());
        (!lower.is_empty()).then(|| Term {
            finder: Finder::new(lower.as_bytes()).into_owned(),
            boundary,
        })
    }

    /// A user-supplied term: a domain when it is dot-separated labels of
    /// letters, digits, and `-`; else a word.
    pub fn user(term: &str) -> Option<Self> {
        let term = term.trim();
        let label =
            |l: &str| !l.is_empty() && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
        let boundary = if term.contains('.') && term.split('.').all(label) {
            Boundary::Domain
        } else {
            Boundary::Word
        };
        Term::new(term, boundary)
    }

    /// The term's length in bytes.
    pub fn width(&self) -> usize {
        self.finder.needle().len()
    }

    pub fn is_domain(&self) -> bool {
        self.boundary == Boundary::Domain
    }

    /// Byte spans of each match in `lower`, the [`fold`]ed line.
    pub fn spans(&self, lower: &[u8]) -> Vec<(usize, usize)> {
        let len = self.width();
        let mut out = Vec::new();
        for start in self.finder.find_iter(lower) {
            let end = start + len;
            if let Some(span) = self.bounded(lower, start, end) {
                // Matches are reported left to right and may overlap; keep
                // only disjoint ones.
                if out.last().is_none_or(|&(_, e)| span.0 >= e) {
                    out.push(span);
                }
            }
        }
        out
    }

    fn bounded(&self, b: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
        let before = start.checked_sub(1).map(|i| b[i]);
        let after = b.get(end).copied();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        match self.boundary {
            Boundary::Word => {
                (!before.is_some_and(word) && !after.is_some_and(word)).then_some((start, end))
            }
            Boundary::Host => {
                let host = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'.';
                (!before.is_some_and(host) && !after.is_some_and(host)).then_some((start, end))
            }
            Boundary::Domain => {
                let label = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
                // A trailing dot ends a sentence; one before a label extends
                // the name into another domain (`acme.com.au`).
                let continues = after == Some(b'.') && b.get(end + 1).copied().is_some_and(label);
                if after.is_some_and(label) || continues || before.is_some_and(label) {
                    return None;
                }
                let mut s = start;
                if before == Some(b'.') {
                    while s > 0 && (label(b[s - 1]) || b[s - 1] == b'.') {
                        s -= 1;
                    }
                    while s < start && b[s] == b'.' {
                        s += 1;
                    }
                }
                Some((s, end))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The straightforward matcher: every start, every key length, a hash
    /// lookup of the substring.
    fn find_naive<'a, T>(
        keys: &'a BTreeMap<usize, HashMap<String, T>>,
        text: &str,
    ) -> Vec<(usize, usize, &'a T)> {
        let b = text.as_bytes();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let mut out = Vec::new();
        for start in 0..b.len() {
            if (start > 0 && word(b[start - 1])) || !text.is_char_boundary(start) {
                continue;
            }
            for (&len, set) in keys {
                let end = start + len;
                if end > b.len() {
                    break;
                }
                if b.get(end).copied().is_some_and(word) || !text.is_char_boundary(end) {
                    continue;
                }
                if let Some(value) = set.get(&text[start..end]) {
                    out.push((start, end, value));
                }
            }
        }
        out
    }

    #[test]
    fn exact_matches_naive_lookup() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n) as usize
        };
        // Few symbols, so keys share prefixes, nest, and overlap; `é` puts
        // char boundaries inside the text.
        let alphabet = ["a", "b", "_", "-", " ", ".", "é"];
        let word = |next: &mut dyn FnMut(u64) -> usize, len: usize| -> String {
            (0..len).map(|_| alphabet[next(7)]).collect()
        };
        for _ in 0..300 {
            let text = word(&mut next, 200);
            let mut exact = Exact::default();
            let mut naive: BTreeMap<usize, HashMap<String, usize>> = BTreeMap::new();
            for i in 0..12 {
                let len = 1 + next(16);
                // Mostly cut from the text, at a few shared starts or at its
                // end, so keys are found, nest, and share prefixes.
                let start = match i % 4 {
                    0 => None,
                    1 => text.len().checked_sub(len),
                    _ => Some(20 * next(10)),
                };
                let key = match start {
                    None => word(&mut next, len),
                    Some(s) => match text.get(s..(s + len).min(text.len())) {
                        Some(k) => k.to_string(),
                        None => continue,
                    },
                };
                let fresh = !naive.get(&key.len()).is_some_and(|s| s.contains_key(&key));
                assert_eq!(exact.insert(&key, i), fresh, "{key:?}");
                naive.entry(key.len()).or_default().entry(key).or_insert(i);
            }
            assert_eq!(exact.find(&text), find_naive(&naive, &text), "{text:?}");
        }
    }

    #[test]
    fn exact_stays_linear_in_the_number_of_keys() {
        // A key per length from 8 up: the naive lookup hashes every length
        // at every start, about 10^12 bytes here.
        let mut exact = Exact::default();
        for len in 8..2008 {
            exact.insert(&format!("k{len:07}{}", "x".repeat(len - 8)), len);
        }
        let mut text = String::new();
        let mut i = 0;
        while text.len() < 1 << 20 {
            text.push_str(&format!("tok{i:05} "));
            i += 1;
        }
        text.push_str(&format!("k{:07}{} end", 30, "x".repeat(22)));
        let started = std::time::Instant::now();
        let found = exact.find(&text);
        assert_eq!(found.len(), 1);
        assert_eq!(*found[0].2, 30);
        assert!(started.elapsed().as_secs() < 2, "{:?}", started.elapsed());
    }
}
