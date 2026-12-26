//! Guards against a slow path, timed as a ratio within one process so machine
//! load cancels out.

use std::time::{Duration, Instant};

use launder::config::Config;
use launder::engine::Engine;

/// Best of three: the least disturbed run.
fn time_line(line: &str) -> Duration {
    (0..3)
        .map(|_| {
            let mut engine = Engine::new(Config::default());
            let started = Instant::now();
            engine.process_line(line);
            started.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn one_non_ascii_char_does_not_slow_a_line() {
    // A Unicode `\b` can't run in the regex crate's DFA once the haystack has
    // a non-ASCII byte, so one `é` sent the whole line to the slow engines.
    let mut ascii = String::new();
    let mut i = 0;
    while ascii.len() < 1 << 20 {
        ascii.push_str(&format!("{{\"k{i}\":\"word {i} x.y-z 0x{i:x} a_b\"}} "));
        i += 1;
    }
    let accented = format!("é{ascii}");
    time_line("warm up the regexes");
    let base = time_line(&ascii);
    let slow = time_line(&accented);
    assert!(
        slow < base * 3 + Duration::from_millis(100),
        "ASCII {base:?}, with one `é` {slow:?}"
    );
}
