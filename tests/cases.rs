//! Gold acceptance cases. Each asserts the exact laundered output (and, where
//! it matters, the findings) for an `(input, flags)` pair. Determinism is part
//! of the contract: the same input always produces the same output.
//!
//! Tests drive the library directly (one `Engine` per run) rather than shelling
//! out — faster, deterministic, no permission prompts.

use launder::config::Config;
use launder::detect::Kind;
use launder::emit::{Emitter, Format};
use launder::engine::{Engine, Finding};
use launder::report::Report;
use launder::watchlist::Watchlist;

/// Launder a whole multi-line input with the given config; return the joined
/// laundered text (suppressed lines dropped) and all findings.
fn launder(cfg: Config, input: &str) -> (String, Vec<Finding>) {
    let mut engine = Engine::new(cfg);
    let mut out = Vec::new();
    let mut findings = Vec::new();
    for line in input.lines() {
        let r = engine.process_line(line);
        if let Some(text) = r.output {
            out.push(text);
        }
        findings.extend(r.findings);
    }
    (out.join("\n"), findings)
}

/// Launder `input` with the default config through an [`Emitter`]; return
/// everything it writes.
fn emit(format: Format, with_originals: bool, input: &str) -> String {
    let mut engine = Engine::new(Config::default());
    let mut report = Report::new();
    let mut buf = Vec::new();
    let mut emitter = Emitter::new(&mut buf, format, with_originals);
    for line in input.lines() {
        let r = engine.process_line(line);
        report.record(&r.findings);
        emitter.line(&r).unwrap();
    }
    emitter.finish(&report).unwrap();
    String::from_utf8(buf).unwrap()
}

/// Convenience: default config, single laundered string.
fn clean(input: &str) -> String {
    launder(Config::default(), input).0
}

/// Table-driven: every `(input, expected)` row gets a fresh engine; all
/// mismatches are reported together.
fn check(rows: &[(&str, &str)]) {
    let failures: Vec<String> = rows
        .iter()
        .filter_map(|&(input, expected)| {
            let got = clean(input);
            (got != expected).then(|| {
                format!("  input:    {input:?}\n  expected: {expected:?}\n  got:      {got:?}")
            })
        })
        .collect();
    assert!(
        failures.is_empty(),
        "{} row(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

// Credential-shaped inputs are split with `concat!` so no literal token sits in
// the source for secret scanners and push protection to flag.

#[test]
fn token_after_ansi_escape_is_redacted() {
    check(&[
        (
            "\x1b[31mghp_Q7m2Xk9Lp4Rz8Wv1Tn\x1b[0m",
            "\x1b[31m<TOKEN_1>\x1b[0m",
        ),
        (
            "\x1b[1m\x1b[36mAuthorization: Bearer Zq8vN2kLp4RxQm7Tz9Lw\x1b[0m",
            "\x1b[1m\x1b[36mAuthorization: Bearer <TOKEN_1>\x1b[0m",
        ),
    ]);
}

/// In a JSON string a whitespace escape (`\n`, `\t`) glues its letter to the
/// next word; the token after it is still found, and a value ends there.
#[test]
fn token_after_json_escape_is_redacted() {
    check(&[
        (
            concat!(r#"{"out":"ok\nghp_Q7m2Xk9L"#, r#"p4Rz8Wv1Tn","z":1}"#),
            r#"{"out":"ok\n<TOKEN_1>","z":1}"#,
        ),
        (
            concat!(r#"{"out":"x\tAKIA"#, r#"ABCDEFGHIJKLMNOP y"}"#),
            r#"{"out":"x\t<TOKEN_1> y"}"#,
        ),
        (
            concat!(
                r#"{"out":"x\r\neyJhbGciOiJIUzI1NiJ9"#,
                r#".eyJzdWIiOiIxIn0.c2lnbmF0dXJl"}"#
            ),
            r#"{"out":"x\r\n<JWT_1>"}"#,
        ),
        (
            concat!(
                r#"{"out":"\u001b[31mghp_Q7m2Xk9L"#,
                r#"p4Rz8Wv1Tn\u001b[0m"}"#
            ),
            r#"{"out":"\u001b[31m<TOKEN_1>\u001b[0m"}"#,
        ),
        (r#"{"out":"x\n8.8.8.8"}"#, r#"{"out":"x\n<IP_1>"}"#),
        (r#"{"k":"x\nops@dpep.io"}"#, r#"{"k":"x\n<EMAIL_1>"}"#),
        // A value stops at the escape, quoted or not.
        (
            r#"{"out":"password=hunter2hunter2\nnext"}"#,
            r#"{"out":"password=<PASSWORD_1>\nnext"}"#,
        ),
        (
            r#"{"password":"hunter2hunter2\nnext"}"#,
            r#"{"password":"<PASSWORD_1>\nnext"}"#,
        ),
        // An escaped backslash escapes nothing after it.
        (
            concat!(r#"{"out":"a\\\nghp_Q7m2Xk9L"#, r#"p4Rz8Wv1Tn"}"#),
            r#"{"out":"a\\\n<TOKEN_1>"}"#,
        ),
        (
            r#"{"p":"C:\\Users\\nick\\tmp","re":"\\bfoo\\n"}"#,
            r#"{"p":"C:\\Users\\nick\\tmp","re":"\\bfoo\\n"}"#,
        ),
        // Outside JSON a backslash is as likely a Windows path.
        (r"C:\Users\nick\tmp\new.txt", r"~\tmp\new.txt"),
        (r"[INFO] C:\Users\nick done", r"[INFO] ~ done"),
        (
            r#"msg="a\nb" path=C:\new\tmp"#,
            r#"msg="a\nb" path=C:\new\tmp"#,
        ),
    ]);
}

/// A secret is found after an escape however many times the text was quoted
/// (JSON holding JSON writes `\\n`) or when it isn't JSON at all (a printed
/// repr). Paths still read those backslashes as separators.
#[test]
fn token_after_any_escape_is_redacted() {
    check(&[
        (
            concat!(
                r#"{"m":"{\"out\":\"ok\\nghp_Q7m2Xk9L"#,
                r#"p4Rz8Wv1Tn\"}"}"#
            ),
            r#"{"m":"{\"out\":\"ok\\n<TOKEN_1>\"}"}"#,
        ),
        (
            concat!(r#"{"m":"x\\\\\\tAKIA"#, r#"ABCDEFGHIJKLMNOP y"}"#),
            r#"{"m":"x\\\\\\t<TOKEN_1> y"}"#,
        ),
        (
            concat!(r"error: 'ok\nghp_Q7m2Xk9L", r"p4Rz8Wv1Tn'"),
            r"error: 'ok\n<TOKEN_1>'",
        ),
        (
            concat!(
                r"b'x\r\neyJhbGciOiJIUzI1NiJ9",
                r".eyJzdWIiOiIxIn0.c2lnbmF0dXJl'"
            ),
            r"b'x\r\n<JWT_1>'",
        ),
        (
            r#"{"p":"C:\\Users\\nick\\tmp\\nonce"}"#,
            r#"{"p":"C:\\Users\\nick\\tmp\\nonce"}"#,
        ),
    ]);
}

#[test]
fn quoted_keys_are_redacted() {
    check(&[
        (
            concat!(r#"  Parameters: {"password"=>"Zq8vN2"#, r#"kLp4Rx"}"#),
            r#"  Parameters: {"password"=>"<PASSWORD_1>"}"#,
        ),
        (
            concat!(r#"{"api_key": "Qm7Tz9Lw"#, r#"2Xc4Vb6N"}"#),
            r#"{"api_key": "<SECRET_1>"}"#,
        ),
        // Already-redacted markers are not secrets.
        (
            r#"  Parameters: {"password"=>"[FILTERED]"}"#,
            r#"  Parameters: {"password"=>"[FILTERED]"}"#,
        ),
        ("password=<SECRET_1>", "password=<SECRET_1>"),
    ]);
}

#[test]
fn suffixed_and_env_key_names_are_redacted() {
    check(&[
        (
            concat!("access_token=Hk3Jd8Ws", "1Qz5Pm7R"),
            "access_token=<SECRET_1>",
        ),
        (
            concat!("auth_token: Hk3Jd8Ws", "1Qz5Pm7R"),
            "auth_token: <SECRET_1>",
        ),
        (
            concat!(r#"{"refreshToken":"Hk3Jd8Ws"#, r#"1Qz5Pm7R"}"#),
            r#"{"refreshToken":"<SECRET_1>"}"#,
        ),
        (
            concat!("SECRET_KEY_BASE=Hk3Jd8Ws", "1Qz5Pm7RaB9"),
            "SECRET_KEY_BASE=<SECRET_1>",
        ),
        (
            concat!("RAILS_MASTER_KEY=Hk3Jd8Ws", "1Qz5Pm7RaB9"),
            "RAILS_MASTER_KEY=<SECRET_1>",
        ),
        // `key` alone is not a credential word.
        ("sort_key=created_at_desc_Z9", "sort_key=created_at_desc_Z9"),
        (
            "cache_key=views/users/1-20260915",
            "cache_key=views/users/1-20260915",
        ),
    ]);
}

#[test]
fn keyed_value_keeps_trailing_close_paren() {
    check(&[
        (
            "CMD (backup.sh --token=Hk3Jd8Ws1Qz5Pm7R)",
            "CMD (backup.sh --token=<SECRET_1>)",
        ),
        // A paren inside the value must not split it and leak the tail.
        ("password=Zq8)vN2kLp4Rx", "password=<PASSWORD_1>"),
    ]);
}

#[test]
fn ruby_constants_are_not_ipv6() {
    check(&[
        (
            "Processing by Api::V1::AccountsController#show as HTML",
            "Processing by Api::V1::AccountsController#show as HTML",
        ),
        (
            "class User < ActiveRecord::Base",
            "class User < ActiveRecord::Base",
        ),
        (
            "in 'RSpec::Core::Configuration#load_spec_files'",
            "in 'RSpec::Core::Configuration#load_spec_files'",
        ),
        (
            "peer 2001:db8:85a3::8a2e:370:7334 connected",
            "peer <IP_1> connected",
        ),
        (
            "connect to 2001:db8::1: refused",
            "connect to <IP_1>: refused",
        ),
        (
            "listening on [::1]:3000 and fe80::1%en0",
            "listening on [::1]:3000 and fe80::1%en0",
        ),
        ("mac aa:bb:cc:dd:ee:ff", "mac <MAC_1>"),
    ]);
}

#[test]
fn url_credential_with_empty_user_redacts_password_only() {
    check(&[(
        "redis://:Zq8vN2kLp4Rx@cache.example.com:6379/0",
        "redis://:<PASSWORD_1>@cache.example.com:6379/0",
    )]);
}

#[test]
fn cookie_header_values_are_redacted() {
    check(&[
        (
            "Cookie: _app_session=Qm7Tz9Lw2Xc4Vb6NHk3Jd8Ws1Qz5Pm7R",
            "Cookie: _app_session=<TOKEN_1>",
        ),
        (
            "Set-Cookie: _app_session=Qm7Tz9Lw2Xc4Vb6NHk3Jd8Ws1Qz5Pm7R; path=/; HttpOnly",
            "Set-Cookie: _app_session=<TOKEN_1>; path=/; HttpOnly",
        ),
        (
            "Cookie: locale=en; _app_session=Qm7Tz9Lw2Xc4Vb6NHk3Jd8Ws1Qz5Pm7R",
            "Cookie: locale=en; _app_session=<TOKEN_1>",
        ),
        (
            "Set-Cookie: sid=Qm7Tz9Lw2Xc4Vb6N; Domain=app.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            "Set-Cookie: sid=<TOKEN_1>; Domain=app.example.com; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        ),
    ]);
}

#[test]
fn dashed_sk_prefix_keys_are_redacted() {
    check(&[
        (
            concat!(
                "key ",
                "sk-",
                "proj-",
                "Hk3Jd8Ws1Qz5Pm7R-aB9xLq2Vt6Nc_4Ym8Tz9Lw2Xc done"
            ),
            "key <TOKEN_1> done",
        ),
        (
            concat!(
                "key ",
                "sk-",
                "ant-",
                "api03-Hk3Jd8Ws1Qz5Pm7R-aB9xLq2Vt6Nc_4Ym8TzAA"
            ),
            "key <TOKEN_1>",
        ),
        (
            concat!("key ", "sk-", "svcacct-", "Hk3Jd8Ws1Qz5Pm7RaB9xLq2Vt6Nc"),
            "key <TOKEN_1>",
        ),
        // Kebab-case names are not keys.
        (
            "uses sk-learn-compatible-estimator-4",
            "uses sk-learn-compatible-estimator-4",
        ),
    ]);
}

#[test]
fn stripe_test_and_restricted_keys_are_redacted() {
    check(&[
        (
            concat!("sk_", "test_", "Hk3Jd8Ws1Qz5Pm7RaB9xLq2V"),
            "<TOKEN_1>",
        ),
        (
            concat!("rk_", "test_", "Hk3Jd8Ws1Qz5Pm7RaB9xLq2V"),
            "<TOKEN_1>",
        ),
        (
            concat!("rk_", "live_", "Hk3Jd8Ws1Qz5Pm7RaB9xLq2V"),
            "<TOKEN_1>",
        ),
        (
            concat!("pk_", "test_", "Hk3Jd8Ws1Qz5Pm7RaB9xLq2V"),
            "<TOKEN_1>",
        ),
    ]);
}

#[test]
fn json_escaped_keys_are_redacted() {
    check(&[
        (
            r#"  Parameters: {\"password\"=>\"Zq8vN2kLp4Rx\"}"#,
            r#"  Parameters: {\"password\"=>\"<PASSWORD_1>\"}"#,
        ),
        (
            r#"{"body":"{\"api_key\":\"Qm7Tz9Lw2Xc4Vb6N\"}"}"#,
            r#"{"body":"{\"api_key\":\"<SECRET_1>\"}"}"#,
        ),
        (
            r#"got "{\\\"token\\\":\\\"Hk3Jd8Ws1Qz5Pm7R\\\"}""#,
            r#"got "{\\\"token\\\":\\\"<SECRET_1>\\\"}""#,
        ),
    ]);
}

#[test]
fn rails_sql_bind_values_are_redacted() {
    check(&[
        (
            concat!(
                r#"  User Load (0.4ms)  SELECT "users".* FROM "users" WHERE "users"."token" = $1 LIMIT $2  [["token", "Hk3Jd8Ws"#,
                r#"1Qz5Pm7R"], ["LIMIT", 1]]"#
            ),
            r#"  User Load (0.4ms)  SELECT "users".* FROM "users" WHERE "users"."token" = $1 LIMIT $2  [["token", "<SECRET_1>"], ["LIMIT", 1]]"#,
        ),
        (
            concat!(
                r#"  Account Update (0.2ms)  UPDATE "accounts" SET "api_key" = $1 WHERE "accounts"."id" = $2  [["api_key", "Qm7Tz9Lw"#,
                r#"2Xc4Vb6N"], ["id", 7]]"#
            ),
            r#"  Account Update (0.2ms)  UPDATE "accounts" SET "api_key" = $1 WHERE "accounts"."id" = $2  [["api_key", "<SECRET_1>"], ["id", 7]]"#,
        ),
        // A credential word in prose followed by a comma is not a bind.
        (
            "invalid token, Christopher retried",
            "invalid token, Christopher retried",
        ),
    ]);
}

#[test]
fn private_key_in_escaped_json_string_is_redacted() {
    check(&[
        (
            concat!(
                r#"{"private_key":"-----BEGIN "#,
                "PRIVATE KEY",
                r#"-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END "#,
                "PRIVATE KEY",
                r#"-----\n","api_key":"Qm7Tz9Lw"#,
                r#"2Xc4Vb6N"}"#
            ),
            r#"{"private_key":"<PRIVATE_KEY>\n","api_key":"<SECRET_1>"}"#,
        ),
        (
            concat!(
                r#"{"api_key":"Qm7Tz9Lw"#,
                r#"2Xc4Vb6N","private_key":"-----BEGIN "#,
                "PRIVATE KEY",
                r#"-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END "#,
                "PRIVATE KEY",
                r#"-----\n"}"#
            ),
            r#"{"api_key":"<SECRET_1>","private_key":"<PRIVATE_KEY>\n"}"#,
        ),
        // Truncated: no END marker, but the escapes show the key is inline, so
        // the following lines must survive.
        (
            concat!(
                r#"{"private_key":"-----BEGIN "#,
                "PRIVATE KEY",
                r#"-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"}"#,
                "\nCompleted 200 OK in 5ms"
            ),
            "{\"private_key\":\"<PRIVATE_KEY>\"}\nCompleted 200 OK in 5ms",
        ),
        // String concatenation: the key body is on the next lines, so the block
        // stays open until END.
        (
            concat!(
                r#"KEY = "-----BEGIN "#,
                "PRIVATE KEY",
                "-----\\n\" \\\n  \"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n\" \\\n  \"-----END ",
                "PRIVATE KEY",
                "-----\\n\"\nok"
            ),
            "KEY = \"<PRIVATE_KEY>\n\\n\"\nok",
        ),
    ]);
}

#[test]
fn author_is_not_an_auth_key() {
    check(&[
        ("author: Christopher Nolan", "author: Christopher Nolan"),
        (
            "authors=Christopher,Josephine",
            "authors=Christopher,Josephine",
        ),
        (concat!("auth=Hk3Jd8Ws", "1Qz5Pm7R"), "auth=<SECRET_1>"),
        (
            concat!("basic_auth=Hk3Jd8Ws", "1Qz5Pm7R"),
            "basic_auth=<SECRET_1>",
        ),
        (
            concat!("authkey: Hk3Jd8Ws", "1Qz5Pm7R"),
            "authkey: <SECRET_1>",
        ),
        (
            concat!("authorization=Hk3Jd8Ws", "1Qz5Pm7R"),
            "authorization=<SECRET_1>",
        ),
    ]);
}

#[test]
fn shell_pwd_is_a_path_not_a_password() {
    check(&[
        ("PWD=/Users/dpep/code/proj", "PWD=~/code/proj"),
        ("OLDPWD=/Users/dpep/code", "OLDPWD=~/code"),
        (
            "Server=db;Uid=sa;Pwd=Zq8vN2kLp4Rx;",
            "Server=db;Uid=sa;Pwd=<PASSWORD_1>;",
        ),
        ("DB_PWD=Zq8vN2kLp4Rx", "DB_PWD=<PASSWORD_1>"),
    ]);
}

#[test]
fn macos_home_collapses_keeping_tail_and_line_number() {
    assert_eq!(
        clean("/Users/dpep/code/proj/src/db.rs:42"),
        "~/code/proj/src/db.rs:42"
    );
}

#[test]
fn linux_home_collapses_toolchain_path() {
    assert_eq!(
        clean("/home/dpep/.rustup/toolchains/x/lib.rs"),
        "~/.rustup/toolchains/x/lib.rs"
    );
}

#[test]
fn windows_home_collapses_with_backslashes() {
    assert_eq!(clean(r"C:\Users\dpep\app\log.txt"), r"~\app\log.txt");
}

#[test]
fn two_distinct_home_users_get_distinct_identities() {
    let input = "/Users/alice/a.rs\nuser=alice\n/Users/robin/b.rs\nuser=robin";
    let (out, _) = launder(Config::default(), input);
    assert_eq!(out, "~/a.rs\nuser=<USER_1>\n<HOME_2>/b.rs\nuser=<USER_2>");
}

#[test]
fn system_paths_are_kept() {
    assert_eq!(clean("/usr/lib/libfoo.so"), "/usr/lib/libfoo.so");
}

#[test]
fn macos_tmpdir_collapses() {
    assert_eq!(
        clean("/var/folders/qx/abc123/T/tmp.log"),
        "<TMPDIR>/tmp.log"
    );
}

#[test]
fn jwt_in_authorization_header() {
    assert_eq!(
        clean("Authorization: Bearer eyJhbGciOiJI.aaa.bbb"),
        "Authorization: Bearer <JWT_1>"
    );
}

#[test]
fn repeated_token_reuses_placeholder() {
    assert_eq!(
        clean("ghp_AbCdEf0123456789 then ghp_AbCdEf0123456789"),
        "<TOKEN_1> then <TOKEN_1>"
    );
}

#[test]
fn url_credential_redacts_only_the_password() {
    assert_eq!(
        clean("postgres://app:s3cr3t@db:5432/x"),
        "postgres://app:<PASSWORD_1>@db:5432/x"
    );
}

#[test]
fn keyed_high_entropy_value_is_redacted() {
    assert_eq!(clean("password=Z9x!q2Lm8Vt0"), "password=<PASSWORD_1>");
}

#[test]
fn diagnostic_ids_are_preserved() {
    let input = "commit a1b2c3d4e5f6a7b8 req 550e8400-e29b-41d4-a716-446655440000";
    assert_eq!(clean(input), input);
}

#[test]
fn repeated_email_reuses_placeholder() {
    assert_eq!(
        clean("ops@dpep.io and ops@dpep.io"),
        "<EMAIL_1> and <EMAIL_1>"
    );
}

#[test]
fn public_ip_scrubbed_private_kept() {
    assert_eq!(clean("203.0.113.7 then 127.0.0.1"), "<IP_1> then 127.0.0.1");
}

#[test]
fn multicast_ips_are_kept_unless_all_ips() {
    let input = "mdns 224.0.0.251 ssdp 239.255.255.250 nd ff02::1 ff05::fb";
    assert_eq!(clean(input), input);
    let all = Config {
        keep_private_ips: false,
        ..Config::default()
    };
    assert_eq!(
        launder(all, input).0,
        "mdns <IP_1> ssdp <IP_2> nd <IP_3> <IP_4>"
    );
}

#[test]
fn secrets_never_expose_original_even_with_flag() {
    let cfg = Config {
        with_originals: true,
        ..Config::default()
    };
    let (_, findings) = launder(cfg, "ghp_AbCdEf0123456789");
    let secret = findings.iter().find(|f| f.kind.is_secret()).unwrap();
    let json = launder::emit::finding_to_json(secret, true);
    assert!(
        json.get("original").is_none(),
        "secret leaked original: {json}"
    );
    // Nor does the finding itself hold it.
    let debug = format!("{findings:?}");
    assert!(!debug.contains("AbCdEf0123456789"), "{debug}");

    // Every output format, with and without --with-originals.
    let raw = [
        concat!("ghp_AbCdEf01234567", "89AbCdEf0123456789AbCd"),
        concat!("Zq8vN2kL", "p4RxQm7T"),
        "MIIEpAIBAAKCAQEA",
    ];
    let input = format!(
        "token {}\npassword={}\n-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\nretry {1}",
        raw[0], raw[1], raw[2]
    );
    for format in [Format::Text, Format::Preview, Format::Json, Format::Ndjson] {
        for with_originals in [false, true] {
            let out = emit(format, with_originals, &input);
            for secret in raw {
                assert!(
                    !out.contains(secret),
                    "{format:?} (with_originals={with_originals}) leaked {secret}:\n{out}"
                );
            }
        }
    }
}

#[test]
fn non_secret_original_included_only_with_flag() {
    let (_, findings) = launder(Config::default(), "ops@dpep.io");
    let email = findings.iter().find(|f| f.kind == Kind::Email).unwrap();
    assert!(
        launder::emit::finding_to_json(email, false)
            .get("original")
            .is_none()
    );
    assert_eq!(
        launder::emit::finding_to_json(email, true)["original"],
        serde_json::json!("ops@dpep.io")
    );
}

#[test]
fn home_and_tmpdir_report_as_path() {
    let input = "/Users/dpep/a.rs /var/folders/xy/abc123/T/b.log";
    let (_, findings) = launder(Config::default(), input);
    let typed: Vec<_> = findings
        .iter()
        .map(|f| {
            let json = launder::emit::finding_to_json(f, false);
            (json["type"].clone(), json["subtype"].clone())
        })
        .collect();
    assert_eq!(
        typed,
        [
            (serde_json::json!("path"), serde_json::json!("macos_home")),
            (serde_json::json!("path"), serde_json::json!("macos_tmpdir")),
        ]
    );

    let mut report = launder::report::Report::new();
    report.record(&findings);
    assert_eq!(report.counts().get("path"), Some(&2));
}

#[test]
fn private_key_block_collapses() {
    let input =
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nabcdef\n-----END RSA PRIVATE KEY-----";
    assert_eq!(clean(input), "<PRIVATE_KEY>");
}

// The armor label carries a trailing " BLOCK" that the other PEM labels don't,
// so a matcher tuned to "...PRIVATE KEY-----" misses it entirely.
#[test]
fn pgp_private_key_block_collapses() {
    let input = concat!(
        "-----BEGIN PGP ",
        "PRIVATE KEY",
        " BLOCK-----\n",
        "lQOYBAABCAD6xN2kj9",
        "\n-----END PGP ",
        "PRIVATE KEY",
        " BLOCK-----"
    );
    assert_eq!(clean(input), "<PRIVATE_KEY>");
}

/// Every armored private-key spelling collapses to one `<PRIVATE_KEY>`,
/// regardless of what sits between "BEGIN"/"END" and the closing dashes.
#[test]
fn every_private_key_armor_label_collapses() {
    for label in [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PRIVATE KEY", // PKCS#8, unencrypted
        "ENCRYPTED PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ] {
        let input = format!("-----BEGIN {label}-----\nYWJjZGVm\n-----END {label}-----");
        assert_eq!(clean(&input), "<PRIVATE_KEY>", "label: {label}");
    }
}

/// Armor that is NOT a private key must pass through untouched — over-matching
/// (e.g. any `-----BEGIN`) would redact harmless public material.
#[test]
fn non_private_key_armor_is_not_redacted() {
    for label in [
        "CERTIFICATE",
        "CERTIFICATE REQUEST",
        "PUBLIC KEY",
        "RSA PUBLIC KEY",
        "PGP PUBLIC KEY BLOCK",
        "PGP SIGNATURE",
        "PGP MESSAGE",
    ] {
        let input = format!("-----BEGIN {label}-----\nYWJjZGVm\n-----END {label}-----");
        assert_eq!(clean(&input), input, "label: {label}");
    }
}

#[test]
fn only_filter_limits_types() {
    let cfg = Config {
        enabled: Config::resolve_types(Some("email"), None).unwrap(),
        ..Config::default()
    };
    // Email scrubbed, but the home path is left alone.
    assert_eq!(
        launder(cfg, "/Users/dpep/x ops@dpep.io").0,
        "/Users/dpep/x <EMAIL_1>"
    );
}

#[test]
fn term_is_not_a_filterable_type() {
    // Only --watch makes a term, and the filter never turns one off.
    let err = Config::resolve_types(None, Some("term")).unwrap_err();
    assert!(err.to_string().contains("unknown type: term"), "{err}");
    assert!(!launder::config::kind_names().contains("term"));
}

/// Config with a local-identity watchlist (what the CLI builds by default).
fn with_watchlist(usernames: &[&str], home: Option<&str>, hostnames: &[&str]) -> Config {
    Config {
        watchlist: Watchlist {
            usernames: usernames.iter().map(|s| s.to_string()).collect(),
            home: home.map(|s| s.to_string()),
            hostnames: hostnames.iter().map(|s| s.to_string()).collect(),
        },
        ..Config::default()
    }
}

#[test]
fn watchlist_catches_bare_username_and_hostname() {
    // The username appears with no home path to reveal it, and the hostname is
    // only known from the local environment.
    let cfg = with_watchlist(&["dpep"], Some("/Users/dpep"), &["my-host"]);
    let out = launder(cfg, "job by dpep on my-host\n/Users/dpep/x").0;
    assert_eq!(out, "job by <USER_1> on <HOST_1>\n~/x");
}

#[test]
fn watchlist_does_not_pin_local_identity() {
    // Local $USER is dpep, but the trace is from a remote machine about alice.
    // alice must still be the primary `~` — the watchlist imposes no ordering.
    let cfg = with_watchlist(&["dpep"], Some("/Users/dpep"), &["my-host"]);
    let out = launder(cfg, "/Users/alice/a.rs\nuser=alice").0;
    assert_eq!(out, "~/a.rs\nuser=<USER_1>");
}

#[test]
fn bare_username_guarded_by_length_and_boundary() {
    // `dpep` (>=4) maps; substring inside `dpepper` does not.
    assert_eq!(
        clean("/Users/dpep/x logged in as dpep on host dpepper"),
        "~/x logged in as <USER_1> on host dpepper"
    );
}

// --- paths / network / overlap lane ---

#[test]
fn home_prefix_collapses_independently_of_tail() {
    check(&[
        // A digest in the tail is kept and doesn't cancel the collapse.
        (
            "/Users/priya/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.35.1/src/a.rs:3:1",
            "~/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.35.1/src/a.rs:3:1",
        ),
        // A secret in the tail is redacted and the owner still collapses.
        (
            concat!(
                "open /Users/bob/ghp_",
                "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789/app.rb:12"
            ),
            "open ~/<TOKEN_1>/app.rb:12",
        ),
        (
            concat!(
                "open /home/bob/.config/x?token=Zx9Yw8Vu",
                "7Ts6Rq5Po4Nm3 ok"
            ),
            "open ~/.config/x?token=<SECRET_1> ok",
        ),
    ]);
}

#[test]
fn macos_tmpdir_via_private_symlink_collapses() {
    check(&[(
        "tmp_path = PosixPath('/private/var/folders/qx/abc123/T/test0')",
        "tmp_path = PosixPath('<TMPDIR>/test0')",
    )]);
}

#[test]
fn pytest_temp_dir_owner_is_an_identity() {
    check(&[
        (
            "/var/folders/qx/abc123/T/pytest-of-priya/pytest-3/test0 owner=priya",
            "<TMPDIR>/pytest-of-<USER_1>/pytest-3/test0 owner=<USER_1>",
        ),
        // Short names are scrubbed here too: the position proves the identity.
        (
            "/tmp/pytest-of-bob/pytest-1/x.py",
            "/tmp/pytest-of-<USER_1>/pytest-1/x.py",
        ),
        (
            "/Users/priya/a.py /tmp/pytest-of-priya/pytest-1",
            "~/a.py /tmp/pytest-of-<USER_1>/pytest-1",
        ),
    ]);
}

#[test]
fn home_prefix_needs_a_left_boundary() {
    check(&[
        // A `root` segment mid-path is not root's home.
        ("/srv/root/data", "/srv/root/data"),
        (
            "ls /var/lib/docker/merged/root/x",
            "ls /var/lib/docker/merged/root/x",
        ),
        ("cd /root/x && ls /root", "cd ~/x && ls ~"),
        // A home nested in another path keeps its location; only the owner goes.
        ("/mnt/backup/home/alice/x", "/mnt/backup/home/<USER_1>/x"),
        ("file:///Users/alice/a.txt", "file:///Users/<USER_1>/a.txt"),
        (
            "/mnt/backup/home/alice/x then /home/alice/y",
            "/mnt/backup/home/<USER_1>/x then ~/y",
        ),
        // Separators and punctuation end the username.
        ("PATH=/usr/bin:/home/alice/bin", "PATH=/usr/bin:~/bin"),
        ("PATH=/home/alice:/usr/bin", "PATH=~:/usr/bin"),
        ("(/Users/alice)", "(~)"),
    ]);
}

#[test]
fn identities_are_learned_with_path_disabled() {
    let only = |types: &str| Config {
        enabled: Config::resolve_types(Some(types), None).unwrap(),
        ..Config::default()
    };
    let except = |types: &str| Config {
        enabled: Config::resolve_types(None, Some(types)).unwrap(),
        ..Config::default()
    };
    assert_eq!(
        launder(only("user"), "/Users/priya/a.rs\nby priya").0,
        "/Users/<USER_1>/a.rs\nby <USER_1>"
    );
    assert_eq!(
        launder(except("path"), "/tmp/pytest-of-priya/x ops@dpep.io priya").0,
        "/tmp/pytest-of-<USER_1>/x <EMAIL_1> <USER_1>"
    );
}

#[test]
fn internal_host_label_must_end_the_name_or_mark_an_fqdn() {
    check(&[
        ("db-prod-01.internal", "<HOST_1>"),
        ("ip-10-0-3-17.ec2.internal:5432", "<HOST_1>:5432"),
        // Mid-name, followed by a domain: the whole FQDN is evidently internal.
        (
            "connect db-prod-01.internal.acme-corp.com:5432",
            "connect <HOST_1>:5432",
        ),
        // File names are not hosts.
        ("config/database.local.yml", "config/database.local.yml"),
        (
            "cp settings.local.json .env.local",
            "cp settings.local.json .env.local",
        ),
    ]);
}

#[test]
fn a_non_ascii_letter_ends_a_word() {
    // Word boundaries are ASCII: `é` next to a match is like `→` next to one.
    check(&[
        (
            concat!("é", "ghp_AbCdEf0123456789", "AbCdEf0123456789"),
            "é<TOKEN_1>",
        ),
        (
            concat!("ghp_AbCdEf0123456789", "AbCdEf0123456789", "é"),
            "<TOKEN_1>é",
        ),
        (
            concat!("→", "ghp_AbCdEf0123456789", "AbCdEf0123456789"),
            "→<TOKEN_1>",
        ),
        (concat!("ç", "AKIAQ7M2XK9L", "P4RZ8WV1"), "ç<TOKEN_1>"),
        (
            concat!("é", "password=", "Xk9Lp4Rz8Wv1Tn"),
            "épassword=<PASSWORD_1>",
        ),
        ("ä8.8.8.8ü", "ä<IP_1>ü"),
        ("8.8.8.8→", "<IP_1>→"),
        ("mail ops@dpep.ioé", "mail <EMAIL_1>é"),
        ("mac éaa:bb:cc:dd:ee:ff", "mac é<MAC_1>"),
        ("host éweb-03.prod.acme.internal", "host é<HOST_1>"),
        ("tmp /var/folders/ab/cdef123/Té/x", "tmp <TMPDIR>é/x"),
        // Diagnostic IDs are still kept.
        ("sha é1a2b3c4d5e6f7a8b", "sha é1a2b3c4d5e6f7a8b"),
        (
            "uuid é123e4567-e89b-12d3-a456-426614174000",
            "uuid é123e4567-e89b-12d3-a456-426614174000",
        ),
    ]);
}

#[test]
fn version_numbers_are_not_ips() {
    check(&[
        (
            "Mozilla/5.0 Chrome/119.0.0.0 Safari/537.36",
            "Mozilla/5.0 Chrome/119.0.0.0 Safari/537.36",
        ),
        ("version 1.2.3.4", "version 1.2.3.4"),
        ("Version: 1.2.3.4", "Version: 1.2.3.4"),
        // An address is still an address.
        ("ip=8.8.4.4 from 8.8.8.8", "ip=<IP_1> from <IP_2>"),
        ("http://8.8.8.8/x", "http://<IP_1>/x"),
    ]);
}

#[test]
fn scp_style_git_remote_is_not_an_email() {
    check(&[
        (
            concat!("git", "@github.com:org/repo.git"),
            concat!("git", "@github.com:org/repo.git"),
        ),
        (
            concat!("git", "@github.com: Permission denied (publickey)."),
            concat!("git", "@github.com: Permission denied (publickey)."),
        ),
        (
            concat!("git", "@git.corp:org/repo.git"),
            concat!("git", "@<HOST_1>:org/repo.git"),
        ),
        ("ops@dpep.io: bounced", "<EMAIL_1>: bounced"),
    ]);
}

#[test]
fn percent_encoded_emails_are_scrubbed_whole() {
    check(&[
        (
            "GET /users?email=maria.garcia%40gmail.com&limit=10",
            "GET /users?email=<EMAIL_1>&limit=10",
        ),
        (
            "maria.garcia%40gmail.com maria.garcia@gmail.com",
            "<EMAIL_1> <EMAIL_1>",
        ),
        ("mailto:%6Aane@customer.com", "mailto:<EMAIL_1>"),
        ("-bob@dpep.io", "-<EMAIL_1>"),
    ]);
}

// Secrets detection: credentials in URLs, keyed values, CLI and file forms.

#[test]
fn url_password_runs_to_the_last_at_before_the_host() {
    check(&[
        (
            concat!("postgres://app:p@s", "s@db1.example.com/app"),
            "postgres://app:<PASSWORD_1>@db1.example.com/app",
        ),
        // The authority ends at the path: a later `@` stays in the path.
        (
            concat!(
                "https://app:Zq8vN2",
                "kLp4Rx@registry.example.com/@babel/core"
            ),
            "https://app:<PASSWORD_1>@registry.example.com/@babel/core",
        ),
    ]);
}

#[test]
fn url_login_naming_a_credential_is_not_a_key() {
    // `token` in the login is not a `token:` key whose value runs on past the
    // `@`: the host and path stay.
    check(&[
        (
            concat!(
                "https://x-access-token:Zq8vN2kL",
                "p4RxQm7T@github.com/dpep/x"
            ),
            "https://x-access-token:<PASSWORD_1>@github.com/dpep/x",
        ),
        (
            concat!("curl -u api-token:Zq8vN2kL", "p4RxQm7T https://dpep.io/x"),
            "curl -u <USER_1>:<PASSWORD_1> https://dpep.io/x",
        ),
        // Outside a URL, the same text is still a key.
        (
            concat!("x-access-token: Zq8vN2kL", "p4RxQm7T"),
            "x-access-token: <SECRET_1>",
        ),
    ]);
}

#[test]
fn url_passwords_are_numbered_per_value() {
    check(&[(
        concat!(
            "redis://:Zq8vN2kLp4Rx@a.example.com ",
            "redis://:Hk3Jd8Ws1Qz5@b.example.com ",
            "redis://:Zq8vN2kLp4Rx@c.example.com"
        ),
        concat!(
            "redis://:<PASSWORD_1>@a.example.com ",
            "redis://:<PASSWORD_2>@b.example.com ",
            "redis://:<PASSWORD_1>@c.example.com"
        ),
    )]);
}

#[test]
fn url_username_is_an_identity() {
    check(&[
        (
            concat!("https://alice:Zq8vN2", "kLp4Rx@git.example.com/org/repo"),
            "https://<USER_1>:<PASSWORD_1>@git.example.com/org/repo",
        ),
        // Role accounts and very short names identify no one.
        (
            concat!("postgres://postgres:Zq8vN2", "kLp4Rx@db1.example.com/app"),
            "postgres://postgres:<PASSWORD_1>@db1.example.com/app",
        ),
        (
            concat!("amqp://sa:Zq8vN2", "kLp4Rx@mq.example.com"),
            "amqp://sa:<PASSWORD_1>@mq.example.com",
        ),
    ]);
}

#[test]
fn quoted_keyed_value_runs_to_its_closing_quote() {
    check(&[
        (
            r#"password: "correct horse battery staple""#,
            r#"password: "<PASSWORD_1>""#,
        ),
        (
            concat!(r#"{"password":"p@ss,wo"#, r#"rd;123","user":"bob"}"#),
            r#"{"password":"<PASSWORD_1>","user":"bob"}"#,
        ),
        (
            concat!("password = 'Zx9Yw8 Vu7Ts6", "Rq5Po4Nm3'"),
            "password = '<PASSWORD_1>'",
        ),
        // Escaped quotes inside JSON-in-JSON close at the same escape depth.
        (
            concat!(
                r#"{"msg":"{\"api_key\":\"Zx9Yw8 Vu7Ts6"#,
                r#"Rq5Po4Nm3\"}"}"#
            ),
            r#"{"msg":"{\"api_key\":\"<SECRET_1>\"}"}"#,
        ),
    ]);
}

#[test]
fn keyed_value_stops_at_the_next_query_parameter() {
    check(&[
        (
            concat!("GET /cb?access_token=Hk3Jd8Ws", "1Qz5Pm7R&state=xyz"),
            "GET /cb?access_token=<SECRET_1>&state=xyz",
        ),
        // An `&` not followed by `name=` belongs to the value.
        (
            concat!("password=Tr0ub4dor&3", "Zq8vN2"),
            "password=<PASSWORD_1>",
        ),
    ]);
}

#[test]
fn password_keys_redact_any_value() {
    check(&[
        ("password=hunter2", "password=<PASSWORD_1>"),
        ("password: hunter2hunter2", "password: <PASSWORD_1>"),
        (
            r#"{"password":"hunter2hunter2"}"#,
            r#"{"password":"<PASSWORD_1>"}"#,
        ),
        ("DB_PASSWORD=letmein1", "DB_PASSWORD=<PASSWORD_1>"),
        ("PGPASSWORD=hunter2", "PGPASSWORD=<PASSWORD_1>"),
        ("DB_PASS=letmein1", "DB_PASS=<PASSWORD_1>"),
        ("dbPass: letmein1", "dbPass: <PASSWORD_1>"),
        ("passwd=abc123", "passwd=<PASSWORD_1>"),
        ("passphrase: Tr0ub4dor&3", "passphrase: <PASSWORD_1>"),
        ("MYSQL_PWD=hunter2", "MYSQL_PWD=<PASSWORD_1>"),
        (
            "Server=db;Uid=sa;Pwd=hunter2;",
            "Server=db;Uid=sa;Pwd=<PASSWORD_1>;",
        ),
    ]);
}

#[test]
fn password_keys_keep_placeholder_values() {
    check(&[
        ("password=", "password="),
        (r#"{"password":""}"#, r#"{"password":""}"#),
        ("password: true", "password: true"),
        ("password=False", "password=False"),
        ("password: null", "password: null"),
        ("password=None", "password=None"),
        ("password: nil", "password: nil"),
        ("password=********", "password=********"),
        ("PWD=/srv/app", "PWD=/srv/app"),
    ]);
}

#[test]
fn ambiguous_pass_words_keep_the_entropy_gate() {
    check(&[
        // A bare `pass` is as often a test tally as a password.
        ("pass: 42 fail: 0", "pass: 42 fail: 0"),
        ("pass=12", "pass=12"),
        (concat!("pass=Hk3Jd8Ws", "1Qz5Pm7R"), "pass=<SECRET_1>"),
        // `pass` inside a word is no key at all.
        (
            "bypass=enabled compass=northwest",
            "bypass=enabled compass=northwest",
        ),
        ("token_type=bearer", "token_type=bearer"),
    ]);
}

#[test]
fn a_known_secret_is_scrubbed_wherever_it_repeats() {
    check(&[
        (
            "DB_PASSWORD=Spring2026! retry Spring2026!\nlogin failed for Spring2026!",
            "DB_PASSWORD=<PASSWORD_1> retry <PASSWORD_1>\nlogin failed for <PASSWORD_1>",
        ),
        (
            concat!(
                "GITHUB_TOKEN=ghp_AbCdEf0123456789",
                "AbCdEf0123456789AbCd\nusing ghp_AbCdEf0123456789",
                "AbCdEf0123456789AbCd."
            ),
            "GITHUB_TOKEN=<TOKEN_1>\nusing <TOKEN_1>.",
        ),
        // Exact case, whole tokens only.
        (
            "password=Spring2026!\nspring2026! XSpring2026!",
            "password=<PASSWORD_1>\nspring2026! XSpring2026!",
        ),
        // A value too short to be told from prose stays put elsewhere.
        ("password=abc\nabc def", "password=<PASSWORD_1>\nabc def"),
        // So does a word-shaped one: it is scrubbed where it is a password.
        (
            "password=disabled\nfeature disabled",
            "password=<PASSWORD_1>\nfeature disabled",
        ),
    ]);
}

#[test]
fn a_keyed_value_cannot_start_with_a_closing_bracket() {
    check(&[(
        "-[SUUpdate outToken:]_block_invoke: done",
        "-[SUUpdate outToken:]_block_invoke: done",
    )]);
}

#[test]
fn credential_key_names_are_redacted() {
    check(&[
        (
            concat!("credentials=Hk3Jd8Ws", "1Qz5Pm7R"),
            "credentials=<SECRET_1>",
        ),
        (
            concat!("client_secret: Hk3Jd8Ws", "1Qz5Pm7R"),
            "client_secret: <SECRET_1>",
        ),
        (
            concat!("encryption_key=Hk3Jd8Ws", "1Qz5Pm7R"),
            "encryption_key=<SECRET_1>",
        ),
        (
            concat!("signing_key=Hk3Jd8Ws", "1Qz5Pm7R"),
            "signing_key=<SECRET_1>",
        ),
        (
            concat!(
                "session_id=Hk3Jd8Ws",
                "1Qz5Pm7R sessionid=Qm7Tz9Lw",
                "2Xc4Vb6N"
            ),
            "session_id=<SECRET_1> sessionid=<SECRET_2>",
        ),
        (
            concat!("X-Session-Id: Hk3Jd8Ws", "1Qz5Pm7R"),
            "X-Session-Id: <SECRET_1>",
        ),
        // A signature outranks the hex-digest keep.
        (
            concat!(
                "/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=fe5f80f77d5fa3beca038a248ff027d0",
                "445342fe2855ddc963176630326f1024&X-Amz-Expires=300"
            ),
            "/o?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=<SECRET_1>&X-Amz-Expires=300",
        ),
        (
            concat!(
                "/c/b?sv=2021-08-06&sr=b&sig=Zx9Yw8Vu7Ts6",
                "Rq5Po4Nm3%2BAbCd%3D"
            ),
            "/c/b?sv=2021-08-06&sr=b&sig=<SECRET_1>",
        ),
        (
            concat!(
                "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=Zx9Yw8Vu7Ts6",
                "Rq5Po4Nm3==;EndpointSuffix=core.windows.net"
            ),
            "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=<SECRET_1>;EndpointSuffix=core.windows.net",
        ),
        (
            "secret_name=prod/db/credentials",
            "secret_name=prod/db/credentials",
        ),
    ]);
}

#[test]
fn uuid_under_a_credential_key_is_a_credential() {
    check(&[
        (
            concat!(
                "//registry.npmjs.org/:_authToken=0a1b2c3d-",
                "4e5f-4a7b-8c9d-0e1f2a3b4c5d"
            ),
            "//registry.npmjs.org/:_authToken=<SECRET_1>",
        ),
        (
            concat!("HEROKU_API_KEY=0a1b2c3d-", "4e5f-4a7b-8c9d-0e1f2a3b4c5d"),
            "HEROKU_API_KEY=<SECRET_1>",
        ),
        // A SHA-shaped token is still a token.
        (
            concat!("token=95f2a31c4e8b2d1f0a9e", "8d7c6b5a4f3e2d1c0b9a"),
            "token=<SECRET_1>",
        ),
        // Diagnostic IDs under ordinary keys survive.
        (
            "request_id=7f3c2b1a-0e9d-4c7b-a5f4-e3d2c1b0a9f8 trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
            "request_id=7f3c2b1a-0e9d-4c7b-a5f4-e3d2c1b0a9f8 trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
        ),
    ]);
}

#[test]
fn keyed_authorization_keeps_its_scheme() {
    check(&[
        (
            r#"{"authorization":"Bearer Zq8vN2kLp4RxQm7Tz9Lw"}"#,
            r#"{"authorization":"Bearer <SECRET_1>"}"#,
        ),
        (
            r#"{"Authorization": "Token Zq8vN2kLp4RxQm7Tz9Lw", "ok": true}"#,
            r#"{"Authorization": "Token <SECRET_1>", "ok": true}"#,
        ),
    ]);
}

#[test]
fn keyed_cookie_values_are_redacted() {
    check(&[
        (
            r#"{"cookie":"_gh_sess=Qm7Tz9Lw2Xc4Vb6NHk3Jd8Ws1Qz5Pm7R; locale=en","user":"bob"}"#,
            r#"{"cookie":"_gh_sess=<TOKEN_1>; locale=en","user":"bob"}"#,
        ),
        (
            r#"{"set-cookie": "sid=Qm7Tz9Lw2Xc4Vb6N; Path=/"}"#,
            r#"{"set-cookie": "sid=<TOKEN_1>; Path=/"}"#,
        ),
    ]);
}

/// Laundering a JSON line leaves it a JSON line.
#[test]
fn json_line_stays_json() {
    check(&[
        // A header in a string ends with the string, not the line.
        (
            r#"{"out":"Cookie: sid=Qm7Tz9Lw2Xc4Vb6N","z":"tail"}"#,
            r#"{"out":"Cookie: sid=<TOKEN_1>","z":"tail"}"#,
        ),
        (
            r#"{"out":"Cookie: a=Qm7Tz9Lw2Xc4Vb6N\nb=Zq8vN2kLp4RxQm7T"}"#,
            r#"{"out":"Cookie: a=<TOKEN_1>\nb=Zq8vN2kLp4RxQm7T"}"#,
        ),
        // A key ending its string has no value there.
        (
            r#"{"out":"Password: ","z":1}"#,
            r#"{"out":"Password: ","z":1}"#,
        ),
        // A match never splits an escape.
        (r#"{"k":"xéops@dpep.io"}"#, r#"{"k":"xé<EMAIL_1>"}"#),
        (
            r#"{"k":"curl -u n:Zq8vN2kL\\Users\\alice\\\"x"}"#,
            r#"{"k":"curl -u n:<PASSWORD_1>\\\"x"}"#,
        ),
        (
            r#"{"k":"-----BEGIN RSA PRIVATE KEY-----}","z":1}"#,
            r#"{"k":"<PRIVATE_KEY>","z":1}"#,
        ),
        // Plain text keeps reading a header past a quote.
        (
            r#"Set-Cookie: sid="Qm7Tz9Lw2Xc4Vb6N"; Path=/"#,
            r#"Set-Cookie: sid="<TOKEN_1>"; Path=/"#,
        ),
    ]);
}

/// One header's pairs are read once, so a line of many headers stays linear.
#[test]
fn many_cookie_headers_on_one_line_stay_fast() {
    let line = "Cookie: a=bbbbbbbbbbbbb; ".repeat(10_000);
    let started = std::time::Instant::now();
    clean(&line);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn url_encoded_separators_are_keyed_values() {
    check(&[
        (
            concat!(
                "redirect=https%3A%2F%2Fx.io%2Fcb%3Faccess_token%3DZx9Yw8Vu7Ts6",
                "Rq5Po4Nm3"
            ),
            "redirect=https%3A%2F%2Fx.io%2Fcb%3Faccess_token%3D<SECRET_1>",
        ),
        (
            concat!("body: password%3dZx9Yw8Vu7Ts6", "Rq5Po4Nm3%26user%3Dbob"),
            "body: password%3d<PASSWORD_1>%26user%3Dbob",
        ),
        (
            concat!("api_key%3AZx9Yw8Vu7Ts6", "Rq5Po4Nm3"),
            "api_key%3A<SECRET_1>",
        ),
    ]);
}

#[test]
fn more_known_prefix_tokens_are_redacted() {
    check(&[
        (
            concat!("HF_TOKEN set: hf_AbCdEfGhIjKlMn", "OpQrStUvWxYz0123456789"),
            "HF_TOKEN set: <TOKEN_1>",
        ),
        (
            concat!(
                "upload with pypi-AgEIcHlwaS5vcmcCJDAwMDAw",
                "MDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMAACKlszLCJhYmMiXQ"
            ),
            "upload with <TOKEN_1>",
        ),
        (
            concat!(
                "doctl auth dop_v1_0123456789abcdef0123456789abcdef",
                "0123456789abcdef0123456789abcdef"
            ),
            "doctl auth <TOKEN_1>",
        ),
        (
            concat!(
                "shpat_1a2b3c4d5e6f",
                "7a8b9c0d1e2f3a4b5c6d ",
                "shpss_1a2b3c4d5e6f",
                "7a8b9c0d1e2f3a4b5c6e ",
                "shpca_1a2b3c4d5e6f",
                "7a8b9c0d1e2f3a4b5c6f ",
                "shppa_1a2b3c4d5e6f",
                "7a8b9c0d1e2f3a4b5c60"
            ),
            "<TOKEN_1> <TOKEN_2> <TOKEN_3> <TOKEN_4>",
        ),
        (
            concat!("mailgun key-3ax6xnjp29jd6fds", "4gc373sgvjxteol0"),
            "mailgun <TOKEN_1>",
        ),
        (
            concat!("twilio SK0123456789abcdef", "0123456789abcdef"),
            "twilio <TOKEN_1>",
        ),
        // Look-alikes stay.
        (
            "key-value-store-abcdefghij hf_hub_download",
            "key-value-store-abcdefghij hf_hub_download",
        ),
    ]);
}

#[test]
fn webhook_urls_redact_their_secret_path() {
    check(&[
        (
            concat!(
                "webhook_url=https://hooks.slack.com/services/T0000",
                "0000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
            ),
            "webhook_url=https://hooks.slack.com/services/<TOKEN_1>",
        ),
        (
            concat!(
                "POST https://discord.com/api/webhooks/123456789012345678/AbCdEfGhIjKl",
                "MnOpQrStUvWxYz0123456789 failed"
            ),
            "POST https://discord.com/api/webhooks/<TOKEN_1> failed",
        ),
    ]);
}

#[test]
fn space_separated_cli_flags_are_keyed_values() {
    check(&[
        (
            "mysql --password hunter2 -h db",
            "mysql --password <PASSWORD_1> -h db",
        ),
        ("deploy --db-pass hunter2", "deploy --db-pass <PASSWORD_1>"),
        (
            concat!(
                "gh --token Zx9Yw8Vu7Ts6",
                "Rq5Po4Nm3 --api-key Hk3Jd8Ws",
                "1Qz5Pm7R"
            ),
            "gh --token <SECRET_1> --api-key <SECRET_2>",
        ),
        (
            concat!(r#"run --secret "Zx9Yw8 Vu7Ts6"#, r#"Rq5Po4Nm3" -v"#),
            r#"run --secret "<SECRET_1>" -v"#,
        ),
        // The flag's value is the next word, never the next flag or a file flag.
        ("cli --password --verbose", "cli --password --verbose"),
        (
            "cli --token-file /etc/app/token",
            "cli --token-file /etc/app/token",
        ),
        // `mysql -pX` is too ambiguous with other tools' short flags.
        ("mysql -phunter2 -u root", "mysql -phunter2 -u root"),
    ]);
}

#[test]
fn curl_user_credentials_are_redacted() {
    check(&[
        (
            "curl -u alice:hunter2 https://api.example.com/v1",
            "curl -u <USER_1>:<PASSWORD_1> https://api.example.com/v1",
        ),
        (
            "curl -s --user 'deploy-bot:hunter2' https://api.example.com",
            "curl -s --user '<USER_1>:<PASSWORD_1>' https://api.example.com",
        ),
        // Other tools' `-u uid:gid` is not a credential.
        ("docker run -u 1000:1000 app", "docker run -u 1000:1000 app"),
    ]);
}

#[test]
fn netrc_lines_redact_password_and_login() {
    check(&[
        (
            "machine api.example.com login alice password hunter2",
            "machine api.example.com login <USER_1> password <PASSWORD_1>",
        ),
        (
            "default login anonymous password ''",
            "default login anonymous password ''",
        ),
    ]);
}

#[test]
fn xml_credential_elements_are_redacted() {
    check(&[
        (
            "<password>hunter2</password>",
            "<password><PASSWORD_1></password>",
        ),
        (
            concat!("<db><apiToken>Zx9Yw8Vu7Ts6", "Rq5Po4Nm3</apiToken></db>"),
            "<db><apiToken><SECRET_1></apiToken></db>",
        ),
        ("<token>short</token>", "<token>short</token>"),
    ]);
}

#[test]
fn aws_secret_beside_its_access_key_id_is_redacted() {
    check(&[
        (
            concat!(
                "AKIAIOSFODNN7ABCDEFG,wJalrXUtnFEMI/K7MDENG/",
                "bPxRfiCYABCDEFGKEY"
            ),
            "<TOKEN_1>,<SECRET_1>",
        ),
        (
            concat!(
                "zedd,,ASIAIOSFODNN7ABCDEFG,wJalrXUtnFEMI/K7MDENG/",
                "bPxRfiCYABCDEFGKEY"
            ),
            "zedd,,<TOKEN_1>,<SECRET_1>",
        ),
        // A git SHA is hex, never an AWS secret.
        (
            concat!(
                "AKIAIOSFODNN7ABCDEFG at 95f2a31c4e8b2d1f0a9e",
                "8d7c6b5a4f3e2d1c0b9a"
            ),
            "<TOKEN_1> at 95f2a31c4e8b2d1f0a9e8d7c6b5a4f3e2d1c0b9a",
        ),
    ]);
}

#[test]
fn percent_encoded_url_credentials_are_redacted() {
    check(&[
        (
            concat!(
                "url=https%3A%2F%2Falice%3AZx9Yw8Vu7Ts6",
                "Rq5Po4Nm3%40db.example.com"
            ),
            "url=https%3A%2F%2F<USER_1>%3A<PASSWORD_1>%40db.example.com",
        ),
        // The password runs to the last `%40` of the authority.
        (
            concat!(
                "next=postgres%3a%2f%2fapp%3ap%40",
                "ss%40db.example.com%2Fapp%40x"
            ),
            "next=postgres%3a%2f%2fapp%3a<PASSWORD_1>%40db.example.com%2Fapp%40x",
        ),
        // No credentials, nothing to redact.
        (
            "next=https%3A%2F%2Fdb.example.com%2Fa%3Ab",
            "next=https%3A%2F%2Fdb.example.com%2Fa%3Ab",
        ),
    ]);
}

// --- cli / output lane ---

#[test]
fn unterminated_private_key_ends_at_end_of_input() {
    let mut engine = Engine::new(Config::default());
    for line in [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEpAIBAAKCAQEA",
        "abcdef",
    ] {
        engine.process_line(line);
    }
    // The end reports the suppressed body lines and closes the block.
    assert_eq!(engine.private_key_start(), Some(1));
    assert_eq!(engine.finish(), Some(2));
    assert_eq!(engine.private_key_start(), None);
    assert_eq!(engine.finish(), None);
    let next = engine.process_line("mail ops@dpep.io");
    assert_eq!(next.output.as_deref(), Some("mail <EMAIL_1>"));
}

#[test]
fn report_breaks_secrets_down_by_subtype() {
    let input = concat!(
        "ops@dpep.io ghp_AbCdEf01234567",
        "89AbCdEf0123456789AbCd\n",
        "ghp_ZyXwVu01234567",
        "89AbCdEf0123456789AbCd password=Zq8vN2kL",
        "p4RxQm7T"
    );
    let (_, findings) = launder(Config::default(), input);
    let mut report = Report::new();
    report.record(&findings);
    assert_eq!(
        report.render(),
        concat!(
            "launder: 4 replacements\n",
            "  email   1\n",
            "  secret  3  (github 2, keyed 1)",
        )
    );

    let (_, one) = launder(Config::default(), "ops@dpep.io");
    let mut report = Report::new();
    report.record(&one);
    assert_eq!(report.render(), "launder: 1 replacement\n  email   1");
}

#[test]
fn dry_run_previews_each_replacement() {
    let input = concat!(
        "/Users/dpep/a.rs mail ops@dpep.io\n",
        "token ghp_AbCdEf01234567",
        "89AbCdEf0123456789AbCd\n",
        "nothing here"
    );
    assert_eq!(
        emit(Format::Preview, false, input),
        concat!(
            "1:1      path    /Users/dpep → ~\n",
            "1:23     email   ops@dpep.io → <EMAIL_1>\n",
            "2:7      secret  [github] → <TOKEN_1>\n",
        )
    );
}

#[test]
fn ndjson_writes_a_row_per_line_then_a_summary() {
    assert_eq!(
        emit(Format::Ndjson, false, "ok\nmail ops@dpep.io"),
        concat!(
            r#"{"line":1,"text":"ok","findings":[]}"#,
            "\n",
            r#"{"line":2,"text":"mail <EMAIL_1>","findings":[{"type":"email","col":6,"len":11,"replacement":"<EMAIL_1>"}]}"#,
            "\n",
            r#"{"summary":{"total":1,"by_type":{"email":1}}}"#,
            "\n",
        )
    );
}

#[test]
fn json_document_holds_the_ndjson_rows() {
    let input = "ok\nmail ops@dpep.io\n/Users/dpep/x";
    let doc: serde_json::Value = serde_json::from_str(&emit(Format::Json, true, input)).unwrap();
    let ndjson = emit(Format::Ndjson, true, input);
    let mut rows: Vec<serde_json::Value> = ndjson
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let tail = rows.pop().unwrap();
    assert_eq!(doc["lines"], serde_json::Value::Array(rows));
    assert_eq!(doc["summary"], tail["summary"]);
    assert_eq!(doc["lines"][1]["findings"][0]["original"], "ops@dpep.io");
}

#[test]
fn ndjson_text_reconstructs_the_laundered_output() {
    let input = concat!(
        "a ops@dpep.io\n",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY----- after\n",
        "b /Users/dpep/x"
    );
    let text: Vec<String> = emit(Format::Ndjson, false, input)
        .lines()
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["text"].as_str().map(str::to_string)
        })
        .collect();
    assert_eq!(text.join("\n") + "\n", emit(Format::Text, false, input));
}

fn with_terms(watch: &[&str], keep: &[&str]) -> Config {
    Config {
        watch: watch.iter().map(|s| s.to_string()).collect(),
        keep: keep.iter().map(|s| s.to_string()).collect(),
        ..Config::default()
    }
}

/// Like [`check`], under one config (a fresh engine per row).
fn check_with(cfg: impl Fn() -> Config, rows: &[(&str, &str)]) {
    let failures: Vec<String> = rows
        .iter()
        .filter_map(|&(input, expected)| {
            let got = launder(cfg(), input).0;
            (got != expected).then(|| {
                format!("  input:    {input:?}\n  expected: {expected:?}\n  got:      {got:?}")
            })
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn watch_scrubs_terms_and_whole_domains() {
    check_with(
        || with_terms(&["acme-corp.com", "Globex"], &[]),
        &[
            // A domain term takes its subdomains with it, in any case.
            (
                "deploy acme-corp.com, api.acme-corp.com and web-03.prod.ACME-CORP.com.",
                "deploy <HOST_1>, <HOST_2> and <HOST_3>.",
            ),
            ("https://api.acme-corp.com/v1", "https://<HOST_1>/v1"),
            ("ops@acme-corp.com", "<EMAIL_1>"),
            // Not a label boundary: a different domain.
            (
                "acme-corp.com.au notacme-corp.com",
                "acme-corp.com.au notacme-corp.com",
            ),
            // Other terms match whole words, in any case.
            (
                "GLOBEX billing: globex_api myglobex globex-eu",
                "<TERM_1> billing: globex_api myglobex <TERM_1>-eu",
            ),
        ],
    );
}

#[test]
fn watch_terms_are_scrubbed_whatever_only_and_except_say() {
    // The user named the term: --only / --except never turn it off.
    for (only, except) in [(None, Some("host")), (Some("path"), None)] {
        let cfg = Config {
            enabled: Config::resolve_types(only, except).unwrap(),
            ..with_terms(&["globex", "acme.com"], &[])
        };
        assert_eq!(
            launder(cfg, "globex acme.com").0,
            "<TERM_1> <HOST_1>",
            "{only:?} {except:?}"
        );
    }
}

#[test]
fn keep_leaves_the_term_alone_but_not_what_contains_it() {
    check_with(
        || with_terms(&[], &["8.8.8.8", "build.corp", "dpep"]),
        &[
            ("ip=8.8.8.8 from 8.8.4.4", "ip=8.8.8.8 from <IP_1>"),
            ("ssh build.corp", "ssh build.corp"),
            ("mail ops@build.corp", "mail <EMAIL_1>"),
            ("by dpep in /Users/dpep/x", "by dpep in ~/x"),
        ],
    );
}

#[test]
fn keep_does_not_spare_a_watched_subdomain() {
    check_with(
        || with_terms(&["acme-corp.com"], &["acme-corp.com"]),
        &[
            (
                "acme-corp.com via api.acme-corp.com",
                "acme-corp.com via <HOST_1>",
            ),
            ("mail ops@acme-corp.com", "mail <EMAIL_1>"),
        ],
    );
}

#[test]
fn keep_never_unredacts_a_secret() {
    let raw = concat!("Zq8vN2kL", "p4RxQm7T");
    let out = launder(with_terms(&[], &[raw]), &format!("password={raw}")).0;
    assert!(!out.contains(raw), "{out}");
}

#[test]
fn watchlist_matches_any_case() {
    let cfg = with_watchlist(&["zedd"], None, &["zedd-mbp"]);
    assert_eq!(
        launder(cfg, "User ZEDD logged in on Zedd-MBP").0,
        "User <USER_1> logged in on <HOST_1>"
    );
}

#[test]
fn only_a_home_owner_takes_the_tilde() {
    let input = concat!(
        "mongodb://alice:Zq8vN2kL",
        "p4Rx@db.example.com/prod\n",
        "/Users/jdoe/.kube/config\n",
        "/tmp/pytest-of-carol/x /home/dave/y\n",
        "login alice by jdoe"
    );
    // Logins and path-proven users number in the same space but don't claim
    // `~`; a login is scrubbed only where it logs in.
    assert_eq!(
        clean(input),
        concat!(
            "mongodb://<USER_1>:<PASSWORD_1>@db.example.com/prod\n",
            "~/.kube/config\n",
            "/tmp/pytest-of-<USER_3>/x <HOME_4>/y\n",
            "login alice by <USER_2>"
        )
    );
}

#[test]
fn only_and_except_apply_to_every_detectors_output() {
    let types = |only: Option<&str>, except: Option<&str>| Config {
        enabled: Config::resolve_types(only, except).unwrap(),
        ..Config::default()
    };
    // A URL login is found by the secrets detector but is a `user`.
    let url = concat!("https://alice:Zq8vN2kL", "p4Rx@db.example.com/x");
    assert_eq!(
        launder(types(None, Some("user")), url).0,
        "https://alice:<PASSWORD_1>@db.example.com/x"
    );
    // Secrets are scrubbed whatever the filter says.
    assert_eq!(
        launder(types(Some("user"), None), url).0,
        "https://<USER_1>:<PASSWORD_1>@db.example.com/x"
    );
}

#[test]
fn secrets_are_scrubbed_whatever_only_and_except_say() {
    let cfg = Config {
        enabled: Config::resolve_types(Some("email"), None).unwrap(),
        ..Config::default()
    };
    let token = concat!("ghp_AbCdEf0123456789", "AbCdEf0123456789AbCd");
    assert_eq!(
        launder(cfg, &format!("GITHUB_TOKEN={token} ops@dpep.io")).0,
        "GITHUB_TOKEN=<TOKEN_1> <EMAIL_1>"
    );
    let err = Config::resolve_types(None, Some("secret")).unwrap_err();
    assert!(err.to_string().contains("unknown type: secret"), "{err}");
    assert!(!launder::config::kind_names().contains("secret"));
}

// --- detection-model lane ---

#[test]
fn hex_run_inside_a_contact_does_not_keep_the_contact() {
    check(&[
        (
            "reply-to: bounces+1a2b3c4d5e@mail.example.com",
            "reply-to: <EMAIL_1>",
        ),
        ("contact: ops@cafebabe.io", "contact: <EMAIL_1>"),
        (
            "GET http://api-7d4b9c8f6d-x2k9q.svc.cluster.local/healthz",
            "GET http://<HOST_1>/healthz",
        ),
        (
            "host i-0abc123def4567.ec2.internal unreachable",
            "host <HOST_1> unreachable",
        ),
        // A kept ID beside a contact still survives.
        (
            "ops@acme.io deployed 95f2a31c",
            "<EMAIL_1> deployed 95f2a31c",
        ),
    ]);
}

#[test]
fn narrow_secret_inside_a_wider_one_redacts_the_whole() {
    check(&[
        (
            concat!(
                "Cookie: sess=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.",
                "c2lnbmF0dXJl%2Bm0reS3cretTail9x"
            ),
            "Cookie: sess=<JWT_1>",
        ),
        (
            concat!("token=ghp_abcdefghijklm", "nop1234%2Fsecret_tail_material"),
            "token=<TOKEN_1>",
        ),
        // The merged span is numbered by its own text, not its inner token's.
        (
            concat!(
                "Cookie: a=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl%2Btail9x; ",
                "b=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
            ),
            "Cookie: a=<JWT_1>; b=<JWT_2>",
        ),
    ]);
}

#[test]
fn overlapping_secrets_never_leave_one_raw() {
    check(&[
        // A token after the top member is not trimmed off with the run-on.
        (
            concat!(
                r#""secret":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"#,
                r#"; ghp_abcdefghijklmnopqrstuvwxyz0123456789""#
            ),
            r#""secret":"<JWT_1>""#,
        ),
        // Nor is a value whose own key comes after it.
        (
            concat!(
                r#""secret":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"#,
                r#";password=Qm7Tz9Lw2Xc4Vb6N""#
            ),
            r#""secret":"<JWT_1>""#,
        ),
        (
            concat!(
                "password=https://u:Zq8vN2kLp4Rx@db.example.com/x",
                "?token=Qm7Tz9Lw2Xc4Vb6N"
            ),
            "password=<PASSWORD_1>",
        ),
        // A token running into a private key is part of the key's span.
        (
            concat!(
                "sk-proj-Zq8vN2kLp4RxQm7TzY3w",
                "AbCd-----BEGIN RSA PRIVATE KEY-----"
            ),
            "<PRIVATE_KEY>",
        ),
        // Neighbours: run-on that is diagnostic text is still trimmed.
        (
            concat!("password=ghp_abcdefghijklm", "nop1234567890abcdef."),
            "password=<TOKEN_1>.",
        ),
        (
            "Authorization: Bearer Zq8vN2kLp4RxQm7T|grep x",
            "Authorization: Bearer <TOKEN_1>|grep x",
        ),
        (
            concat!("token=ghp_abcdefghijklm", "nop1234567890abcdef@hunter2"),
            "token=<TOKEN_1>",
        ),
        // A repeat of a password that ended at an escaped quote keeps the quote.
        (
            r#"token:Zq8vN2kL\"curl -u n:Zq8vN2kL\""#,
            r#"token:<SECRET_1>\"curl -u n:<PASSWORD_1>\""#,
        ),
        // A login naming a credential is no key, so nothing runs on to the
        // next URL.
        (
            concat!(
                "s|https://x-access-token:Zq8vN2kLp4Rx@github.com/dpep/x|",
                "https://oauth2:Qm7Tz9Lw2Xc4@github.com/dpep/x|"
            ),
            concat!(
                "s|https://x-access-token:<PASSWORD_1>@github.com/dpep/x|",
                "https://oauth2:<PASSWORD_2>@github.com/dpep/x|"
            ),
        ),
    ]);
}

/// A value read greedily under one key, seen again where a URL says where the
/// password ends, does not take the URL's host with it.
#[test]
fn repeated_greedy_value_stops_at_a_url_host() {
    check(&[
        (
            concat!(
                "--password Zq8vN2kLp4RxQm7T@db.example.com/path ",
                "https://user:Zq8vN2kLp4RxQm7T@db.example.com/path"
            ),
            "--password <PASSWORD_1> https://user:<PASSWORD_2>@db.example.com/path",
        ),
        (
            concat!(
                "https://user:AKIAZZZZYYYYXXXXWWWW@db.example.com/path ",
                "token=AKIAZZZZYYYYXXXXWWWW@db.example.com/path"
            ),
            "https://user:<TOKEN_1>@db.example.com/path token=<TOKEN_1>@db.example.com/path",
        ),
    ]);
}

#[test]
fn longer_dotted_number_run_is_not_an_ip() {
    check(&[
        ("oid 1.3.6.1.4.1.2021 walk", "oid 1.3.6.1.4.1.2021 walk"),
        (
            r#"RestoreVersion = "1.2.3.4.5""#,
            r#"RestoreVersion = "1.2.3.4.5""#,
        ),
        ("pkg 11.1.2.3.4 ok", "pkg 11.1.2.3.4 ok"),
        ("RestoreVersion = 8.8.8.8", "RestoreVersion = 8.8.8.8"),
        // A sentence-ending period and an address range are still addresses.
        ("connect to 8.8.8.8. then", "connect to <IP_1>. then"),
        ("range 203.0.113.9-203.0.113.20", "range <IP_1>-<IP_2>"),
    ]);
}

#[test]
fn short_keyed_secret_is_redacted_unless_it_reads_as_a_name() {
    check(&[
        ("token=7f3a9c1a", "token=<SECRET_1>"),
        ("api_key=48213377", "api_key=<SECRET_1>"),
        ("secret=a8Xk2pQ9", "secret=<SECRET_1>"),
        // A git SHA under a credential key is still a credential.
        (
            "token=95f2a31c4e8b2d1f0a9e8d7c6b5a4f3e2d1c0b9a",
            "token=<SECRET_1>",
        ),
        // Names, references and markers stay readable.
        ("secret=my_secret_name", "secret=my_secret_name"),
        ("secret_name=prod-db-creds", "secret_name=prod-db-creds"),
        ("token=REDACTED", "token=REDACTED"),
        ("token=GITHUB_TOKEN", "token=GITHUB_TOKEN"),
        (
            "token_provider=TokenProvider",
            "token_provider=TokenProvider",
        ),
        ("token=${GITHUB_TOKEN}", "token=${GITHUB_TOKEN}"),
        ("secret=/run/secrets/db", "secret=/run/secrets/db"),
        // A long number in a word, or a URL, can carry the secret.
        (
            r#""session":"sess_5f4e3d2c1b0a99887766554433221f0e""#,
            r#""session":"<SECRET_1>""#,
        ),
        (
            "Claude-Session: https://claude.ai/code/session_01KrB4sxBt6oYTCC",
            "Claude-Session: <SECRET_1>",
        ),
        ("secret=deploy_token_v2", "secret=deploy_token_v2"),
        (
            "session=2026-11-21T10:00:00Z",
            "session=2026-11-21T10:00:00Z",
        ),
    ]);
}

#[test]
fn lowercase_redaction_marker_is_not_a_secret() {
    check(&[
        (
            "[auth] HasSecureToken: <private> (F61F57F5-20FF-4032-B0F5-2AA647F3828D)",
            "[auth] HasSecureToken: <private> (F61F57F5-20FF-4032-B0F5-2AA647F3828D)",
        ),
        ("token=[filtered]", "token=[filtered]"),
        // Mixed letters and digits in brackets may be the secret itself.
        ("token=[a8xk2pq9]", "token=<SECRET_1>"),
    ]);
}

#[test]
fn one_password_gets_one_placeholder_wherever_it_appears() {
    check(&[
        (
            "DB_PASSWORD=letmein1 DATABASE_URL=postgres://app:letmein1@db/x",
            "DB_PASSWORD=<PASSWORD_1> DATABASE_URL=postgres://app:<PASSWORD_1>@db/x",
        ),
        (
            "machine db.example.com login alice password letmein1",
            "machine db.example.com login <USER_1> password <PASSWORD_1>",
        ),
        // Token words stay secrets.
        ("api_key=48213377", "api_key=<SECRET_1>"),
    ]);
}

#[test]
fn github_actions_add_mask_value_is_a_secret() {
    check(&[
        ("::add-mask::Zq8vN2kLp4Rx", "::add-mask::<SECRET_1>"),
        (
            r#"echo "::add-mask::hunter2""#,
            r#"echo "::add-mask::<SECRET_1>""#,
        ),
        // The runner's own echo is already masked.
        ("::add-mask::***", "::add-mask::***"),
    ]);
}

#[test]
fn docker_hub_pat_is_redacted() {
    check(&[(
        concat!(
            "echo dckr_pat_2YotnFZFEjr1",
            "zCsicMWpAA9xYz | docker login"
        ),
        "echo <TOKEN_1> | docker login",
    )]);
}

#[test]
fn docker_login_short_password_flag_is_redacted() {
    check(&[
        (
            "docker login -u alice -p Zq8vN2kLp4Rx registry.example.com",
            "docker login -u alice -p <PASSWORD_1> registry.example.com",
        ),
        ("docker login -p=hunter2", "docker login -p=<PASSWORD_1>"),
        // `-p` elsewhere is a port, a path, a profile…
        ("ssh -p 2222 host", "ssh -p 2222 host"),
        ("docker run -p 8080:80 nginx", "docker run -p 8080:80 nginx"),
    ]);
}

#[test]
fn token_in_the_login_position_is_a_secret() {
    check(&[
        (
            concat!(
                "curl -u Zx9qL2mN8pR4tV6w",
                "Y1bC3dF5gH7jK0aS: https://api.example.com"
            ),
            "curl -u <TOKEN_1>: https://api.example.com",
        ),
        (
            concat!(
                "curl --user Zx9qL2mN8pR4tV6w",
                "Y1bC3dF5gH7jK0aS: https://x.example.com"
            ),
            "curl --user <TOKEN_1>: https://x.example.com",
        ),
        (
            "git clone https://4f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a@github.com/o/r.git",
            "git clone https://<TOKEN_1>@github.com/o/r.git",
        ),
        (
            concat!(
                "https://Zx9qL2mN8pR4tV6w",
                "Y1bC3dF5gH7jK0aS@api.example.com/x"
            ),
            "https://<TOKEN_1>@api.example.com/x",
        ),
        (
            "SENTRY_DSN=https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/456",
            "SENTRY_DSN=https://<TOKEN_1>@o123.ingest.sentry.io/456",
        ),
        (
            concat!(
                "machine api.example.com login Zx9qL2mN8pR4tV6w",
                "Y1bC3dF5gH7jK0aS password hunter2"
            ),
            "machine api.example.com login <TOKEN_1> password <PASSWORD_1>",
        ),
        // A plain login is a user, not a token.
        (
            "git clone https://alice@github.com/o/r.git",
            "git clone https://<EMAIL_1>/o/r.git",
        ),
        (
            "curl -u alice:hunter2 https://x.example.com",
            "curl -u <USER_1>:<PASSWORD_1> https://x.example.com",
        ),
        (
            "postgres://svc_orders_reader:hunter2@db.example.com/app",
            "postgres://<USER_1>:<PASSWORD_1>@db.example.com/app",
        ),
    ]);
}

// --- hunt r2 fix lane: engine / cli / input ---

#[test]
fn text_after_a_private_key_end_marker_is_scanned() {
    let input = concat!(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n",
        "-----END RSA PRIVATE KEY----- password=hunter2xyz token=ghp_",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa /home/zedd/x"
    );
    let (out, findings) = launder(Config::default(), input);
    assert_eq!(
        out,
        "<PRIVATE_KEY>\n password=<PASSWORD_1> token=<TOKEN_1> ~/x"
    );
    // Columns index the original line, END marker included.
    let token = findings
        .iter()
        .find(|f| f.subtype == Some("github"))
        .unwrap();
    assert_eq!((token.line, token.col), (3, 57));
}

#[test]
fn a_login_is_scrubbed_only_where_it_logs_in() {
    // A service or database login is often also a table, schema, or company
    // name; scrubbing it everywhere mangles the rest of the log.
    let input = concat!(
        "DATABASE_URL=postgres://orders:s3cr3",
        "tpw@10.0.0.5:5432/orders\n",
        "ERROR orders: relation \"orders\" does not exist\n",
        "curl -u northwind:Zq8vN2kL",
        "p4Rx https://northwind-labs.com"
    );
    assert_eq!(
        clean(input),
        concat!(
            "DATABASE_URL=postgres://<USER_1>:<PASSWORD_1>@10.0.0.5:5432/orders\n",
            "ERROR orders: relation \"orders\" does not exist\n",
            "curl -u <USER_2>:<PASSWORD_2> https://northwind-labs.com"
        )
    );
}

#[test]
fn ci_runner_homes_are_system_paths() {
    check(&[
        (
            "/home/runner/work/app/app/src/main.rs:3",
            "/home/runner/work/app/app/src/main.rs:3",
        ),
        (
            "/Users/runner/work/app/app/src/main.rs:3",
            "/Users/runner/work/app/app/src/main.rs:3",
        ),
    ]);
}

#[test]
fn only_a_domain_shaped_watch_term_is_a_domain() {
    let cfg = with_terms(&["a.b*c", "acme.com"], &[]);
    assert_eq!(
        launder(cfg, "x a.b*c y web.acme.com").0,
        "x <TERM_1> y <HOST_1>"
    );
}

#[test]
fn watch_terms_match_any_case_beyond_ascii() {
    let cfg = || with_terms(&["zoë", "ÅSA"], &[]);
    check_with(
        cfg,
        &[("Zoë ZOË zoë åsa", "<TERM_1> <TERM_1> <TERM_1> <TERM_2>")],
    );
    // A case pair of different byte lengths still leaves offsets intact.
    check_with(cfg, &[("İ ZOË ops@dpep.io", "İ <TERM_1> <EMAIL_1>")]);
}

// --- freeze round: hunt r3 fixes ---

#[test]
fn a_secret_that_starts_like_a_reference_is_redacted() {
    check(&[
        (
            concat!(
                "aws_secret_access_key = /K7MDENGbPxRfiCYw",
                "JalrXUtnFEMIABCDEFGKEY"
            ),
            "aws_secret_access_key = <SECRET_1>",
        ),
        (
            concat!(
                "AccountName=acct;AccountKey=/Zx9Yw8Vu7Ts6Rq5Po4Nm3",
                "Lk2Ji1AbCdEfGhIjKlMnOp==;EndpointSuffix=core.windows.net"
            ),
            "AccountName=acct;AccountKey=<SECRET_1>;EndpointSuffix=core.windows.net",
        ),
        (
            concat!(
                "https://x.blob.core.windows.net/c/b?sp=r&sig=%2FZx9Yw8Vu7Ts6",
                "Rq5Po4Nm3Lk2Ji1AbCdEf%3D"
            ),
            "https://x.blob.core.windows.net/c/b?sp=r&sig=<SECRET_1>",
        ),
        (
            concat!(
                "GET /cb?access_token=%2Fabc9Yw8Vu7Ts6",
                "Rq5Po4Nm3Lk2Ji1 HTTP/1.1"
            ),
            "GET /cb?access_token=<SECRET_1> HTTP/1.1",
        ),
        (
            concat!("X-Api-Key: /9f8e7d6c5b4a3928", "1706f5e4d3c2b1a0"),
            "X-Api-Key: <SECRET_1>",
        ),
        (
            concat!(
                r#""client_secret": ".Zx9Yw8Vu7Ts6Rq5Po"#,
                r#"4Nm3Lk2Ji1AbCdEf""#
            ),
            r#""client_secret": "<SECRET_1>""#,
        ),
        (
            concat!("api_key=$Zx9Yw8Vu7Ts6", "Rq5Po4Nm3Lk2"),
            "api_key=<SECRET_1>",
        ),
        // Real references stay readable.
        ("secret=/etc/app/secret.pem", "secret=/etc/app/secret.pem"),
        ("secret=../config/master.key", "secret=../config/master.key"),
        ("token=$GITHUB_TOKEN", "token=$GITHUB_TOKEN"),
        ("secret=${DB_PASSWORD}", "secret=${DB_PASSWORD}"),
        ("key=%APPDATA%", "key=%APPDATA%"),
        ("api_key=%APPDATA%", "api_key=%APPDATA%"),
        ("token={{ secrets.TOKEN }}", "token={{ secrets.TOKEN }}"),
        ("token={{secrets.TOKEN}}", "token={{secrets.TOKEN}}"),
        ("secret=.env.production", "secret=.env.production"),
    ]);
}

#[test]
fn a_keyed_token_keeps_its_number_and_the_text_after_it() {
    check(&[
        (
            concat!(
                "GITHUB_TOKEN=ghp_aaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaa token=ghp_aaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaa:42"
            ),
            "GITHUB_TOKEN=<TOKEN_1> token=<TOKEN_1>:42",
        ),
        (
            concat!("set token=ghp_aaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaa."),
            "set token=<TOKEN_1>.",
        ),
        (
            concat!("api_key=sk_live_aaaaaaaa", "aaaaaaaaaaaaaaaa|grep x"),
            "api_key=<TOKEN_1>|grep x",
        ),
        (
            concat!(
                "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
                "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U:42 at /home/zedd/app/x.rb:42"
            ),
            "token=<JWT_1>:42 at ~/app/x.rb:42",
        ),
        // More secret material after the token is still part of the secret.
        (
            concat!(
                "token=ghp_aaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaa:Zx9Yw8Vu7Ts6Rq5Po4Nm3"
            ),
            "token=<TOKEN_1>",
        ),
        // A short or word-shaped tail can still be secret material.
        (
            concat!(
                "password=ghp_aaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaa:hunter2"
            ),
            "password=<TOKEN_1>",
        ),
        (
            concat!("api_key=AKIAIOSFODNN7ABC", "DEFG:wJalrXU"),
            "api_key=<TOKEN_1>",
        ),
        (
            concat!(
                "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
                "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U.Zx9Q"
            ),
            "token=<JWT_1>",
        ),
        (
            concat!(
                "token=ghp_aaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaa:abcdefghijklmnopqrstuv"
            ),
            "token=<TOKEN_1>",
        ),
        (
            concat!(
                "token=ghp_aaaaaaaaaaaaaaaa",
                "aaaaaaaaaaaaaaaaaaaa.Zx9Yw8Vu7Ts6Rq5Po4Nm3"
            ),
            "token=<TOKEN_1>",
        ),
    ]);
}

#[test]
fn a_long_one_word_letter_run_is_a_secret() {
    check(&[
        (
            concat!("api_key=qwertyuiop", "asdfghjklzxcvb"),
            "api_key=<SECRET_1>",
        ),
        (
            concat!("SECRET_KEY=QWERTYUIOP", "ASDFGHJKLZXCVB"),
            "SECRET_KEY=<SECRET_1>",
        ),
        (
            concat!("secret_key=Zx9Yw8Vu7Ts6", "Rq5Po4Nm3Lk2"),
            "secret_key=<SECRET_1>",
        ),
        (
            concat!("secret_key=$Zx9Yw8Vu7Ts6", "Rq5Po4Nm3Lk2"),
            "secret_key=<SECRET_1>",
        ),
        // A shorter word, or several, is a name.
        ("token=placeholder", "token=placeholder"),
        ("token=GITHUB_TOKEN", "token=GITHUB_TOKEN"),
        (
            "secret=my_long_secret_name_here",
            "secret=my_long_secret_name_here",
        ),
        ("secret_key=SECRET_KEY_BASE", "secret_key=SECRET_KEY_BASE"),
    ]);
}

#[test]
fn an_app_specific_password_is_a_secret() {
    check(&[
        ("token=abcd-efgh-ijkl-mnop", "token=<SECRET_1>"),
        (
            "secret=user-profile-cache-key",
            "secret=user-profile-cache-key",
        ),
        ("secret=abcd-efgh-ijkl", "secret=abcd-efgh-ijkl"),
    ]);
}

#[test]
fn dashed_digit_groups_are_a_key_not_a_date() {
    check(&[
        ("secret: 1234-5678-9012-3456", "secret: <SECRET_1>"),
        // Dates, times and versions stay readable.
        ("token=2026-11-21", "token=2026-11-21"),
        ("token=21.11.2026", "token=21.11.2026"),
        (
            "session=2026-11-21T10:00:00.123+00:00",
            "session=2026-11-21T10:00:00.123+00:00",
        ),
        ("token=10:00:00.123Z", "token=10:00:00.123Z"),
        ("token=10.15.7.1", "token=10.15.7.1"),
        // The nil UUID stands in for no session.
        (
            "SessionID: 00000000-0000-0000-0000-000000000000",
            "SessionID: 00000000-0000-0000-0000-000000000000",
        ),
    ]);
}

#[test]
fn version_is_a_word_not_any_ending() {
    check(&[
        ("conversion 8.8.4.4", "conversion <IP_1>"),
        ("inversion=8.8.4.4", "inversion=<IP_1>"),
        ("app_version=1.2.3.4", "app_version=1.2.3.4"),
        ("APP_VERSION: 1.2.3.4", "APP_VERSION: 1.2.3.4"),
        ("RestoreVersion = 8.8.8.8", "RestoreVersion = 8.8.8.8"),
        ("ver 1.2.3.4", "ver 1.2.3.4"),
    ]);
}

// --- credential values from the environment ---

/// Fabricated credentials, as the environment would hold them.
const ENV_HEX: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c";
const ENV_GHP: &str = concat!("ghp_Zq8vN2kLp4Rx", "Qm7TzY3wAbCdEf0123456789");

fn with_env() -> Config {
    Config {
        env: launder::detect::env::EnvSecrets::from_vars(
            [
                ("GITHUB_TOKEN", ENV_HEX),
                ("HOMEBREW_GITHUB_API_TOKEN", ENV_HEX),
                ("GH_ENTERPRISE_TOKEN", ENV_GHP),
                ("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCY"),
                // A credential name holding no secret: left alone.
                ("TOKENIZERS_PARALLELISM", "false"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string())),
        ),
        ..Config::default()
    }
}

#[test]
fn env_scrubs_credential_values_by_name() {
    let hex = ENV_HEX;
    let ghp = ENV_GHP;
    let rows = [
        // A bare hex token reads as a commit SHA by shape; its value proves it.
        (
            format!("printenv: {hex}"),
            "printenv: <GITHUB_TOKEN>".to_string(),
        ),
        // A real SHA is kept: it equals no credential.
        (
            "commit 89abcdef0123456789abcdef0123456789abcdef".to_string(),
            "commit 89abcdef0123456789abcdef0123456789abcdef".to_string(),
        ),
        // Two variables share a value: named for the first, in name order.
        (
            format!("HOMEBREW_GITHUB_API_TOKEN={hex}"),
            "HOMEBREW_GITHUB_API_TOKEN=<GITHUB_TOKEN>".to_string(),
        ),
        // A token the shape rules catch is named for its variable instead.
        (
            format!("Authorization: Bearer {ghp}"),
            "Authorization: Bearer <GH_ENTERPRISE_TOKEN>".to_string(),
        ),
        (
            format!("git clone https://oauth2:{hex}@github.com/dpep/x"),
            "git clone https://oauth2:<GITHUB_TOKEN>@github.com/dpep/x".to_string(),
        ),
        (
            format!(r#"{{"env":{{"GITHUB_TOKEN":"{hex}","TOKENIZERS_PARALLELISM":"false"}}}}"#),
            r#"{"env":{"GITHUB_TOKEN":"<GITHUB_TOKEN>","TOKENIZERS_PARALLELISM":"false"}}"#
                .to_string(),
        ),
        // Inside a longer run of characters, and URL-encoded.
        (
            format!("blob:{hex}xyz"),
            "blob:<GITHUB_TOKEN>xyz".to_string(),
        ),
        (
            "GET /s3?sig=wJalrXUtnFEMI%2FK7MDENG%2BbPxRfiCY&x=1".to_string(),
            "GET /s3?sig=<AWS_SECRET_ACCESS_KEY>&x=1".to_string(),
        ),
    ];
    let failures: Vec<String> = rows
        .iter()
        .filter_map(|(input, expected)| {
            let got = launder(with_env(), input).0;
            (&got != expected).then(|| format!("  expected: {expected:?}\n  got:      {got:?}"))
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The library reads no environment unless told to; the CLI always does.
#[test]
fn env_is_empty_in_the_default_config() {
    let input = format!("printenv: {ENV_HEX}");
    assert_eq!(clean(&input), input);
}

#[test]
fn env_value_inside_a_wider_secret_scrubs_the_whole_token() {
    // The variable holds part of a longer token: the union goes, named for its
    // shape, since `<PARTIAL_TOKEN>` would claim it was the variable's value.
    let cfg = || Config {
        env: launder::detect::env::EnvSecrets::from_vars([
            (
                "PARTIAL_TOKEN".to_string(),
                "Zq8vN2kLp4RxQm7TzY3w".to_string(),
            ),
            ("LEFT_TOKEN".to_string(), "a1B2c3D4e5F6g7H8i9J0".to_string()),
            (
                "RIGHT_TOKEN".to_string(),
                "g7H8i9J0k1L2m3N4o5P6".to_string(),
            ),
        ]),
        ..Config::default()
    };
    let token = concat!("ghp_Zq8vN2kLp4Rx", "Qm7TzY3wAbCdEf0123456789");
    let input = format!("t {token}\nv Zq8vN2kLp4RxQm7TzY3w\nw a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6");
    assert_eq!(
        launder(cfg(), &input).0,
        "t <TOKEN_1>\nv <PARTIAL_TOKEN>\nw <TOKEN_2>"
    );
}

#[test]
fn env_values_never_reach_any_output() {
    let input = format!("a {ENV_HEX}\nb {ENV_GHP}\nc {ENV_HEX}");
    for format in [Format::Text, Format::Preview, Format::Json, Format::Ndjson] {
        for with_originals in [false, true] {
            let mut engine = Engine::new(with_env());
            let mut report = Report::new();
            let mut buf = Vec::new();
            let mut emitter = Emitter::new(&mut buf, format, with_originals);
            for line in input.lines() {
                let r = engine.process_line(line);
                report.record(&r.findings);
                emitter.line(&r).unwrap();
            }
            emitter.finish(&report).unwrap();
            let out = String::from_utf8(buf).unwrap();
            for secret in [ENV_HEX, ENV_GHP] {
                assert!(
                    !out.contains(secret),
                    "{format:?} (with_originals={with_originals}) leaked:\n{out}"
                );
            }
            assert!(out.contains("<GITHUB_TOKEN>"), "{format:?}:\n{out}");
        }
    }
}

#[test]
fn a_secret_marked_fake_is_kept() {
    check(&[
        (
            concat!("t ghp_FAKE", "0123456789abcdefABCDEF0123456789ab"),
            concat!("t ghp_FAKE", "0123456789abcdefABCDEF0123456789ab"),
        ),
        (
            concat!("t ghp_Fake", "0123456789abcdefABCDEF0123456789ab"),
            concat!("t ghp_Fake", "0123456789abcdefABCDEF0123456789ab"),
        ),
        (
            concat!("k AKIAIOSFODNN7", "EXAMPLE"),
            concat!("k AKIAIOSFODNN7", "EXAMPLE"),
        ),
        ("password=dummy-pass-123", "password=dummy-pass-123"),
        (
            "api_key: \"my_fake_api_key_000\"",
            "api_key: \"my_fake_api_key_000\"",
        ),
        // Mixed case is chance, not a marker.
        (
            concat!("t ghp_fAkE", "0123456789abcdefABCDEF0123456789ab"),
            "t <TOKEN_1>",
        ),
        ("password=hunter2hunter2", "password=<PASSWORD_1>"),
    ]);
}

#[test]
fn an_environment_value_is_scrubbed_even_when_marked_fake() {
    let cfg = Config {
        env: launder::detect::env::EnvSecrets::from_vars([(
            "DEMO_TOKEN".to_string(),
            "fake0123456789abcdef0123456789abcdef".to_string(),
        )]),
        ..Config::default()
    };
    let (out, _) = launder(cfg, "v fake0123456789abcdef0123456789abcdef");
    assert_eq!(out, "v <DEMO_TOKEN>");
}

#[test]
fn a_marker_is_a_word_in_one_case_and_not_a_domain() {
    use launder::detect::secrets::is_marked_fake;
    for kept in [
        "FAKE",
        "fake",
        "Fake",
        "my-dummy-key",
        "EXAMPLEKEY",
        "Example",
    ] {
        assert!(is_marked_fake(kept), "{kept}");
    }
    for scrubbed in ["fAkE", "dUMMY", "api.example.com", "Example.org", "f4k3"] {
        assert!(!is_marked_fake(scrubbed), "{scrubbed}");
    }
}

#[test]
fn laundered_output_launders_to_itself() {
    let input = concat!(
        "https://x-access-token:s3cr3tPassw0rd99@github.com/dpep/x\n",
        "curl -u alice:s3cr3tPassw0rd99 https://h\n",
        "t ghp_Q7m2Xk9L",
        "p4Rz8Wv1TnAbCdEf0123456789\n",
        "u https://x-access-token:<PASSWORD>@github.com/dpep/x\n",
        "Authorization: Bearer s3cr3tT0kenValue99\n",
        "curl -H 'Proxy-Authorization: Basic <SECRET>'"
    );
    let once = clean(input);
    assert_eq!(clean(&once), once);
    assert!(once.contains("u https://x-access-token:<PASSWORD>@github.com/dpep/x\n"));
    assert!(once.contains("Authorization: Bearer <TOKEN_"), "{once}");
    assert!(once.ends_with("curl -H 'Proxy-Authorization: Basic <SECRET>'"));
}

/// Lines that hold no secret: each comes back as is.
fn check_unchanged(rows: &[&str]) {
    for row in rows {
        assert_eq!(clean(row), *row);
    }
}

#[test]
fn code_under_a_token_key_is_not_a_secret() {
    check_unchanged(&[
        "left_token = left_ref_bracket(node, tokens)",
        "left_token = left_ref_bracket(node, tokens)\ndef left_ref_bracket(node, tokens)",
        "token = find_item(a)",
        "token = SecureRandom.hex(16)",
        "token = items[index_a]",
        "token = @lexer.next_token!(1)",
        "let token = self.tokens[self.pos + 1];",
        "const token = document.getElementById(id)",
        "token = base64_decode(value)",
        // A path of names, with no call.
        "token = Token::STRING",
        "token = this.currentToken;",
        "token = lexer&.peekToken",
        "BEGIN_TOKEN = :tSTRING_BEG",
        "signature = [scope(node), node.method_name, arguments].join",
        "cached_signature = [project_index, computed]",
        // A literal argument that is a name, a URL or prose.
        r#"token = request.headers["X-Auth-Token"]"#,
        r#"token = client.post("https://auth.dpep.io/oauth/token")"#,
        r#"token = parser.expect("closing bracket 1")"#,
        // Regexp literals.
        "CONTENT_TOKEN = %r{[A-Za-z]+/[A-Za-z]+|all}.freeze",
        "TOKEN = /[A-Za-z]+[0-9]+/.freeze",
        "const TOKEN = /^[a-z]+[0-9]*$/gi;",
    ]);
}

#[test]
fn a_secret_inside_code_is_redacted() {
    check(&[
        (
            concat!(r#"token = decode("Hk3Jd8Ws"#, r#"1Qz5Pm7R")"#),
            r#"token = decode("<SECRET_1>")"#,
        ),
        (
            concat!(
                r#"token = Vault.decode(env, "Hk3Jd8Ws"#,
                r#"1Qz5Pm7R", 'x')"#
            ),
            r#"token = Vault.decode(env, "<SECRET_1>", 'x')"#,
        ),
        (
            concat!(r#"{"src":"token = decode(\"Hk3Jd8Ws"#, r#"1Qz5Pm7R\")"}"#),
            r#"{"src":"token = decode(\"<SECRET_1>\")"}"#,
        ),
        (
            concat!("token = decode(Hk3Jd8Ws", "1Qz5Pm7R)"),
            "token = <SECRET_1>",
        ),
        (
            concat!("token = decode(ghp_abcdefghijklm", "nop1234)"),
            "token = <TOKEN_1>)",
        ),
    ]);
}

#[test]
fn a_secret_with_brackets_or_slashes_is_not_code() {
    check(&[
        // Django's SECRET_KEY alphabet.
        (
            concat!("SECRET_KEY=kfz(3k$8n^2w", "q-v7)h@x1m"),
            "SECRET_KEY=<SECRET_1>",
        ),
        (
            concat!("SECRET_KEY=kfz(3k8n2w", "qv7\nsent kfz(3k8n2w", "qv7"),
            "SECRET_KEY=<SECRET_1>\nsent <SECRET_1>",
        ),
        (
            concat!("api_key=/Zq8vN2kLp4", "RxQm7/TzY3"),
            "api_key=<SECRET_1>",
        ),
        // Brackets that don't nest are not code.
        (concat!("token=Uk[LAq(wm", "]ciIKm"), "token=<SECRET_1>"),
        // A quoted value is a string, whatever it looks like.
        (r#"token = "find_item(a)""#, r#"token = "<SECRET_1>""#),
        // A password is redacted whatever its shape.
        ("password = find_item(a)", "password = <PASSWORD_1>"),
        // The value stops mid-expression, so it is not scrubbed elsewhere.
        (
            "password = find_item(a, b)\ndef find_item(a, b)",
            "password = <PASSWORD_1>, b)\ndef find_item(a, b)",
        ),
    ]);
}

#[test]
fn types_references_and_patterns_are_not_secrets() {
    check_unchanged(&[
        // Rust and TypeScript types and paths.
        "token: Option<String>,",
        "token: Option<Token![;]>,",
        "session: &HpkePrivateKey,",
        "session_id: SessionId,",
        "let t = Token::Punct(x);",
        "use token::parse::ParseSess;",
        "parse(Token::ZeroOrMore)?;",
        "handle(token: Paren::default())?;",
        "signature = this.#signatures[i];",
        "authkey=self._authkey)",
        "signature = Crypto.md5",
        // Templates, a heredoc and patterns in a string.
        "GITHUB_TOKEN: ${{secrets.GITHUB_TOKEN}}",
        r#"token: "${{ secrets.DEPLOY_TOKEN_2 }}""#,
        r##"token = "#{user.id}""##,
        "'auth' => <<-SOURCE",
        r"TOKEN = '(?<token>[[:alnum:]\-_]+)'",
        // Prose.
        r#"client_secret: "The verification token used for incoming requests.""#,
        r#"token: "Токен подтверждения, используемый для запросов""#,
        // `pwd` is as often a directory, and `_pass` a verb.
        "pwd = PathUtil.pwd",
        "@config_for_pwd = options[:config_store].for_pwd",
        "range_to_pass = callback_argument(range)",
    ]);
}

#[test]
fn a_secret_that_resembles_a_type_or_prose_is_redacted() {
    check(&[
        (
            concat!("token::Zq8vN2kL", "p4RxQm7TzY3w"),
            "token:<SECRET_1>",
        ),
        (concat!("token::aQdXmRtW", "bKzLpVnC"), "token:<SECRET_1>"),
        (concat!("token=:aQdXmRtW", "bKzLpVnC"), "token=<SECRET_1>"),
        (
            concat!("token=Ab<Zq8vN2kL", "p4RxQm7TzY3w>"),
            "token=<SECRET_1>",
        ),
        (
            concat!(
                r#"secret: "abandon ability able "#,
                r#"about above absent""#
            ),
            r#"secret: "<SECRET_1>""#,
        ),
        (
            concat!(r#"secret: "My key is Zq8vN2kL"#, r#"p4RxQm7T.""#),
            r#"secret: "<SECRET_1>""#,
        ),
        // Config, not source: no spaces around `=`, or no call.
        ("DB_PASS=find(me)", "DB_PASS=<PASSWORD_1>"),
        ("pwd = summer.rain", "pwd = <PASSWORD_1>"),
        ("password = PathUtil.pwd", "password = <PASSWORD_1>"),
    ]);
}

#[test]
fn a_human_chosen_secret_is_not_code_or_prose() {
    check(&[
        // INI files put spaces around `=` too.
        ("db_pass = SunnyMonday", "db_pass = <PASSWORD_1>"),
        ("smtp_pass = Summer.Rain42", "smtp_pass = <PASSWORD_1>"),
        ("pwd = Winter(2024)", "pwd = <PASSWORD_1>"),
        ("client_secret: Summer.Rain42", "client_secret: <SECRET_1>"),
        ("X-Api-Key: Winter(2024)", "X-Api-Key: <SECRET_1>"),
        ("api_key=Winter[12]!", "api_key=<SECRET_1>"),
        // Recovery phrases, grouped keys and passphrases.
        (
            r#"secret: "Abandon ability able about above absent, absorb abstract absurd abuse access accident.""#,
            r#"secret: "<SECRET_1>""#,
        ),
        (
            concat!(r#"secret: "JBSW YDPE "#, r#"HPKP XPQR""#),
            r#"secret: "<SECRET_1>""#,
        ),
        (
            concat!(r#"secret: "admin / Winter"#, r#"2024!""#),
            r#"secret: "<SECRET_1>""#,
        ),
        // A pattern or template around a real value.
        (
            concat!("token = \"#{x || 'Hk3Jd8Ws", "1Qz5Pm7R'}\""),
            "token = \"<SECRET_1>\"",
        ),
        (
            concat!("token: ${{x||Hk3Jd8Ws", "1Qz5Pm7R}}"),
            "token: <SECRET_1>",
        ),
        (
            concat!("token: \"[a-z]+Hk3Jd8Ws", "1Qz5Pm7R\""),
            "token: \"<SECRET_1>\"",
        ),
        // A debug dump wraps the value in its type.
        (
            concat!("token=AccessToken(value=aQdXmRtW", "bKzLpVnC)"),
            "token=<SECRET_1>",
        ),
        // A bracket in a password, and an unrelated one after it.
        (
            concat!("password=Kq(7vPz2mX (attempt 1)\nsent Kq(7vPz", "2mX"),
            "password=<PASSWORD_1> (attempt 1)\nsent <PASSWORD_1>",
        ),
        (
            "password=Summer.Rain42\nsent Summer.Rain42",
            "password=<PASSWORD_1>\nsent <PASSWORD_1>",
        ),
    ]);
}

#[test]
fn rust_paths_after_a_credential_word_are_not_secrets() {
    check_unchanged(&[
        "use crate::token::{Tokens, TokenIterWithContext};",
        "use session::{SessionManager, local::LocalSession};",
        "/// See [`session::list_rights`] for the command.",
        "/// Any `token::WithoutRuntime`, by name.",
        "let token = input.parse::<Token![struct]>()?;",
    ]);
    check(&[
        (concat!("token::{Zq8vN2kL", "p4RxQm7T}"), "token:<SECRET_1>"),
        (concat!("token::aQdXmRtW", "bKzLpVnC`"), "token:<SECRET_1>"),
        (
            concat!("token = input.parse::<Zq8vN2kL", "p4RxQm7T>()"),
            "token = <SECRET_1>",
        ),
    ]);
}
