# Changelog

Notable changes to `launder`. The CLI surface — flags, output text, JSON shape,
exit codes — is the public API.

Entries from 0.1.0 to 0.1.5 are reconstructed from tags and commit messages, so
they summarise what shipped rather than every commit.

## 0.3.5 — 2027-01-01

### Fixed
- Rust paths after a token or session module are kept: `token::{A, B}`, a
  turbofish (`input.parse::<Token![struct]>()`), and a path in backticks.

## 0.3.4 — 2027-01-01

### Fixed
- Source code under a token, secret or key word is kept: a call or index
  (`left_token = left_ref_bracket(node, tokens)`), a path of names
  (`token = Token::STRING`), a type (`token: Option<String>`), a symbol, a
  regexp, a heredoc opener, or a template (`${{ secrets.X }}`). So is a quoted
  sentence. An unquoted secret made only of words and
  brackets (`token=correct_horse(1`) is now kept too; quote it to have it
  scrubbed.
- Code assigned to a `pwd` or `…_pass` variable is kept: `pwd = Dir.pwd`.
  `password`, `passwd` and `passphrase` still scrub any value.
- A secret quoted inside a call is scrubbed: `token = decode("…")`.
- A piece of code scrubbed under a password word (`password = foo(a, b)`) is
  scrubbed there only, not everywhere it appears.

## 0.3.3 — 2026-12-26

### Fixed
- An `Authorization` header whose value is already a placeholder keeps its
  scheme: `Authorization: Bearer <TOKEN>` no longer becomes
  `Authorization: <TOKEN_1> <TOKEN>`.

## 0.3.2 — 2026-12-26

### Fixed
- Laundered text launders to itself: a placeholder in a URL or `curl -u`
  login (`https://x-access-token:<PASSWORD>@github.com/dpep/x`) is no longer
  scrubbed again as a password, numbered or not.

## 0.3.1 — 2026-12-26

### Added
- A secret marked as made up is kept, so docs and tests can show one in
  full: a value holding `fake`, `example` or `dummy` in one case (`FAKE`,
  `fake`, `Fake`), such as `ghp_FAKE0123…` or AWS's `AKIAIOSFODNN7EXAMPLE`.
  Mixed case and domains (`example.com`) don't count, and a value from the
  environment is always scrubbed.

## 0.3.0 — 2026-12-26

### Added
- The exact value of each credential variable in the environment
  (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, …) is scrubbed wherever it
  appears, as `<GITHUB_TOKEN>`. It catches what shape can't, such as a bare
  40-hex token, which reads as a commit SHA. Always on; to leave a variable
  out, unset it for the run (`env -u NAME launder …`).

### Fixed
- A URL or `curl -u` login that names a credential (`x-access-token`,
  `api-token`) no longer takes the rest of the line with its password:
  `https://x-access-token:…@github.com/dpep/x` keeps `@github.com/dpep/x`.
- `launder … | head` no longer prints `launder: Broken pipe (os error 32)`:
  when the reader stops reading, launder stops and exits 0.
- A long run no longer slows down as it scrubs more distinct secrets. A 275 MB
  log of session transcripts that ran for over 10 minutes takes under a
  minute.
- A secret, address, or host glued to a non-ASCII letter is now scrubbed:
  `éghp_…` was left raw and now reads `é<TOKEN_1>`. IPs, emails, MACs,
  hosts, and the macOS temp dir follow the same rule (`ä8.8.8.8ü` →
  `ä<IP_1>ü`). Lines with any non-ASCII text are also scrubbed several times
  faster.
- Overlapping secrets no longer leave one of them raw: a token after another
  in one quoted value (`"secret":"<jwt>; ghp_…"`), a key's value after it
  (`<jwt>;password=…`), and a token running into a private key's header are
  all scrubbed.
- A secret seen under a key and again in a URL (`https://user:…@db.example.com`)
  keeps the URL's host.
- A `curl -u user:pass` password inside an escaped JSON string keeps the
  backslash of the `\"` after it.
- In a JSON line, a secret, address or IP right after a string escape
  (`"ok\nghp_…"`, `\t`, `\u001b[31m`) is caught, and a value under a
  credential key stops at the escape instead of taking the text after it.
  A secret is also caught after an escape in JSON quoted twice (`\\nghp_…`)
  and after a literal `\n`, `\t` or `\r` in plain text (`'ok\nghp_…'`).
- Laundering a JSON line leaves valid JSON: no replacement splits a string
  escape, a key ending its string (`"Password: "`) takes no value from the
  next field, a private-key header in a string ends with the string, and a
  `Cookie:` header ends with its pairs instead of running to the end of the
  line.
- A line with many `Cookie:` headers no longer takes time quadratic in its
  length (256 KB: 27 s → 0.4 s).

## 0.2.0 — 2026-11-22

### Changed (breaking)
- **JSON has a new shape.** `-j` writes
  `{"lines":[{"line","text","findings"}],"summary"}` instead of
  `{"laundered","findings","summary"}`. `-J` streams one row per input line
  (`{"line","text","findings"}`, including lines with no findings), then a
  `{"summary":…}` line; it used to stream one finding per line. Update any
  script that parses either.
- **Finding types and spans.** Home-directory and temp-dir findings report
  `type: "path"` (in JSON and `-r`) instead of `home` and `tmpdir`, and cover
  only the personal prefix (`/Users/dpep` → `~`), not the whole path. The
  `keyed_entropy` subtype is now `keyed`.
- **`-n` previews each replacement** (`LINE:COL  type  original → placeholder`)
  instead of passing the input through unchanged. It shows originals (never a
  secret's), so don't paste it. It no longer combines with `-j`/`-J`.
- **`--only` and `--except` reject `secret`.** Secrets are always scrubbed;
  naming the type is an error (exit 2). Drop `secret` from those lists.
  `--only path` used to turn secret detection off without saying so.
- A password — under a password key, in a URL, or from `curl -u` — renders as
  `<PASSWORD_N>` instead of `<SECRET_N>`.
- Multicast IPs (`224.0.0.0/4`, `ff00::/8`) are kept by default, like private
  and loopback ones. `--all-ips` scrubs them.
- `~` goes to the first home directory seen in the input, not the first
  identity.
- A login name (URL userinfo, `curl -u`, `.netrc`) is scrubbed as `<USER_N>`
  where it logs in. It used to pass through.

### Removed
- `--no-keep-system`. It did nothing (system paths are always kept); passing it
  is now an unknown-flag error, so delete it from scripts. The hidden
  `--keep-system` and `--keep-private-ips` went with it.

### Added
- `--watch TERM` scrubs your own names: a domain takes its subdomains
  (`<HOST_N>`), any other term becomes `<TERM_N>`, in any case. Set
  `LAUNDER_WATCH` in your shell rc to make terms stick.
- `--keep TERM` never scrubs a term, such as a public host you want readers to
  see. A secret is scrubbed regardless.
- `--check` exits 1 if anything was scrubbed, for hooks and CI.
- `--completions [SHELL]` prints a bash, zsh, or fish completion script.
- A secret is scrubbed wherever it repeats after it's found, with the same
  placeholder. Only values of 8+ characters that look generated spread this
  way; `password: disabled` doesn't take every later `disabled` with it.
- New token formats: Hugging Face, PyPI, DigitalOcean, Shopify, Mailgun,
  Twilio, Docker Hub PATs, and Slack and Discord webhook URLs.
- New credential shapes: `--password X`-style flags, `docker login -p`,
  `curl -u user:pass`, `.netrc` lines, `<password>` XML elements, GitHub
  Actions `::add-mask::`, an unkeyed AWS secret key on its access key's line,
  Django's `SECRET_KEY`, Apple app-specific passwords, and more key words
  (`passphrase`, `credentials`, `signature`, `session_id`, …).
- `-r` breaks the secret count down by subtype.
- `-` among the file arguments reads stdin.
- Bare `launder` at a terminal prints help instead of waiting for input.

### Fixed
- Output streams through pipes. `tail -f app.log | launder | grep …` printed
  nothing until 8 KB or end of input.
- A password key's value is redacted whatever it looks like:
  `DB_PASSWORD=hunter2hunter2` passed an entropy check and leaked. Token,
  secret, and key values are judged by shape instead of entropy, so a name like
  `OrderService` stays.
- A UUID or hex digest under a credential key (npm `_authToken`,
  `X-Amz-Signature`) is redacted, not kept as a diagnostic ID.
- Keyed values that leaked part of themselves: quoted values now run to the
  closing quote, `"authorization":"Bearer …"` and JSON cookie values are
  caught, a percent-encoded separator (`%3D`) counts, and values opening with
  `/`, `.`, `$`, `%` or `{` aren't mistaken for paths or references.
- A token inside a wider secret no longer leaves the rest of it raw; a URL
  password with an unencoded `@` no longer leaks its tail.
- A home path holding a hex digest (Rust's cargo registry) or a token collapses
  to `~` instead of leaking the username.
- `/private/var/folders/…` becomes `<TMPDIR>`, and a `pytest-of-<user>` owner
  is scrubbed.
- Usernames revealed by paths are learned even with `--except path`.
- Misreads: `git@host:org/repo` is not an email, `x.internal.acme-corp.com` is
  one host, `Chrome/119.0.0.0` and OIDs aren't IPs, `%40` emails and emails
  with a hex run (`ops@cafebabe.io`) are scrubbed.
- Text after a private key's `END` line is scanned instead of passed raw. An
  unterminated key still suppresses the rest of the input, but now says where
  it started on stderr.
- Invalid UTF-8 becomes `U+FFFD` instead of aborting the run.
- `-o` refuses to overwrite one of its inputs; it used to truncate it before
  reading.
- Error messages show `$HOME` as `~`.
- Lines with many findings are linear, not quadratic: a 3 MB line of 100k keyed
  values took ~13 s of CPU, now ~0.3 s.

## 0.1.5 — 2026-09-16

### Added
- PGP private key blocks are redacted.

## 0.1.4 — 2026-09-15

### Fixed
- Dashed `sk-` keys and Stripe test keys are caught; kebab-case names are not
  read as `sk-` keys.
- Escaped JSON keys and Rails SQL bind values are redacted.
- `author:` and shell `PWD=` / `OLDPWD=` are no longer treated as credentials.
- The rest of a line holding a private key is scanned.

## 0.1.3 — 2026-09-15

### Fixed
- Secrets directly after ANSI color codes are caught.
- Quoted, prefixed, and env-style credential keys are caught.
- URL passwords with an empty user (`redis://:pass@host`) are redacted.
- `Cookie` and `Set-Cookie` values are redacted.
- The IPv6 rule no longer rewrites Ruby constants (`Foo::Bar`).

## 0.1.2 — 2026-06-28

### Changed
- README and `--help` wording.

## 0.1.1 — 2026-06-28

### Changed
- `$USER`, `$HOME`, and the hostname are used by default as a watchlist; the
  `--system` flag and the `/etc/passwd` scan are gone.

## 0.1.0 — 2026-06-28

First release.
