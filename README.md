# logchecker

A logchecker in Rust.

It scores EAC, XLD and whipper rip logs and verifies their checksums.
Scores, details and checksum verdicts are taken from
[OPSnet/Logchecker](https://github.com/OPSnet/Logchecker)'s `master`
branch (currently
[`ca56547`](https://github.com/OPSnet/Logchecker/commit/ca56547))
to get the latest scoring system.

## Usage

```
logchecker analyze [-o <out_file>] <file>
logchecker decode [-o <out_file>] <file>
logchecker translate [-l|--language <code>] [-o <out_file>] <file>

Global options: -V/--version, -h/--help
```

| Command     | Does                                                   |
|-------------|--------------------------------------------------------|
| `analyze`   | Score a log and print the result as JSON               |
| `decode`    | Detect the log's text encoding and convert it to UTF-8 |
| `translate` | Translate a non-English EAC log to English             |

`analyze` (also spelt `analyse`) prints the ripper, version, language, score, checksum state and
deductions as JSON, or writes them to `<out_file>` with `-o`. To read a log from a pipe, pass
`/dev/stdin` as `<file>`.

`decode` and `translate` print the converted log, or write it to `<out_file>` with `-o`.
`translate` detects the log's language unless `-l` names it.

## Library

```rust
use logchecker::Logchecker;

let log = Logchecker::from_path("rip.log")?; // or Logchecker::from_bytes(data)
println!("{} {}", log.score(), log.checksum_state().as_str());
for detail in log.details() {
    println!("{}", String::from_utf8_lossy(detail));
}
```

`html()` returns the log with HTML markup, and `details_json()` the values `analyze` prints. The `checksum`,
`charset`, `ripper` and `translator` modules expose the individual steps.

## Building

Requirements: a recent Rust toolchain (edition 2024).

Or use [devenv](https://devenv.sh): `devenv shell` (or direnv with `.envrc`) provides stable Rust with
the aarch64 musl target, static glibc, Python for `scripts/`, qemu-user and cargo-fuzz. Every
command below works in it as written, and `fuzz` runs `cargo fuzz` with a nightly toolchain.

```
cargo build --release
```

`.cargo/config.toml` builds for `x86_64-unknown-linux-gnu` with `+crt-static`. The binary is
written to `target/x86_64-unknown-linux-gnu/release/logchecker` and is fully statically linked.

Other architectures build against musl, which is also fully static. The config links musl
targets with `rust-lld`, so no cross C toolchain is needed:

```
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

To test on the build machine, run the tests under qemu user-mode emulation:

```
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER=qemu-aarch64 \
    cargo test --release --target aarch64-unknown-linux-musl
```

`tests/cli.rs` starts the binary directly, so its tests fail with "Exec format error" unless
qemu is registered with binfmt_misc.

## Testing

```
cargo test --release
```

`tests/upstream.rs` contains the upstream test suites, ported:

- **Logchecker:** the phpunit tests, run against all 44 original logs. Details must match and
  the HTML must be byte-identical.
- **Checksums:** the EAC, XLD and dispatch checksum tests.
- **Decoding and translation:** the decode tests and the translator tests.
- **The Python checkers:** the test tables from eac_logchecker.py and xld_logchecker.py.

`tests/cli.rs` covers command-line behaviour and hostile inputs (YAML alias bombs, huge logs).
The charset test in `src/charset.rs` checks the detected charset and confidence for every bundled
translation against `tests/fixtures/charset_golden.tsv`, which was recorded from the C++
uchardet.

The other fixtures are copied unchanged from the upstream repos into `tests/fixtures/`.
`.gitattributes` turns off line-ending conversion because the comparisons are byte-for-byte.

## Fuzzing

Needs a nightly toolchain and `cargo install cargo-fuzz`. In the devenv shell, use `fuzz` in place of
`cargo fuzz`. There are two targets: `analyze` (the whole `analyze` path, checksums included) and
`checksum` (the EAC and XLD checksum verification).

```
mkdir -p fuzz/corpus/{analyze,checksum}
for f in $(find tests/fixtures -name '*.log'); do
    h=$(sha1sum < "$f" | cut -c1-40); cp "$f" fuzz/corpus/analyze/$h; cp "$f" fuzz/corpus/checksum/$h
done
cargo fuzz run analyze -- -fork=8 -timeout=2 -rss_limit_mb=1024
```

`-timeout` and `-rss_limit_mb` report slow or memory-hungry inputs as well as crashes. Failing
inputs are saved in `fuzz/artifacts/<target>/`; rerun one with `cargo fuzz run analyze <file>`.

## Layout

| Path | Contents |
|------|----------|
| `src/logchecker.rs` | Port of `Logchecker.php`: the EAC/XLD parser and scoring |
| `src/ripper.rs` | Port of `Check/Ripper.php`: detects which ripper wrote a log |
| `src/whipper.rs` | Whipper (YAML) log parsing |
| `src/checksum/` | EAC (Rijndael-256), XLD and whipper checksum verification |
| `src/charset.rs` | Encoding detection and conversion to UTF-8 |
| `src/uchardet.rs` | Pure-Rust port of uchardet (from cchardet 2.2.0a2) |
| `src/uchardet_data.rs` | uchardet state machines and language models, generated by `scripts/gen_uchardet.py` |
| `src/codepages.rs` | Single-byte code-page tables, generated by `scripts/gen_codepages.py` from glibc iconv |
| `src/multibyte_data.rs` | EUC-TW mapping table, generated by `scripts/gen_multibyte.py` from glibc iconv |
| `src/translator.rs` | EAC log translation, using `resources/languages/*.json` |
| `resources/` | Upstream's drive offset table and EAC translations, embedded in the binary |
| `src/php.rs` | The PHP semantics the port relies on: loose comparison, `version_compare`, `json_encode`, … |
| `src/main.rs` | The command-line interface |
| `src/lib.rs` | The library crate the binary, tests and fuzz targets use |
| `scripts/` | Generators for `src/uchardet_data.rs`, `src/codepages.rs` and `src/multibyte_data.rs` |
| `tests/` | Ported upstream tests, CLI tests and fixtures |
| `fuzz/` | cargo-fuzz targets |

## Known differences

- A checksum is reported as valid only after verification, regardless of the filename.
  Inputs rejected before verification report `checksum_missing`.
- Combined logs use each entry's own drive, range and ripper settings. EAC and XLD
  track CRCs are compared as hexadecimal strings, ignoring case.
- Whipper logs score zero if tracks are absent, a track lacks an eight-digit hexadecimal
  test or copy CRC, a track status differs from `Copy OK`, or the health report is missing
  or differs from `No errors occurred`. Numeric and quoted zero offsets receive the same
  deduction for unknown drives. The version check uses the full patch number.
- `translate` decodes the input before translating it. Decoding fails if the converted
  bytes are invalid UTF-8. Output errors other than a closed pipe return a failure status.

- `analyze`'s details JSON escapes non-ASCII characters as `\uXXXX`, as PHP's `json_encode`
  does. A few upstream fixture files store those characters literally. The decoded content
  is the same.
- `decode` and `translate` print the converted log as is. Upstream passes it through Symfony's style-tag
  formatter on stdout, so text like `<info>` in a log becomes colour codes or disappears there.
- Big5, EUC-JP, EUC-KR, GB18030, GB2312, Shift_JIS and ISO-2022-JP logs are decoded with `encoding_rs`,
  which differs from PHP's iconv on a few unassigned code points. ISO-2022-CN logs that use the
  ISO-IR-165 character set cannot be decoded; PHP's iconv converts them.
- Whipper logs that contain YAML aliases are rejected as unparseable. Whipper never writes
  them, and nested aliases would use unbounded memory.

## Why uchardet is ported

Upstream relies on `cchardet` to detect each log's encoding, and the charset and confidence
it reports decide how the log is decoded. The upstream fixtures were produced with
cchardet 2.2.0a2, and newer detectors (including later cchardet releases) disagree on some
of them. Porting that exact uchardet to Rust is the only way to get identical results.

`src/uchardet_data.rs` holds the tables from that release. To regenerate it, run:

```
python3 scripts/gen_uchardet.py
```

The script downloads the cchardet 2.2.0a2 sdist from PyPI, checks it against a pinned sha256 and
reads the uchardet sources bundled inside. To work offline, pass an unpacked source dir instead:
`python3 scripts/gen_uchardet.py cchardet-2.2.0a2/src/ext/uchardet/src`.

The output should be byte-identical to the committed file. The charset golden test checks the
detection results.

`src/codepages.rs` is regenerated the same way, on a glibc system, from glibc's own iconv:

```
python3 scripts/gen_codepages.py src/codepages.rs
```

## Licence

MIT; see [LICENSE](LICENSE). The EAC and XLD checksum code and their fixtures are derived from
puddly's MIT-licensed eac_logchecker.py and xld_logchecker.py, and their notice is included in
LICENSE. The Logchecker fixtures and `resources/` come from OPSnet/Logchecker, which is public
domain (Unlicense). `src/uchardet.rs` and `src/uchardet_data.rs` are derived from uchardet
(Mozilla universalchardet) under MPL 1.1, GPL 2.0 or LGPL 2.1.
