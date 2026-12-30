//! CLI behaviour that the library tests can't see.

use std::process::Command;

fn run(args: &[&str]) -> (String, i32) {
    let out = Command::new(env!("CARGO_BIN_EXE_logchecker"))
        .args(args)
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code().unwrap(),
    )
}

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

#[test]
fn analyze_prints_json() {
    let log = format!("{FIX}/logchecker/eac/originals/en_1.log");
    let (out, code) = run(&["analyze", &log]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ripper"], "EAC");
    assert!(v["score"].is_i64() && v["details"].is_array());
    assert_eq!(
        run(&["analyze", "missing.log"]),
        ("Invalid file\n".into(), 1)
    );
    assert_eq!(
        run(&["--version"]).0,
        "logchecker 0.1.1 (upstream ca56547)\n"
    );
    assert_eq!(run(&["analyze", "--html", &log]).1, 1);
}

#[test]
fn analyze_writes_json_to_out_file() {
    let path = format!("{}/analyze.json", env!("CARGO_TARGET_TMPDIR"));
    let log = format!("{FIX}/logchecker/eac/originals/en_1.log");
    let (out, code) = run(&["analyze", "-o", &path, &log]);
    assert_eq!((out.as_str(), code), ("", 0));
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.trim_end(), run(&["analyze", &log]).0.trim_end());
}

// Symfony's formatter used to eat or colour tag-like text on stdout, but not in <out_file>.
#[test]
fn decode_and_translate_keep_tag_like_text() {
    let log = "<info>a</info> <fg=red>b</>\n";
    let path = write_tmp("tags.log", log);
    assert_eq!(run(&["decode", &path]).0, log);
    assert!(run(&["translate", "-l", "en", &path]).0.ends_with(log));
}

#[test]
fn decode_writes_to_out_file() {
    let path = write_tmp("decode_in.log", "some log\n");
    let out_file = format!("{}/decode_out.log", env!("CARGO_TARGET_TMPDIR"));
    assert_eq!(run(&["decode", "-o", &out_file, &path]), (String::new(), 0));
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "some log\n");
    assert_eq!(run(&["decode", &path, &out_file]).1, 1);
}

#[test]
fn translate_writes_to_out_file() {
    let path = write_tmp("translate_in.log", "some log\n");
    let out_file = format!("{}/translate_out.log", env!("CARGO_TARGET_TMPDIR"));
    // -o last and first: its value must not be taken for the language.
    for args in [["-l", "en", "-o", &out_file], ["-o", &out_file, "-l", "en"]] {
        let _ = std::fs::remove_file(&out_file);
        let mut args = args.to_vec();
        args.insert(0, "translate");
        args.push(&path);
        assert_eq!(run(&args), (String::new(), 0));
        assert_eq!(std::fs::read_to_string(&out_file).unwrap(), "some log\n");
    }
    assert_eq!(run(&["translate", "-l", "en", &path, &out_file]).1, 1);
}

fn write_tmp(name: &str, data: &str) -> String {
    let path = format!("{}/{name}", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(&path, data).unwrap();
    path
}

// Nested YAML aliases expand to ~10^9 nodes if the loader resolves them.
#[test]
fn whipper_alias_bomb_is_rejected() {
    let mut log = String::from("Log created by: whipper 0.9.0\na0: &a0 [x,x,x,x,x,x,x,x,x,x]\n");
    for i in 1..9 {
        log += &format!(
            "a{i}: &a{i} [{}]\n",
            vec![format!("*a{}", i - 1); 10].join(",")
        );
    }
    let (out, code) = run(&["analyze", &write_tmp("alias_bomb.log", &log)]);
    assert_eq!(code, 0);
    assert!(out.contains("Could not parse whipper log."), "{out}");
}

// Splitting into parts used to be quadratic: 80k parts took ~4s in release.
#[test]
fn many_parts_split_quickly() {
    let log = format!(
        "Exact Audio Copy V1.0 from 1. January 2020\n{}",
        "x\nEnd of status report\n".repeat(100_000)
    );
    let path = write_tmp("many_parts.log", &log);
    let start = std::time::Instant::now();
    assert_eq!(run(&["analyze", &path]).1, 0);
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

// Whipper details and track lookups used to be quadratic: 90k tracks took ~60s in release.
#[test]
fn many_whipper_tracks_score_quickly() {
    let log = std::fs::read_to_string(format!(
        "{FIX}/logchecker/whipper/originals/whipper_0_9_0.log"
    ))
    .unwrap();
    let (head, rest) = log.split_once("Tracks:\n").unwrap();
    let tail = &rest[rest.find("Conclusive status report:").unwrap()..];
    let tracks: String = (1..=30_000)
        .map(|i| format!("  {i}:\n    Filename: ./a/{i}.flac\n    Test CRC: {i:08X}\n    Copy CRC: {:08X}\n    Status: Copy OK\n\n", i + 1))
        .collect();
    let path = write_tmp(
        "many_whipper_tracks.log",
        &format!("{head}Tracks:\n{tracks}{tail}"),
    );
    let start = std::time::Instant::now();
    let (out, code) = run(&["analyze", &path]);
    assert_eq!(code, 0);
    assert!(
        out.contains("CRC mismatch: 00007530 and 00007531"),
        "{}",
        &out[..out.len().min(500)]
    );
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

// The checksum used to re-read the path, which a pipe can't do: valid logs came out invalid.
#[test]
fn analyze_from_stdin_keeps_checksum() {
    use std::io::Write;
    use std::process::Stdio;
    let log = std::fs::read(format!("{FIX}/xld/01.log")).unwrap();
    // A real pipe: a file on stdin could be reopened through /dev/stdin.
    let mut child = Command::new(env!("CARGO_BIN_EXE_logchecker"))
        .args(["analyze", "/dev/stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&log).unwrap();
    let out = child.wait_with_output().unwrap();
    let out = String::from_utf8_lossy(&out.stdout);
    assert!(out.contains("\"checksum\": \"checksum_ok\""), "{out}");
}

// Printing into a closed pipe (`| head`) used to panic with exit code 101.
#[test]
fn closed_stdout_is_not_a_crash() {
    use std::process::Stdio;
    let mut child = Command::new(env!("CARGO_BIN_EXE_logchecker"))
        .arg("analyze")
        .arg(format!("{FIX}/logchecker/eac/originals/en_1.log"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_ne!(
        out.status.code(),
        Some(101),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn analyze_text(name: &str, log: &str) -> serde_json::Value {
    let (out, code) = run(&["analyze", &write_tmp(name, log)]);
    assert_eq!(code, 0);
    serde_json::from_str(&out).unwrap()
}

#[test]
fn checksum_requires_verification() {
    for input in [
        "unknown\n",
        "Log created by: whipper 0.7.2\n",
        "Log created by: whipper 0.9.0\ninvalid: [",
    ] {
        assert_eq!(
            analyze_text("unchecked.log", input)["checksum"],
            "checksum_missing"
        );
    }
    std::fs::copy(
        format!("{FIX}/xld/03.log"),
        format!("{}/0", env!("CARGO_TARGET_TMPDIR")),
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_logchecker"))
        .current_dir(env!("CARGO_TARGET_TMPDIR"))
        .args(["analyze", "0"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["checksum"], "checksum_invalid");
}

#[test]
fn combined_entries_use_their_own_drive_and_compare_crcs_as_hex() {
    let original = include_str!("fixtures/logchecker/eac/originals/en_1.log").replace('\r', "");
    let first = format!(
        "{}No errors occurred\n\nEnd of status report\n",
        original.split_once("Track  2").unwrap().0
    );
    let second = first
        .lines()
        .filter(|line| !line.starts_with("Used drive"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("correction : 102", "correction : 777")
        .replace("Test CRC 55A13DC8", "Test CRC 00001E02")
        .replace("Copy CRC 55A13DC8", "Copy CRC 00000100");
    let v = analyze_text("separate.log", &(first + &second));
    assert_eq!(v["combined"], true);
    let details = v["details"].to_string();
    assert!(details.contains("Could not verify used drive"));
    assert!(!details.contains("Incorrect read offset"));
    assert!(details.contains("CRC mismatch: 00001E02 and 00000100"));
    assert_eq!(v["score"], 29);
}

const WHIPPER: &str = include_str!("fixtures/logchecker/whipper/originals/whipper_0_9_0.log");

#[test]
fn whipper_requires_complete_successful_extraction() {
    for log in [
        "Log created by: whipper 0.9.0\nRipping phase information:\n  Defeat audio cache: true\n"
            .to_owned(),
        WHIPPER.replacen("Test CRC:", "Absent:", 1),
        WHIPPER.replacen("Copy CRC:", "Absent:", 1),
        WHIPPER.replacen("Status: Copy OK", "Status: Copy aborted", 1),
        WHIPPER.replacen("Status: Copy OK", "", 1),
        WHIPPER.replace("No errors occurred", "There were errors"),
    ] {
        let v = analyze_text("incomplete.log", &log);
        assert_eq!(v["score"], 0, "{v}");
        assert!(!v["details"].as_array().unwrap().is_empty());
    }
}

#[test]
fn whipper_version_and_zero_offset() {
    let log = WHIPPER
        .replace("0.9.0", "0.7.10")
        .replace("TSSTcorp", "Unknown");
    assert_eq!(analyze_text("offset.log", &log)["score"], 100);
    for zero in ["0", "0.0", "\"0\""] {
        let log = log.replace("correction: 6", &format!("correction: {zero}"));
        assert_eq!(analyze_text("offset.log", &log)["score"], 95);
    }
}

#[test]
fn translate_decodes_original_czech_log() {
    let path = format!("{FIX}/logchecker/eac/originals/cs_1.log");
    let expected = include_str!("fixtures/logchecker/eac/utf8/cs/1_en.log");
    for args in [
        vec!["translate", &path],
        vec!["translate", "--language=cs", &path],
    ] {
        let (out, code) = run(&args);
        assert_eq!(code, 0);
        assert_eq!(out.split_once('\n').unwrap().1, expected);
    }
}

#[test]
fn invalid_utf8_is_rejected() {
    let path = format!("{}/invalid-utf8.log", env!("CARGO_TARGET_TMPDIR"));
    for bytes in [
        b"\xef\xbb\xbfabc\xff".as_slice(),
        b"Log created by: whipper 0.9.0\n\xff",
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(run(&["decode", &path]), (String::new(), 1));
        assert_eq!(run(&["translate", "-l", "cs", &path]), (String::new(), 1));
        assert!(run(&["analyze", &path]).0.contains("checksum_missing"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn full_stdout_is_an_error() {
    let status = Command::new(env!("CARGO_BIN_EXE_logchecker"))
        .args(["decode", "README.md"])
        .stdout(std::fs::File::create("/dev/full").unwrap())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn paths_preserve_non_utf8_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let input = OsStr::from_bytes(b"-in\xff");
    std::fs::write(dir.join(input), "hello").unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_logchecker"))
        .current_dir(dir)
        .arg("decode")
        .arg(OsStr::from_bytes(b"-o=out\xfe"))
        .arg("--")
        .arg(input)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read(dir.join(OsStr::from_bytes(b"out\xfe"))).unwrap(),
        b"hello"
    );
}
