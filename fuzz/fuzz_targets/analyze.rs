//! The whole `analyze` path: decoding, translation, EAC/XLD/whipper parsing, scoring and the
//! checksum checks.
#![no_main]

use libfuzzer_sys::fuzz_target;
use logchecker::Logchecker;

fuzz_target!(|data: &[u8]| {
    let _ = Logchecker::from_bytes(data).details_json();
});
