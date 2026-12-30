//! Port of Util::decodeEncoding and Chardet.php. PHP shells out to `cchardetect`; we use a
//! pure-Rust port of uchardet (from cchardet 2.2.0a2) and tables generated from glibc iconv.

/// What `cchardetect FILE` reports, as Chardet::analyze parses it: lower-cased charset
/// (`none` when undetected, with confidence 0).
pub fn analyze(data: &[u8]) -> (String, f64) {
    let mut ud = crate::uchardet::UniversalDetector::new();
    // cchardetect feeds the file in 256 KiB chunks.
    for chunk in data.chunks(256 * 1024) {
        ud.handle_data(chunk);
    }
    let (charset, confidence) = ud.data_end();
    if charset.is_empty() {
        ("none".into(), 0.0)
    } else {
        (charset.to_ascii_lowercase(), confidence as f64)
    }
}

/// Util::decodeEncoding. Err is PHP's RuntimeException ("could not detect log encoding").
pub fn decode_encoding(log: &[u8]) -> Result<Vec<u8>, ()> {
    let utf8 = |bytes: &[u8]| {
        std::str::from_utf8(bytes)
            .map(|s| s.as_bytes().to_vec())
            .map_err(|_| ())
    };
    // Whipper uses UTF-8, and chardet may misdetect it.
    if crate::logchecker::contains(log, b"Log created by: whipper") {
        return utf8(log);
    }
    let at = |i: usize| log.get(i).copied().unwrap_or(0);
    if (at(0), at(1)) == (0xFF, 0xFE) {
        return Ok(utf16_lossy(&log[2..], u16::from_le_bytes));
    }
    if (at(0), at(1)) == (0xFE, 0xFF) {
        return Ok(utf16_lossy(&log[2..], u16::from_be_bytes));
    }
    if (at(0), at(1), at(2)) == (0xEF, 0xBB, 0xBF) {
        return utf8(&log[3..]);
    }
    let (charset, confidence) = analyze(log);
    if charset == "utf-8" {
        return utf8(log);
    }
    if confidence > 0.6 {
        let charset = match charset.as_str() {
            "macroman" => "macintosh",
            "maccentraleurope" => "mac-centraleurope",
            "maccyrillic" => "mac-cyrillic",
            "macis" => "mac-is",
            "macsami" => "mac-sami",
            "macuk" => "mac-uk",
            c => c,
        };
        iconv(charset, log).ok_or(())
    } else if confidence > 0.3 {
        // Poor confidence: PHP falls back to ISO-8859-1.
        Ok(iconv("iso-8859-1", log).unwrap())
    } else {
        utf8(log)
    }
}

/// mb_convert_encoding from UTF-16: malformed units become '?'.
fn utf16_lossy(data: &[u8], unit: fn([u8; 2]) -> u16) -> Vec<u8> {
    let units = data.chunks(2).map(|c| {
        if c.len() == 2 {
            Some(unit([c[0], c[1]]))
        } else {
            None
        }
    });
    let mut out = String::new();
    let mut iter = units.peekable();
    while let Some(u) = iter.next() {
        let Some(u) = u else {
            out.push('?');
            continue;
        };
        match u {
            0xD800..=0xDBFF => match iter.peek() {
                Some(Some(lo @ 0xDC00..=0xDFFF)) => {
                    let c = 0x10000 + ((u as u32 - 0xD800) << 10) + (*lo as u32 - 0xDC00);
                    out.push(char::from_u32(c).unwrap());
                    iter.next();
                }
                _ => out.push('?'),
            },
            0xDC00..=0xDFFF => out.push('?'),
            u => out.push(char::from_u32(u as u32).unwrap()),
        }
    }
    out.into_bytes()
}

/// Strict `iconv($charset, 'UTF-8', $data)`: None where PHP returns false.
fn iconv(charset: &str, data: &[u8]) -> Option<Vec<u8>> {
    if charset == "ascii" {
        return data.is_ascii().then(|| data.to_vec());
    }
    if let Some(table) = crate::codepages::table(charset) {
        let mut out = String::with_capacity(data.len());
        for &b in data {
            match table[b as usize] {
                0 if b != 0 => return None,
                cp => out.push(char::from_u32(cp)?),
            }
        }
        return Some(out.into_bytes());
    }
    // glibc's UTF-16/32 without a BOM default to big-endian.
    let enc = match charset {
        "utf-16" => encoding_rs::UTF_16BE,
        "utf-32" => return utf32be(data),
        "euc-tw" => return euc_tw(data),
        "hz-gb-2312" => return hz_gb2312(data),
        "iso-2022-cn" => return iso_2022(data, b"\x1B$)A", encoding_rs::GBK),
        "iso-2022-kr" => return iso_2022(data, b"\x1B$)C", encoding_rs::EUC_KR),
        // shortcut: encoding_rs differs from glibc on a few unassigned code points in these
        // multibyte sets, and iso-2022-cn logs designating ISO-IR-165 (ESC $ ) G) fail where
        // PHP converts them. Upgrade with tables generated from glibc if such logs show up.
        "big5" => encoding_rs::BIG5,
        "euc-jp" => encoding_rs::EUC_JP,
        "euc-kr" | "cp949" | "uhc" => encoding_rs::EUC_KR,
        "gb18030" => encoding_rs::GB18030,
        "gb2312" => encoding_rs::GBK,
        "shift_jis" | "sjis" => encoding_rs::SHIFT_JIS,
        "iso-2022-jp" => encoding_rs::ISO_2022_JP,
        _ => return None,
    };
    enc.decode_without_bom_handling_and_without_replacement(data)
        .map(|s| s.into_owned().into_bytes())
}

/// EUC-TW: ASCII, two bytes 0xA1-0xFE (plane 1), or 0x8E, plane byte, two bytes (planes 1-16).
/// Mappings come from glibc via scripts/gen_multibyte.py.
fn euc_tw(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = String::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        if b < 0x80 {
            out.push(b as char);
            i += 1;
            continue;
        }
        let (plane, b1, b2) = if b == 0x8E {
            let (&p, &b1, &b2) = (data.get(i + 1)?, data.get(i + 2)?, data.get(i + 3)?);
            if !(0xA1..=0xB0).contains(&p)
                || !(0xA1..=0xFE).contains(&b1)
                || !(0xA1..=0xFE).contains(&b2)
            {
                return None;
            }
            i += 4;
            ((p - 0xA0) as u32, b1, b2)
        } else {
            let &b2 = data.get(i + 1)?;
            if !(0xA1..=0xFE).contains(&b) || !(0xA1..=0xFE).contains(&b2) {
                return None;
            }
            i += 2;
            (1, b, b2)
        };
        let key = (plane << 16) | ((b1 as u32) << 8) | b2 as u32;
        let table = crate::multibyte_data::EUC_TW;
        let cp = table
            .binary_search_by_key(&key, |&(k, _)| k)
            .ok()
            .map(|j| table[j].1)?;
        out.push(char::from_u32(cp)?);
    }
    Some(out.into_bytes())
}

/// One GB2312-80 / KS C 5601 character via encoding_rs, which matches glibc on these
/// designated planes. Bytes arrive with the high bit clear (0x21-0x7E), as in HZ/ISO-2022.
fn plane_char(enc: &'static encoding_rs::Encoding, b1: u8, b2: u8) -> Option<char> {
    let bytes = [b1 | 0x80, b2 | 0x80];
    let (s, _, errors) = enc.decode(&bytes);
    let mut chars = s.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !errors => Some(c),
        _ => None,
    }
}

/// HZ-GB-2312 (RFC 1843): `~{` starts a GB run, `~}` ends it, `~~` is a literal `~`,
/// `~\n` is a line continuation. Anything else after `~` is invalid, as in glibc.
fn hz_gb2312(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = String::with_capacity(data.len());
    let mut i = 0;
    let mut gb = false;
    while i < data.len() {
        let b = data[i];
        if gb {
            if b == b'~' {
                if data.get(i + 1) != Some(&b'}') {
                    return None;
                }
                gb = false;
                i += 2;
            } else if (0x21..=0x7E).contains(&b) {
                let &b2 = data.get(i + 1)?;
                if !(0x21..=0x7E).contains(&b2) {
                    return None;
                }
                out.push(plane_char(encoding_rs::GBK, b, b2)?);
                i += 2;
            } else {
                return None;
            }
        } else if b == b'~' {
            match data.get(i + 1) {
                Some(b'~') => out.push('~'),
                Some(b'{') => gb = true,
                Some(b'\n') => {}
                _ => return None,
            }
            i += 2;
        } else if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else {
            return None;
        }
    }
    Some(out.into_bytes())
}

/// ISO-2022-CN / ISO-2022-KR: `designation` (ESC $ ) A or ESC $ ) C) loads the plane,
/// SO (0x0E) shifts to it, SI (0x0F) shifts back to ASCII.
fn iso_2022(
    data: &[u8],
    designation: &[u8; 4],
    enc: &'static encoding_rs::Encoding,
) -> Option<Vec<u8>> {
    let mut out = String::with_capacity(data.len());
    let mut i = 0;
    let mut designated = false;
    let mut shifted = false;
    while i < data.len() {
        let b = data[i];
        if b == 0x1B {
            if data.get(i..i + 4) != Some(designation.as_slice()) {
                return None;
            }
            designated = true;
            i += 4;
        } else if b == 0x0E {
            if !designated {
                return None;
            }
            shifted = true;
            i += 1;
        } else if b == 0x0F {
            shifted = false;
            i += 1;
        } else if !shifted {
            if b >= 0x80 {
                return None;
            }
            out.push(b as char);
            i += 1;
        } else if (0x21..=0x7E).contains(&b) {
            let &b2 = data.get(i + 1)?;
            if !(0x21..=0x7E).contains(&b2) {
                return None;
            }
            out.push(plane_char(enc, b, b2)?);
            i += 2;
        } else {
            return None;
        }
    }
    Some(out.into_bytes())
}

fn utf32be(data: &[u8]) -> Option<Vec<u8>> {
    if !data.len().is_multiple_of(4) {
        return None;
    }
    data.as_chunks::<4>()
        .0
        .iter()
        .map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
        .collect::<Option<String>>()
        .map(String::into_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_bad_units_become_question_marks() {
        assert_eq!(
            utf16_lossy(&[0x41, 0, 0x00, 0xD8, 0x42, 0, 7], u16::from_le_bytes),
            b"A?B?"
        );
    }

    #[test]
    fn iconv_strict() {
        assert_eq!(
            iconv("windows-1251", b"\xCF\xF0"),
            Some("Пр".as_bytes().to_vec())
        );
        assert_eq!(iconv("windows-1252", b"\x81"), None);
        assert_eq!(iconv("ascii", b"\x80"), None);
    }

    /// Encoded forms confirmed against glibc iconv when the decoder was written.
    #[test]
    fn iconv_exotic_multibyte() {
        let utf8 = "中文測試".as_bytes();
        assert_eq!(
            iconv("euc-tw", b"\xC4\xE3\xC5\xC6\xE0\xC1\xE6\xDC"),
            Some(utf8.to_vec())
        );
        // The same text as HZ-GB-2312 and ISO-2022-CN (simplified spelling, GB2312-80).
        let utf8_gb = "中文测试".as_bytes();
        assert_eq!(iconv("hz-gb-2312", b"~{VPND2bJT~}"), Some(utf8_gb.to_vec()));
        assert_eq!(
            iconv("hz-gb-2312", b"a~~b~{VP~}c~\n"),
            Some("a~b中c".as_bytes().to_vec())
        );
        assert_eq!(
            iconv("iso-2022-cn", b"\x1B$)A\x0EVPND2bJT\x0F"),
            Some(utf8_gb.to_vec())
        );
        let utf8_kr = "한국어시험".as_bytes();
        assert_eq!(
            iconv("iso-2022-kr", b"\x1B$)C\x0EGQ19>n=CGh\x0F"),
            Some(utf8_kr.to_vec())
        );
        // Invalid input fails the whole log, like PHP's iconv returning false.
        assert_eq!(iconv("euc-tw", b"\x8E\xB1\xA1"), None); // truncated 4-byte form
        assert_eq!(iconv("euc-tw", b"\xFF\xA1"), None); // bad lead byte
        assert_eq!(iconv("hz-gb-2312", b"~x"), None);
        assert_eq!(iconv("hz-gb-2312", b"~{V~}"), None); // odd GB byte count
        assert_eq!(iconv("iso-2022-cn", b"\x1B$)G\x0EVPND\x0F"), None); // ISO-IR-165 unsupported
        assert_eq!(iconv("iso-2022-kr", b"\x0EGQ\x0F"), None); // SO before designation
    }

    #[test]
    fn analyze_charsets() {
        assert_eq!(analyze(b""), ("none".into(), 0.0));
        assert_eq!(analyze(b"hello"), ("ascii".into(), 1.0));
        assert_eq!(analyze(b"hello\xA0world"), ("iso-8859-1".into(), 1.0));
        assert_eq!(
            analyze(b"\xEF\xBB\xBFhello"),
            ("utf-8-sig".into(), 0.99_f32 as f64)
        );
        assert_eq!(analyze(b"\xFE\xFFa"), ("utf-16".into(), 0.99_f32 as f64));
        assert_eq!(
            analyze(b"\xFF\xFE\x00\x00"),
            ("utf-32".into(), 0.99_f32 as f64)
        );
        assert_eq!(
            analyze(b"hello ~{<:Ky2;S{#,~} world"),
            ("hz-gb-2312".into(), 0.99_f32 as f64)
        );
        assert_eq!(
            analyze(b"hello \x1b$B$\"$$$&$($*\x1b(B world"),
            ("iso-2022-jp".into(), 0.99_f32 as f64)
        );
        let heb_l =
            b" \xF9\xEC\xE5\xED \xE7\xE1\xF8\xE9\xED \xEE\xE4 \xF0\xF9\xEE\xF2 \xE4\xE9\xE5\xED "
                .repeat(40);
        let heb_v =
            b" \xED\xE5\xEC\xF9 \xED\xE9\xF8\xE1\xE7 \xE4\xEE \xF2\xEE\xF9\xF0 \xED\xE5\xE9\xE4 "
                .repeat(40);
        assert_eq!(analyze(&heb_l).0, "windows-1255");
        assert_eq!(analyze(&heb_v).0, "iso-8859-8");
    }

    /// (charset, confidence bits) for every bundled translation in every encoding we decode,
    /// checked against the C++ uchardet the port replaced. Regenerate with UPDATE_GOLDEN=1.
    #[test]
    fn detection_matches_golden() {
        let got: String = golden_corpus()
            .iter()
            .map(|(name, data)| {
                let (cs, conf) = analyze(data);
                format!("{name}\t{cs}\t{:016x}\n", conf.to_bits())
            })
            .collect();
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/charset_golden.tsv"
        );
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(path, &got).unwrap();
        }
        let want = std::fs::read_to_string(path).unwrap();
        for (g, w) in got.lines().zip(want.lines()) {
            assert_eq!(g, w);
        }
        assert_eq!(got.lines().count(), want.lines().count());
    }

    fn golden_corpus() -> Vec<(String, Vec<u8>)> {
        const SINGLE_BYTE: [&str; 30] = [
            "iso-8859-1",
            "iso-8859-2",
            "iso-8859-3",
            "iso-8859-4",
            "iso-8859-5",
            "iso-8859-6",
            "iso-8859-7",
            "iso-8859-8",
            "iso-8859-9",
            "iso-8859-10",
            "iso-8859-11",
            "iso-8859-13",
            "iso-8859-15",
            "iso-8859-16",
            "windows-1250",
            "windows-1251",
            "windows-1252",
            "windows-1253",
            "windows-1255",
            "windows-1256",
            "windows-1257",
            "windows-1258",
            "ibm852",
            "ibm855",
            "ibm866",
            "koi8-r",
            "tis-620",
            "viscii",
            "mac-centraleurope",
            "mac-cyrillic",
        ];
        use encoding_rs::{BIG5, EUC_JP, EUC_KR, GB18030, GBK, ISO_2022_JP, SHIFT_JIS};
        const MULTI_BYTE: [&encoding_rs::Encoding; 7] =
            [SHIFT_JIS, EUC_JP, ISO_2022_JP, GBK, GB18030, BIG5, EUC_KR];
        // Also put these languages' text across the 256 KiB chunk edge.
        const EDGE_LANGS: [&str; 5] = ["cs", "de", "jp", "ru", "zh"];

        fn strings(v: &serde_json::Value, out: &mut String) {
            match v {
                serde_json::Value::String(s) => {
                    out.push_str(s);
                    out.push('\n');
                }
                serde_json::Value::Array(a) => a.iter().for_each(|v| strings(v, out)),
                serde_json::Value::Object(o) => o.values().for_each(|v| strings(v, out)),
                _ => {}
            }
        }

        let mut files: Vec<_> =
            std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/resources/languages"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.extension().is_some_and(|e| e == "json"))
                .collect();
        files.sort();
        let mut out = vec![];
        let mut seen = std::collections::HashSet::new();
        // Pure-ASCII and repeated inputs add nothing over `analyze_charsets`.
        let mut add = |name: String, data: Vec<u8>| {
            if !data.is_ascii() && seen.insert(data.clone()) {
                out.push((name, data));
            }
        };
        for f in files {
            let lang = f.file_stem().unwrap().to_str().unwrap().to_string();
            let mut text = String::new();
            strings(
                &serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap(),
                &mut text,
            );
            let mut encoded = vec![
                ("utf-8".to_string(), text.clone().into_bytes()),
                (
                    "utf-16le".to_string(),
                    text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                ),
                (
                    "utf-16be".to_string(),
                    text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
                ),
            ];
            // Characters a charset can't encode are dropped.
            for cs in SINGLE_BYTE {
                let table = crate::codepages::table(cs).unwrap();
                let bytes = text
                    .chars()
                    .filter_map(|c| table.iter().position(|&cp| cp == c as u32).map(|b| b as u8));
                encoded.push((cs.to_string(), bytes.collect()));
            }
            for enc in MULTI_BYTE {
                let kept: String = text
                    .chars()
                    .filter(|c| !enc.encode(c.encode_utf8(&mut [0; 4])).2)
                    .collect();
                encoded.push((
                    enc.name().to_ascii_lowercase(),
                    enc.encode(&kept).0.into_owned(),
                ));
            }
            for (cs, bytes) in encoded {
                for len in [60, 400, bytes.len()] {
                    add(
                        format!("{lang}\t{cs}\t{len}"),
                        bytes[..len.min(bytes.len())].to_vec(),
                    );
                }
                if EDGE_LANGS.contains(&lang.as_str()) {
                    for pad in [1, 2] {
                        let data = [
                            &b"A".repeat(256 * 1024 - pad)[..],
                            &bytes[..bytes.len().min(5000)],
                        ]
                        .concat();
                        add(format!("{lang}\t{cs}\tedge-{pad}"), data);
                    }
                }
            }
        }
        out
    }
}
