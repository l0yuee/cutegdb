//! Byte pattern and string searches over target memory (x64dbg: Ctrl+B, string references).

/// A byte pattern with nibble wildcards, e.g. `48 8B ?? 05` or `E8????????`, `4?` matching 40–4F.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    /// (value, mask) per byte; masked-out nibbles match anything.
    bytes: Vec<(u8, u8)>,
}

impl Pattern {
    /// Hex bytes separated by spaces or not (`48 8B`, `488B`), with `?` for a wildcard nibble
    /// (`4?`) and a lone `?` for a whole wildcard byte, as IDA writes signatures (`E8 ? ? ? ?`).
    pub fn parse(text: &str) -> Result<Pattern, String> {
        let mut nibbles: Vec<char> = Vec::new();
        for token in text.split_whitespace() {
            match token.chars().count() {
                1 if token == "?" => nibbles.extend(['?', '?']),
                // Joining `4 8` into 48 would search for something else than what was typed.
                n if n % 2 == 1 => {
                    return Err(format!(
                        "\"{token}\" in the pattern is not whole bytes; write a byte as two digits, like 0{token}"
                    ));
                }
                _ => nibbles.extend(token.chars()),
            }
        }
        if nibbles.is_empty() {
            return Err("empty pattern".into());
        }
        let nibble = |c: char| -> Result<(u8, u8), String> {
            match c {
                '?' => Ok((0, 0)),
                c => {
                    c.to_digit(16).map(|v| (v as u8, 0xf)).ok_or_else(|| format!("invalid character '{c}' in pattern"))
                }
            }
        };
        let bytes = nibbles
            .chunks(2)
            .map(|pair| {
                let (high, high_mask) = nibble(pair[0])?;
                let (low, low_mask) = nibble(pair[1])?;
                Ok(((high << 4) | low, (high_mask << 4) | low_mask))
            })
            .collect::<Result<_, String>>()?;
        Ok(Pattern { bytes })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn matches_at(&self, haystack: &[u8], offset: usize) -> bool {
        haystack
            .get(offset..offset + self.bytes.len())
            .is_some_and(|window| window.iter().zip(&self.bytes).all(|(b, (value, mask))| b & mask == *value))
    }

    /// Addresses of up to `limit` matches in `haystack`, which starts at `base`.
    pub fn find_all(&self, haystack: &[u8], base: u64, limit: usize) -> Vec<u64> {
        if haystack.len() < self.bytes.len() {
            return Vec::new();
        }
        (0..=haystack.len() - self.bytes.len())
            .filter(|&offset| self.matches_at(haystack, offset))
            .take(limit)
            .map(|offset| base + offset as u64)
            .collect()
    }
}

/// An instruction referring to a string (x64dbg: Search for → String references).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringReference {
    pub from: u64,
    pub to: u64,
    pub text: String,
    pub wide: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundString {
    pub address: u64,
    pub text: String,
    /// UTF-16LE rather than ASCII.
    pub wide: bool,
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b == b'\t'
}

/// The string that code refers to at the start of `data`, shown with `\n`, `\r`, `\t` and `\\`
/// escaped, and whether it is wide. Wide strings are UTF-32LE (`wchar_t` on Linux) or UTF-16LE and
/// start with an ASCII character; other text is UTF-8. A string ends at a NUL, where two
/// characters are enough (`OK`), or at the first other control character, where it takes four.
pub fn referenced_string(data: &[u8]) -> Option<(String, bool)> {
    const TERMINATED: usize = 2;
    const UNTERMINATED: usize = 4;
    let allowed = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r');
    let finish = |chars: Vec<char>, terminated: bool, wide: bool| {
        let enough = if terminated { TERMINATED } else { UNTERMINATED };
        (chars.len() >= enough).then(|| (escape(&chars.iter().collect::<String>()), wide))
    };
    let ascii_start = data.first().is_some_and(|&b| b.is_ascii() && allowed(b as char));
    for unit in [4, 2] {
        let wide = ascii_start && data.len() >= unit && data[1..unit].iter().all(|&b| b == 0);
        if !wide {
            continue;
        }
        let units: Vec<u32> = data
            .chunks_exact(unit)
            .map(|c| {
                if unit == 4 {
                    u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u32::from(u16::from_le_bytes([c[0], c[1]]))
                }
            })
            .collect();
        let mut chars = Vec::new();
        let mut terminated = false;
        let decoded: Vec<Option<char>> = if unit == 4 {
            units.iter().map(|&u| char::from_u32(u)).collect()
        } else {
            char::decode_utf16(units.iter().map(|&u| u as u16)).map(Result::ok).collect()
        };
        for c in decoded {
            match c {
                Some('\0') => {
                    terminated = true;
                    break;
                }
                Some(c) if allowed(c) => chars.push(c),
                _ => break,
            }
        }
        return finish(chars, terminated, true);
    }
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(e) => std::str::from_utf8(&data[..e.valid_up_to()]).unwrap_or_default(),
    };
    let mut chars = Vec::new();
    let mut terminated = false;
    for c in text.chars() {
        if c == '\0' {
            terminated = true;
            break;
        }
        if !allowed(c) {
            break;
        }
        chars.push(c);
    }
    finish(chars, terminated, false)
}

/// `a\nb` → `a\\nb`, as x64dbg shows string text.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out
}

/// ASCII and UTF-16LE strings of at least `min_len` printable characters in `data` (at `base`).
pub fn find_strings(data: &[u8], base: u64, min_len: usize) -> Vec<FoundString> {
    let min_len = min_len.max(1);
    let mut found = Vec::new();

    let mut start = None;
    for (i, &b) in data.iter().chain(std::iter::once(&0)).enumerate() {
        match (printable(b), start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= min_len {
                    found.push(FoundString {
                        address: base + s as u64,
                        text: String::from_utf8_lossy(&data[s..i]).into_owned(),
                        wide: false,
                    });
                }
                start = None;
            }
            _ => {}
        }
    }

    for parity in 0..2 {
        let mut start = None;
        let units = data
            .get(parity..)
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[low, high]| (low, high))
            .chain(std::iter::once((0, 1)));
        for (i, (low, high)) in units.enumerate() {
            let is_char = high == 0 && printable(low);
            match (is_char, start) {
                (true, None) => start = Some(i),
                (false, Some(s)) => {
                    if i - s >= min_len {
                        let offset = parity + s * 2;
                        let text: String =
                            data[offset..parity + i * 2].as_chunks::<2>().0.iter().map(|p| p[0] as char).collect();
                        found.push(FoundString { address: base + offset as u64, text, wide: true });
                    }
                    start = None;
                }
                _ => {}
            }
        }
    }
    found.sort_by_key(|s| (s.address, s.wide));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_with_wildcards() {
        let code = [0x55, 0x48, 0x89, 0xe5, 0xe8, 0x11, 0x22, 0x33, 0x44, 0x48, 0x8b, 0x05, 0x10];
        assert_eq!(Pattern::parse("48 89 E5").unwrap().find_all(&code, 0x1000, 10), [0x1001]);
        assert_eq!(Pattern::parse("48??").unwrap().find_all(&code, 0x1000, 10), [0x1001, 0x1009]);
        assert_eq!(Pattern::parse("E8 ?? ?? ?? ??").unwrap().find_all(&code, 0, 10), [4]);
        assert_eq!(Pattern::parse("4? 8?").unwrap().find_all(&code, 0, 10), [1, 9]);
        assert_eq!(Pattern::parse("48").unwrap().find_all(&code, 0, 1), [1], "limit");
        assert!(Pattern::parse("10 20 30 40 50 60 70 80 90 a0 b0 c0 d0 e0").unwrap().find_all(&code, 0, 10).is_empty());
        assert!(Pattern::parse("").is_err());
        assert!(Pattern::parse("4").is_err());
        assert!(Pattern::parse("4 8 8B").is_err(), "not 48 8B");
        assert!(Pattern::parse("488").is_err());
        assert_eq!(Pattern::parse("E8 ? ? ? ?").unwrap().find_all(&code, 0, 10), [4]);
        assert_eq!(Pattern::parse("48 ? E5").unwrap().find_all(&code, 0x1000, 10), [0x1001]);
        assert!(Pattern::parse("zz").is_err());
        assert_eq!(Pattern::parse("?? ?? ??").unwrap().len(), 3);
    }

    #[test]
    fn unreadable_memory_has_no_strings() {
        assert_eq!(find_strings(&[], 0x1000, 4), []);
        assert_eq!(find_strings(b"a", 0x1000, 4), []);
    }

    #[test]
    fn ascii_and_wide_strings() {
        // Two NULs after "ab" keep its 'b' from pairing with the wide string as UTF-16.
        let mut data = b"\x00\x01x=%d\n\x00hello world\x00ab\x00\x00".to_vec();
        data.extend_from_slice(&[b'W', 0, b'i', 0, b'd', 0, b'e', 0, 0, 0]);
        let strings = find_strings(&data, 0x2000, 4);
        let summary: Vec<_> = strings.iter().map(|s| (s.address - 0x2000, s.text.as_str(), s.wide)).collect();
        assert_eq!(summary, [(2, "x=%d", false), (8, "hello world", false), (24, "Wide", true)]);
        assert_eq!(find_strings(b"x=%d", 0, 3)[0].text, "x=%d", "string at the end of the buffer");
        assert!(find_strings(b"abc", 0, 4).is_empty());
    }

    #[test]
    fn referenced_strings() {
        let s = |data: &[u8]| referenced_string(data);
        assert_eq!(s(b"Usage:\n  prog FILE\0"), Some(("Usage:\\n  prog FILE".into(), false)));
        assert_eq!(s(b"OK\0"), Some(("OK".into(), false)));
        assert_eq!(s(b"%d\n\0"), Some(("%d\\n".into(), false)));
        assert_eq!(s(b"C:\\x\0"), Some(("C:\\\\x".into(), false)));
        assert_eq!(s("Grüße, 世界\0".as_bytes()), Some(("Grüße, 世界".into(), false)));
        assert_eq!(s(b"A\0"), None, "one character");
        assert_eq!(s(b"ab\x01"), None, "not terminated and short");
        assert_eq!(s(b"abcd\x01"), Some(("abcd".into(), false)));
        assert_eq!(s(b"\x48\x89\xe5\x00"), None, "code bytes");
        let utf32: Vec<u8> = "wide\0".chars().flat_map(|c| (c as u32).to_le_bytes()).collect();
        assert_eq!(s(&utf32), Some(("wide".into(), true)));
        let utf16: Vec<u8> = "wïde\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(s(&utf16), Some(("wïde".into(), true)));
    }
}
