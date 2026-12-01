//! JSON produced by JavaScript. `JSON.stringify` writes an unpaired UTF-16 surrogate (possible in
//! any JS string, e.g. a value typed into a web form) as an escape such as `"\ud83d"`, which
//! serde_json rejects. The pre-WASM extension encrypted `JSON.stringify(item)`, so such escapes
//! can sit inside existing vault envelopes. They are read as U+FFFD, as `TextEncoder` does.

use serde::de::DeserializeOwned;

pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    serde_json::from_slice(bytes).or_else(|err| match replace_lone_surrogates(bytes) {
        Some(fixed) => serde_json::from_slice(&fixed),
        None => Err(err),
    })
}

fn hex4(b: &[u8]) -> Option<u16> {
    std::str::from_utf8(b.get(..4)?).ok().and_then(|h| u16::from_str_radix(h, 16).ok())
}

/// Rewrites unpaired `\uD800`–`\uDFFF` escapes to `�`; None when there are none.
fn replace_lone_surrogates(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len());
    let mut changed = false;
    let mut i = 0;
    while i < src.len() {
        if src[i] != b'\\' || i + 1 >= src.len() {
            out.push(src[i]);
            i += 1;
            continue;
        }
        if src[i + 1] != b'u' {
            out.extend_from_slice(&src[i..i + 2]); // `\\`, `\"`, `\n`, ...: never a surrogate
            i += 2;
            continue;
        }
        match hex4(&src[i + 2..]) {
            Some(hi @ 0xD800..=0xDBFF)
                if src.get(i + 6..i + 8) == Some(b"\\u")
                    && hex4(&src[i + 8..]).is_some_and(|lo| (0xDC00..=0xDFFF).contains(&lo)) =>
            {
                let _ = hi;
                out.extend_from_slice(&src[i..i + 12]);
                i += 12;
            }
            Some(0xD800..=0xDFFF) => {
                out.extend_from_slice(b"\\uFFFD");
                changed = true;
                i += 6;
            }
            _ => {
                out.extend_from_slice(&src[i..i + 2]);
                i += 2;
            }
        }
    }
    changed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::from_slice;

    #[test]
    fn unpaired_surrogate_escapes_read_as_replacement_character() {
        let s: String = from_slice(br#""a\ud83db""#).unwrap();
        assert_eq!(s, "a\u{fffd}b");
        let s: String = from_slice(b"\"\\udc00\\ud83d\\ude00\"").unwrap();
        assert_eq!(s, "\u{fffd}\u{1f600}");
        // An escaped backslash followed by text that looks like an escape is left alone.
        let s: String = from_slice(br#""\\ud83d""#).unwrap();
        assert_eq!(s, "\\ud83d");
        assert!(from_slice::<String>(br#""unterminated"#).is_err());
    }
}
