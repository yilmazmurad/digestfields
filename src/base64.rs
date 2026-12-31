//! RFC 4648 standard base64 used by RFC 9651 Byte Sequences.

use crate::error::ParseError;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` as standard base64 with `=` padding.
#[must_use]
pub fn encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(ALPHABET[(n & 63) as usize] as char);
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn decode_char(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard base64.
///
/// Missing padding is accepted, as RFC 9651 requires parsers to synthesise it.
/// Characters outside the alphabet, interior padding, and leftover sextets that
/// cannot form a byte are rejected. Non-zero pad bits are accepted.
pub fn decode(input: &str) -> Result<Vec<u8>, ParseError> {
    let bytes = input.as_bytes();
    if bytes
        .iter()
        .any(|c| !matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'='))
    {
        return Err(ParseError::InvalidBase64);
    }

    let pad_start = bytes.iter().position(|&c| c == b'=').unwrap_or(bytes.len());
    if bytes[pad_start..].iter().any(|&c| c != b'=') {
        return Err(ParseError::InvalidBase64);
    }
    let pads = bytes.len() - pad_start;
    if pads > 2 {
        return Err(ParseError::InvalidBase64);
    }

    let data = &bytes[..pad_start];
    if pads > 0 && bytes.len() % 4 != 0 {
        return Err(ParseError::InvalidBase64);
    }
    match (data.len() % 4, pads) {
        (0, 0) => {}
        (2, 0 | 2) => {}
        (3, 0 | 1) => {}
        (0, _) if pads > 0 => return Err(ParseError::InvalidBase64),
        (1, _) => return Err(ParseError::InvalidBase64),
        _ => return Err(ParseError::InvalidBase64),
    }

    let mut out = Vec::with_capacity(data.len() * 3 / 4);
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let n = (u32::from(decode_char(chunk[0]).ok_or(ParseError::InvalidBase64)?) << 18)
            | (u32::from(decode_char(chunk[1]).ok_or(ParseError::InvalidBase64)?) << 12)
            | (u32::from(decode_char(chunk[2]).ok_or(ParseError::InvalidBase64)?) << 6)
            | u32::from(decode_char(chunk[3]).ok_or(ParseError::InvalidBase64)?);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    match chunks.remainder() {
        [a, b] => {
            let n = (u32::from(decode_char(*a).ok_or(ParseError::InvalidBase64)?) << 18)
                | (u32::from(decode_char(*b).ok_or(ParseError::InvalidBase64)?) << 12);
            out.push((n >> 16) as u8);
        }
        [a, b, c] => {
            let n = (u32::from(decode_char(*a).ok_or(ParseError::InvalidBase64)?) << 18)
                | (u32::from(decode_char(*b).ok_or(ParseError::InvalidBase64)?) << 12)
                | (u32::from(decode_char(*c).ok_or(ParseError::InvalidBase64)?) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        [] => {}
        _ => return Err(ParseError::InvalidBase64),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_rfc4648_vectors() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"f"), "Zg==");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(decode("Zg==").unwrap(), b"f");
        assert_eq!(decode("Zg").unwrap(), b"f");
        assert_eq!(decode("Zm8=").unwrap(), b"fo");
        assert_eq!(decode("Zm8").unwrap(), b"fo");
        assert_eq!(decode("Zm9v").unwrap(), b"foo");
    }

    #[test]
    fn rejects_invalid_alphabet_and_padding() {
        assert!(decode("Zg== ").is_err());
        assert!(decode("Z===").is_err());
        assert!(decode("Zm9v====").is_err());
        assert!(decode("!!!!").is_err());
        assert!(decode("Z").is_err());
    }
}
