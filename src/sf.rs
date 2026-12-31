//! Minimal RFC 9651 Structured Fields parser and serializer.
//!
//! This module implements the subset required by RFC 9530: Dictionaries whose
//! members are Byte Sequences or Integers, with parameters ignored after a
//! successful parse.

use crate::base64;
use crate::error::ParseError;

/// A parsed Dictionary member value used by Digest Fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberValue {
    /// A Byte Sequence (`:base64:`).
    Bytes(Vec<u8>),
    /// An Integer.
    Integer(i64),
}

/// One Dictionary member, in serialization order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Member key.
    pub key: String,
    /// Member value.
    pub value: MemberValue,
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Result<Self, ParseError> {
        if !input.is_ascii() {
            return Err(ParseError::NonAscii);
        }
        Ok(Self {
            input: input.as_bytes(),
            pos: 0,
        })
    }

    fn rest(&self) -> &[u8] {
        &self.input[self.pos..]
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn consume(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn discard_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn discard_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_key(&mut self) -> Result<String, ParseError> {
        let first = self.peek().ok_or(ParseError::Malformed)?;
        if !is_lcalpha(first) && first != b'*' {
            return Err(ParseError::Malformed);
        }
        let start = self.pos;
        self.pos += 1;
        while let Some(c) = self.peek() {
            if is_key_char(c) {
                self.pos += 1;
            } else {
                break;
            }
        }
        std::str::from_utf8(&self.input[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| ParseError::NonAscii)
    }

    fn parse_byte_sequence(&mut self) -> Result<Vec<u8>, ParseError> {
        if self.consume() != Some(b':') {
            return Err(ParseError::Malformed);
        }
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b':' {
                break;
            }
            self.pos += 1;
        }
        if self.consume() != Some(b':') {
            return Err(ParseError::Malformed);
        }
        let encoded = std::str::from_utf8(&self.input[start..self.pos - 1])
            .map_err(|_| ParseError::NonAscii)?;
        base64::decode(encoded)
    }

    fn parse_integer(&mut self) -> Result<i64, ParseError> {
        let mut sign = 1i64;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            sign = -1;
        }
        if !matches!(self.peek(), Some(b'0'..=b'9')) {
            return Err(ParseError::Malformed);
        }
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            return Err(ParseError::UnexpectedType);
        }
        let digits = self.pos - start;
        if digits > 15 {
            return Err(ParseError::Malformed);
        }
        let text =
            std::str::from_utf8(&self.input[start..self.pos]).map_err(|_| ParseError::NonAscii)?;
        let value: i64 = text.parse().map_err(|_| ParseError::Malformed)?;
        Ok(value * sign)
    }

    fn parse_string(&mut self) -> Result<(), ParseError> {
        if self.consume() != Some(b'"') {
            return Err(ParseError::Malformed);
        }
        loop {
            match self.consume() {
                None => return Err(ParseError::Malformed),
                Some(b'"') => return Ok(()),
                Some(b'\\') => match self.consume() {
                    Some(b'"' | b'\\') => {}
                    _ => return Err(ParseError::Malformed),
                },
                Some(c) if (0x20..=0x7e).contains(&c) => {}
                Some(_) => return Err(ParseError::Malformed),
            }
        }
    }

    fn parse_token(&mut self) -> Result<(), ParseError> {
        let first = self.peek().ok_or(ParseError::Malformed)?;
        if !first.is_ascii_alphabetic() && first != b'*' {
            return Err(ParseError::Malformed);
        }
        self.pos += 1;
        while let Some(c) = self.peek() {
            if is_tchar(c) || c == b':' || c == b'/' {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_boolean(&mut self) -> Result<(), ParseError> {
        if self.consume() != Some(b'?') {
            return Err(ParseError::Malformed);
        }
        match self.consume() {
            Some(b'0' | b'1') => Ok(()),
            _ => Err(ParseError::Malformed),
        }
    }

    fn parse_bare_item(&mut self) -> Result<MemberValue, ParseError> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => self.parse_integer().map(MemberValue::Integer),
            Some(b':') => self.parse_byte_sequence().map(MemberValue::Bytes),
            Some(b'"') => {
                self.parse_string()?;
                Err(ParseError::UnexpectedType)
            }
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => {
                self.parse_token()?;
                Err(ParseError::UnexpectedType)
            }
            Some(b'?') => {
                self.parse_boolean()?;
                Err(ParseError::UnexpectedType)
            }
            Some(b'@' | b'%') => Err(ParseError::UnexpectedType),
            Some(b'(') => Err(ParseError::UnexpectedType),
            _ => Err(ParseError::Malformed),
        }
    }

    fn skip_parameters(&mut self) -> Result<(), ParseError> {
        while self.peek() == Some(b';') {
            self.pos += 1;
            self.discard_sp();
            let _ = self.parse_key()?;
            if self.peek() == Some(b'=') {
                self.pos += 1;
                self.skip_bare_item()?;
            }
        }
        Ok(())
    }

    fn skip_bare_item(&mut self) -> Result<(), ParseError> {
        match self.peek() {
            Some(b'-' | b'0'..=b'9') => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                if !matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(ParseError::Malformed);
                }
                let start = self.pos;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
                if self.peek() == Some(b'.') {
                    self.pos += 1;
                    let frac = self.pos;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    if self.pos == frac || self.pos - frac > 3 || self.pos - start > 16 {
                        return Err(ParseError::Malformed);
                    }
                } else if self.pos - start > 15 {
                    return Err(ParseError::Malformed);
                }
                Ok(())
            }
            Some(b':') => {
                let _ = self.parse_byte_sequence()?;
                Ok(())
            }
            Some(b'"') => self.parse_string(),
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => self.parse_token(),
            Some(b'?') => self.parse_boolean(),
            Some(b'@') => {
                self.pos += 1;
                let _ = self.parse_integer()?;
                Ok(())
            }
            Some(b'%') => Err(ParseError::Malformed),
            _ => Err(ParseError::Malformed),
        }
    }

    fn parse_item_or_inner_list(&mut self) -> Result<MemberValue, ParseError> {
        if self.peek() == Some(b'(') {
            return Err(ParseError::UnexpectedType);
        }
        let value = self.parse_bare_item()?;
        self.skip_parameters()?;
        Ok(value)
    }
}

fn is_lcalpha(c: u8) -> bool {
    c.is_ascii_lowercase()
}

fn is_key_char(c: u8) -> bool {
    is_lcalpha(c) || c.is_ascii_digit() || matches!(c, b'_' | b'-' | b'.' | b'*')
}

fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parses a Structured Dictionary.
pub fn parse_dictionary(input: &str) -> Result<Vec<Member>, ParseError> {
    let mut parser = Parser::new(input)?;
    parser.discard_sp();
    let mut members: Vec<Member> = Vec::new();

    if parser.rest().is_empty() {
        return Ok(members);
    }

    loop {
        let key = parser.parse_key()?;
        let value = if parser.peek() == Some(b'=') {
            parser.pos += 1;
            parser.parse_item_or_inner_list()?
        } else {
            parser.skip_parameters()?;
            return Err(ParseError::UnexpectedType);
        };

        if let Some(existing) = members.iter_mut().find(|m| m.key == key) {
            existing.value = value;
        } else {
            members.push(Member { key, value });
        }

        parser.discard_ows();
        if parser.rest().is_empty() {
            return Ok(members);
        }
        if parser.consume() != Some(b',') {
            return Err(ParseError::Malformed);
        }
        parser.discard_ows();
        if parser.rest().is_empty() {
            return Err(ParseError::Malformed);
        }
    }
}

/// Serializes a Dictionary of Byte Sequences.
#[must_use]
pub fn serialize_byte_dictionary<'a, I>(members: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let mut out = String::new();
    for (i, (key, bytes)) in members.into_iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(key);
        out.push('=');
        out.push(':');
        out.push_str(&base64::encode(bytes));
        out.push(':');
    }
    out
}

/// Serializes a Dictionary of Integers.
#[must_use]
pub fn serialize_integer_dictionary<'a, I>(members: I) -> String
where
    I: IntoIterator<Item = (&'a str, i64)>,
{
    let mut out = String::new();
    for (i, (key, value)) in members.into_iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(key);
        out.push('=');
        out.push_str(&value.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_byte_dictionary() {
        let members = parse_dictionary("sha-256=:Zg==:, sha-512=:Zm8=:").unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].key, "sha-256");
        assert_eq!(members[0].value, MemberValue::Bytes(b"f".to_vec()));
    }

    #[test]
    fn duplicate_keys_keep_last() {
        let members = parse_dictionary("sha-256=:Zg==:, sha-256=:Zm8=:").unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].value, MemberValue::Bytes(b"fo".to_vec()));
    }

    #[test]
    fn rejects_trailing_comma_and_uppercase_key() {
        assert!(parse_dictionary("sha-256=:Zg==:,").is_err());
        assert!(parse_dictionary("SHA-256=:Zg==:").is_err());
        assert!(parse_dictionary("sha-256=:Zg==: extra").is_err());
    }

    #[test]
    fn ignores_parameters() {
        let members = parse_dictionary("sha-256=:Zg==:;foo=1").unwrap();
        assert_eq!(members[0].value, MemberValue::Bytes(b"f".to_vec()));
    }
}
