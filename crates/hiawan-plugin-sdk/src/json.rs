//! Минимальные JSON-утилиты без внешних зависимостей.
//! Достаточно для NDJSON кадров dns.sock и разбора config.json.

use std::fmt::Write as _;
use std::string::String;
use std::vec::Vec;

#[derive(Debug, Clone, PartialEq)]
pub enum JVal {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JVal::Num(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Экранирование строки для JSON.
pub fn escape_json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < '\u{20}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// NDJSON кадр для dns.sock: {"domain":"...","ips":[...],"ttl":...,"rcode":...}
pub fn encode_dns_record(domain: &str, ips: &[String], ttl: u32, rcode: u8) -> String {
    let mut out = String::with_capacity(64 + domain.len() + ips.len() * 20);
    out.push_str("{\"domain\":");
    out.push_str(&escape_json_string(domain));
    out.push_str(",\"ips\":[");
    for (i, ip) in ips.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&escape_json_string(ip));
    }
    let _ = write!(out, "],\"ttl\":{},\"rcode\":{}}}", ttl, rcode);
    out
}

/// JSON-RPC 2.0 успешный ответ с уже готовым JSON-значением `result`.
pub fn rpc_ok(id: Option<u64>, result_json: &str) -> String {
    let id = id.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result_json}}}")
}

/// JSON-RPC 2.0 ошибка; `message` экранируется тем же хелпером, что и dns.sock.
pub fn rpc_err(id: Option<u64>, code: i64, message: &str) -> String {
    let id = id.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        escape_json_string(message)
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonErr {
    Unexpected(char),
    Eof,
    BadNumber,
    BadEscape,
    Depth,
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }
    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }
    fn parse_val(&mut self) -> Result<JVal, JsonErr> {
        self.skip_ws();
        match self.peek().ok_or(JsonErr::Eof)? {
            b'"' => Ok(JVal::Str(self.parse_str()?)),
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b't' => {
                self.expect(b"true")?;
                Ok(JVal::Bool(true))
            }
            b'f' => {
                self.expect(b"false")?;
                Ok(JVal::Bool(false))
            }
            b'n' => {
                self.expect(b"null")?;
                Ok(JVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            c => Err(JsonErr::Unexpected(c as char)),
        }
    }
    fn expect(&mut self, s: &[u8]) -> Result<(), JsonErr> {
        for &c in s {
            if self.next() != Some(c) {
                return Err(JsonErr::Eof);
            }
        }
        Ok(())
    }
    fn parse_str(&mut self) -> Result<String, JsonErr> {
        if self.next() != Some(b'"') {
            return Err(JsonErr::Unexpected('"'));
        }
        let mut out = String::new();
        loop {
            let c = self.next().ok_or(JsonErr::Eof)?;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.next().ok_or(JsonErr::Eof)?;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut cp: u32 = 0;
                            for _ in 0..4 {
                                let h = self.next().ok_or(JsonErr::Eof)?;
                                let d = match h {
                                    b'0'..=b'9' => (h - b'0') as u32,
                                    b'a'..=b'f' => (h - b'a' + 10) as u32,
                                    b'A'..=b'F' => (h - b'A' + 10) as u32,
                                    _ => return Err(JsonErr::BadEscape),
                                };
                                cp = (cp << 4) | d;
                            }
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            } else {
                                out.push('\u{FFFD}');
                            }
                        }
                        _ => return Err(JsonErr::BadEscape),
                    }
                }
                c if (0x20..0x80).contains(&c) => out.push(c as char),
                c if c >= 0x80 => {
                    // decode UTF-8 from this byte onward
                    self.i -= 1;
                    let rest = &self.b[self.i..];
                    if let Ok(s) = std::str::from_utf8(rest) {
                        if let Some(ch) = s.chars().next() {
                            out.push(ch);
                            self.i += ch.len_utf8();
                        } else {
                            return Err(JsonErr::Eof);
                        }
                    } else {
                        // try to decode one char leniently
                        let len = match c {
                            0xC0..=0xDF => 2,
                            0xE0..=0xEF => 3,
                            0xF0..=0xF7 => 4,
                            _ => 1,
                        };
                        let end = (self.i + len).min(self.b.len());
                        if let Ok(s) = std::str::from_utf8(&self.b[self.i..end]) {
                            for ch in s.chars() {
                                out.push(ch);
                            }
                        }
                        self.i = end;
                    }
                }
                _ => return Err(JsonErr::BadEscape),
            }
        }
        Ok(out)
    }
    fn parse_num(&mut self) -> Result<JVal, JsonErr> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| JsonErr::BadNumber)?;
        let n: i64 = s.parse().map_err(|_| JsonErr::BadNumber)?;
        Ok(JVal::Num(n))
    }
    fn parse_arr(&mut self) -> Result<JVal, JsonErr> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(JsonErr::Depth);
        }
        self.expect(b"[")?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(JVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.next().ok_or(JsonErr::Eof)? {
                b',' => {}
                b']' => break,
                c => return Err(JsonErr::Unexpected(c as char)),
            }
        }
        self.depth -= 1;
        Ok(JVal::Arr(items))
    }
    fn parse_obj(&mut self) -> Result<JVal, JsonErr> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(JsonErr::Depth);
        }
        self.expect(b"{")?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(JVal::Obj(items));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(JsonErr::Unexpected(':'));
            }
            let v = self.parse_val()?;
            items.push((k, v));
            self.skip_ws();
            match self.next().ok_or(JsonErr::Eof)? {
                b',' => {}
                b'}' => break,
                c => return Err(JsonErr::Unexpected(c as char)),
            }
        }
        self.depth -= 1;
        Ok(JVal::Obj(items))
    }
}

pub fn parse(input: &str) -> Result<JVal, JsonErr> {
    let mut p = P {
        b: input.as_bytes(),
        i: 0,
        depth: 0,
    };
    let v = p.parse_val()?;
    p.skip_ws();
    if p.i != p.b.len() {
        return Err(JsonErr::Unexpected(p.b[p.i] as char));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_and_encode_dns_record() {
        assert_eq!(escape_json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        let s = encode_dns_record("example.com", &["1.2.3.4".into(), "::1".into()], 300, 0);
        assert_eq!(
            s,
            "{\"domain\":\"example.com\",\"ips\":[\"1.2.3.4\",\"::1\"],\"ttl\":300,\"rcode\":0}"
        );
    }

    #[test]
    fn parse_object_and_accessors() {
        let v = parse("{\"a\":\"b\",\"n\":1,\"t\":true,\"f\":false,\"z\":null,\"arr\":[1,\"x\"]}")
            .unwrap();
        assert_eq!(v.get("a").and_then(|x| x.as_str()), Some("b"));
        assert_eq!(v.get("n").and_then(|x| x.as_u64()), Some(1));
        assert_eq!(v.get("t").and_then(|x| x.as_bool()), Some(true));
        assert_eq!(v.get("f").and_then(|x| x.as_bool()), Some(false));
        assert!(matches!(v.get("z"), Some(JVal::Null)));
        assert_eq!(v.get("arr").and_then(|x| x.as_arr()).unwrap().len(), 2);
    }

    #[test]
    fn parse_errors() {
        assert!(parse("{").is_err());
        assert!(parse("\"\\q\"").is_err());
        assert!(parse("1 2").is_err());
    }

    #[test]
    fn rpc_helpers_render_contract() {
        assert_eq!(
            rpc_ok(Some(7), "{\"state\":\"up\"}"),
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"state\":\"up\"}}"
        );
        assert_eq!(
            rpc_err(None, -32600, "bad\nline"),
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"bad\\nline\"}}"
        );
    }

    #[test]
    fn escape_covers_all_control_paths() {
        assert_eq!(
            escape_json_string("\r\t\u{1}\u{1f}"),
            "\"\\r\\t\\u0001\\u001f\""
        );
    }

    #[test]
    fn parse_covers_all_string_escapes() {
        let text = r#""\"\\\/\b\f\n\r\t\u0041\uD800""#;
        let value = parse(text).unwrap();
        assert_eq!(value.as_str(), Some("\"\\/\u{8}\u{c}\n\r\tA\u{FFFD}"));
        assert_eq!(parse("\"é\"").unwrap().as_str(), Some("é"));
    }

    #[test]
    fn parse_rejects_bad_unicode_escapes() {
        assert!(parse(r#""\uZZZZ""#).is_err());
        assert!(parse(r#""\u12""#).is_err());
        assert!(parse("x").is_err());
        assert!(parse("tru").is_err());
        assert!(parse("fals").is_err());
        assert!(parse("nul").is_err());
    }

    #[test]
    fn parse_covers_remaining_error_and_depth_branches() {
        assert!(JVal::Num(1).as_bool().is_none());
        assert_eq!(parse(r#""\u00ff""#).unwrap().as_str(), Some("ÿ"));
        assert!(parse("\"\u{1}\"").is_err());

        let deep_arr = format!("{}{}", "[".repeat(33), "]".repeat(33));
        assert!(parse(&deep_arr).is_err());
        let deep_obj = format!("{}{}", "{\"a\":".repeat(33), "}".repeat(33));
        assert!(parse(&deep_obj).is_err());

        assert!(parse("[1 2]").is_err());
        assert!(parse("{\"a\" 1}").is_err());
        assert!(parse("{\"a\":1 2}").is_err());
    }
}
