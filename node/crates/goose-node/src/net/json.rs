//! Strict JSON for what strangers send (INTERFACE §1, chain3/goosenode/net/wire.py `parse_object`):
//! UTF-8 without a byte order mark, one object at the top, no fraction or exponent, whole numbers of
//! at most 9 digits, no key twice, nesting no deeper than a bound, at most MAX_TOKENS brackets and at
//! most MAX_VALUES values and object keys in all. The parser is a plain recursive descent whose depth
//! is bounded before it recurses.
//!
//! The big shapes (lists of hex strings: headers, blocks, transaction ids) are not built as a tree of
//! values: a [`ListSpec`] names a key of the top object whose list is read straight into byte vectors,
//! so a long list of anything else costs nothing beyond its own text.

use std::collections::BTreeMap;

use serde_json::{Map, Number, Value};

use super::wire::{self, Refused};

pub const MAX_TOKENS: usize = 8192;
/// Values (and object keys) one call may build as a tree; lists named by a `ListSpec` are not counted.
pub const MAX_VALUES: usize = 16_384;

/// A key of the top object whose value is a list of hex texts, read into bytes while parsing.
/// `exact`, `item_min` and `item_max` are the bytes of one item (as `wire::hexstr`).
#[derive(Clone, Debug)]
pub struct ListSpec {
    pub key: &'static str,
    pub exact: Option<usize>,
    pub item_min: usize,
    pub item_max: Option<usize>,
    pub max_items: usize,
    pub min_items: usize,
}

impl ListSpec {
    pub fn new(key: &'static str, max_items: usize) -> ListSpec {
        ListSpec {
            key,
            exact: None,
            item_min: 1,
            item_max: None,
            max_items,
            min_items: 0,
        }
    }
}

/// What came of a body: the object (a named list stands in it as `null`) and the lists, each as
/// `wire::hexlist` would give it.
pub struct Parsed {
    pub obj: Map<String, Value>,
    lists: BTreeMap<&'static str, Result<Vec<Vec<u8>>, Refused>>,
}

impl Parsed {
    /// The list of this key (once); the refusal `wire::hexlist` would have given for it.
    pub fn take(&mut self, key: &str) -> Result<Vec<Vec<u8>>, Refused> {
        self.lists
            .remove(key)
            .unwrap_or_else(|| Err(wire::bad(format!("{key}: a list expected"))))
    }
}

pub struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    depth: usize,
    limit: usize,
    tokens: usize,
    values: usize,
    specs: &'a [ListSpec],
    lists: BTreeMap<&'static str, Result<Vec<Vec<u8>>, Refused>>,
}

type R<T> = Result<T, &'static str>;

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn lit(&mut self, word: &[u8], v: Value) -> R<Value> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(v)
        } else {
            Err("not JSON")
        }
    }

    /// One more value or key built; refused beyond the budget of the call.
    fn spend(&mut self) -> R<()> {
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err("too many values");
        }
        Ok(())
    }

    fn value(&mut self) -> R<Value> {
        self.spend()?;
        self.ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.lit(b"true", Value::Bool(true)),
            Some(b'f') => self.lit(b"false", Value::Bool(false)),
            Some(b'n') => self.lit(b"null", Value::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            Some(b'N') | Some(b'I') => Err("not a JSON value"),
            _ => Err("not JSON"),
        }
    }

    fn open(&mut self) -> R<()> {
        self.tokens += 1;
        if self.tokens > MAX_TOKENS {
            return Err("too many brackets");
        }
        self.depth += 1;
        if self.depth > self.limit {
            return Err("nesting too deep");
        }
        self.i += 1;
        Ok(())
    }

    fn object(&mut self) -> R<Value> {
        self.open()?;
        let mut m = Map::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Object(m));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err("not JSON");
            }
            self.spend()?;
            let k = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err("not JSON");
            }
            self.i += 1;
            let spec = if self.depth == 1 {
                self.specs.iter().find(|s| s.key == k)
            } else {
                None
            };
            let v = match spec {
                Some(spec) => {
                    let spec = spec.clone();
                    let r = self.hexlist(&spec)?;
                    // a second list of this key is a duplicate key, refused below
                    self.lists.entry(spec.key).or_insert(r);
                    Value::Null
                }
                None => self.value()?,
            };
            if m.contains_key(&k) {
                return Err("duplicate key");
            }
            m.insert(k, v);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Object(m));
                }
                _ => return Err("not JSON"),
            }
        }
    }

    fn array(&mut self) -> R<Value> {
        self.open()?;
        let mut v = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
            return Ok(Value::Array(v));
        }
        loop {
            v.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    self.depth -= 1;
                    return Ok(Value::Array(v));
                }
                _ => return Err("not JSON"),
            }
        }
    }

    /// The value of a named key as a list of hex texts. Its syntax is checked in full; what is wrong
    /// with its content is the refusal `wire::hexlist` gives, found after the whole body was read.
    fn hexlist(&mut self, spec: &ListSpec) -> R<Result<Vec<Vec<u8>>, Refused>> {
        self.ws();
        if self.peek() != Some(b'[') {
            self.value()?;
            return Ok(Err(wire::bad(format!("{}: a list expected", spec.key))));
        }
        self.open()?;
        let mut items: Vec<Vec<u8>> = Vec::new();
        let mut count = 0usize;
        let mut first_bad: Option<Refused> = None;
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            self.depth -= 1;
        } else {
            loop {
                self.ws();
                count += 1;
                let wanted = count <= spec.max_items && first_bad.is_none();
                if wanted && self.peek() == Some(b'"') {
                    let s = self.string()?;
                    match wire::hexstr(&s, spec.key, spec.exact, spec.item_max, spec.item_min) {
                        Ok(b) => items.push(b),
                        Err(e) => first_bad = Some(e),
                    }
                } else {
                    if wanted {
                        first_bad = Some(Refused::new("bad_hex", format!("{}: hex text expected", spec.key), 400));
                    }
                    // read for its syntax and let go of it at once: the item is not a cost (what it
                    // holds is), so give back the one `value` takes for it
                    self.values = self.values.saturating_sub(1);
                    drop(self.value()?);
                }
                self.ws();
                match self.peek() {
                    Some(b',') => self.i += 1,
                    Some(b']') => {
                        self.i += 1;
                        self.depth -= 1;
                        break;
                    }
                    _ => return Err("not JSON"),
                }
            }
        }
        Ok(if count > spec.max_items {
            Err(Refused::new(
                "too_large",
                format!("{}: at most {} items", spec.key, spec.max_items),
                413,
            ))
        } else if count < spec.min_items {
            Err(wire::bad(format!("{}: too few items", spec.key)))
        } else if let Some(e) = first_bad {
            Err(e)
        } else {
            Ok(items)
        })
    }

    fn hex4(&mut self) -> R<u32> {
        let s = self.b.get(self.i..self.i + 4).ok_or("not JSON")?;
        let t = std::str::from_utf8(s).map_err(|_| "not JSON")?;
        let n = u32::from_str_radix(t, 16).map_err(|_| "not JSON")?;
        if !t.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("not JSON");
        }
        self.i += 4;
        Ok(n)
    }

    fn string(&mut self) -> R<String> {
        self.i += 1; // the opening quote
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.b.len() && self.b[self.i] != b'"' && self.b[self.i] != b'\\' && self.b[self.i] >= 0x20 {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "not UTF-8")?);
            match self.peek() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = self.peek().ok_or("not JSON")?;
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) && self.b[self.i..].starts_with(b"\\u") {
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                } else {
                                    out.push('\u{FFFD}');
                                    cp = lo;
                                }
                            }
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err("not JSON"),
                    }
                }
                _ => return Err("not JSON"),
            }
        }
    }

    fn number(&mut self) -> R<Value> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let ds = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let digits = &self.b[ds..self.i];
        if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {
            return Err("not JSON");
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err("a number with a fraction or exponent is not allowed");
        }
        let text = std::str::from_utf8(&self.b[start..self.i]).unwrap();
        if text.len() > 9 {
            return Err("a number is too long");
        }
        let n: i64 = text.parse().map_err(|_| "not JSON")?;
        Ok(Value::Number(Number::from(n)))
    }
}

/// The body as one JSON object. An empty body is the empty object (calls without keys).
pub fn parse_object(raw: &[u8], depth_limit: usize) -> Result<Map<String, Value>, &'static str> {
    Ok(parse_object_lists(raw, depth_limit, &[])?.obj)
}

/// [`parse_object`], with the lists of `specs` read straight into bytes.
pub fn parse_object_lists(raw: &[u8], depth_limit: usize, specs: &[ListSpec]) -> Result<Parsed, &'static str> {
    if raw.is_empty() {
        return Ok(Parsed {
            obj: Map::new(),
            lists: BTreeMap::new(),
        });
    }
    let text = std::str::from_utf8(raw).map_err(|_| "not UTF-8")?;
    if text.starts_with('\u{feff}') {
        return Err("a byte order mark");
    }
    let mut p = Parser {
        b: raw,
        i: 0,
        depth: 0,
        limit: depth_limit,
        tokens: 0,
        values: 0,
        specs,
        lists: BTreeMap::new(),
    };
    let v = p.value()?;
    p.ws();
    if p.i != raw.len() {
        return Err("not JSON");
    }
    match v {
        Value::Object(obj) => Ok(Parsed { obj, lists: p.lists }),
        _ => Err("the body is not an object"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ListSpec {
        let mut s = ListSpec::new("l", 2);
        s.exact = Some(1);
        s
    }

    #[test]
    fn lists_come_out_as_bytes_with_the_refusals_of_hexlist() {
        let ok = |b: &[u8]| parse_object_lists(b, 4, &[spec()]).unwrap().take("l");
        assert_eq!(
            ok(b"{\"l\":[\"0a\",\"\\u0062\\u0063\"]}").unwrap(),
            vec![vec![10], vec![0xbc]]
        );
        assert!(ok(b"{\"l\":[]}").unwrap().is_empty());
        assert_eq!(ok(b"{\"l\":3}").unwrap_err().error, "bad_request");
        assert_eq!(ok(b"{\"l\":[1]}").unwrap_err().error, "bad_hex");
        assert_eq!(ok(b"{\"l\":[\"0A\"]}").unwrap_err().error, "bad_hex");
        assert_eq!(ok(b"{\"l\":[\"0a0b\"]}").unwrap_err().error, "bad_hex");
        // too many items beat a bad item; both are found only after the whole body is read
        assert_eq!(ok(b"{\"l\":[1,\"0a\",\"0a\"]}").unwrap_err().error, "too_large");
        // what is wrong with the syntax or the keys is still wrong, wherever the list stands
        assert!(parse_object_lists(b"{\"l\":[\"0a\"],\"l\":[]}", 4, &[spec()]).is_err());
        assert!(parse_object_lists(b"{\"l\":[\"0a\",}", 4, &[spec()]).is_err());
        assert!(parse_object_lists(b"{\"l\":[[[[[1]]]]]}", 4, &[spec()]).is_err());
        // a list of the same key below the top is an ordinary value
        let p = parse_object_lists(b"{\"a\":{\"l\":[1,2,3]}}", 4, &[spec()]).unwrap();
        assert!(p.obj["a"]["l"].is_array());
    }

    #[test]
    fn a_call_builds_a_bounded_number_of_values() {
        let mut b = b"{\"a\":[".to_vec();
        b.extend(std::iter::repeat_n(&b"0,"[..], MAX_VALUES).flatten());
        b.extend_from_slice(b"0]}");
        assert_eq!(parse_object(&b, 4).unwrap_err(), "too many values");
        let mut b = b"{\"a\":[".to_vec();
        b.extend(std::iter::repeat_n(&b"0,"[..], 1000).flatten());
        b.extend_from_slice(b"0]}");
        assert!(parse_object(&b, 4).is_ok());
    }

    #[test]
    fn strict() {
        assert!(parse_object(b"{\"a\":1}", 4).is_ok());
        assert!(parse_object(b"", 4).unwrap().is_empty());
        assert_eq!(parse_object(b"{\"a\":1,\"a\":2}", 4).unwrap_err(), "duplicate key");
        assert!(parse_object(b"{\"a\":1.5}", 4).is_err());
        assert!(parse_object(b"{\"a\":1e3}", 4).is_err());
        assert!(parse_object(b"{\"a\":1234567890}", 4).is_err());
        assert!(parse_object(b"{\"a\":[[[[1]]]]}", 4).is_err());
        assert!(parse_object(b"{\"a\":[[[1]]]}", 4).is_ok());
        assert!(parse_object(b"[1]", 4).is_err());
        assert!(parse_object(b"{\"a\":NaN}", 4).is_err());
        assert!(parse_object("\u{feff}{}".as_bytes(), 4).is_err());
        assert!(parse_object(b"{\"a\":\"x\\u0041\"} x", 4).is_err());
        assert_eq!(parse_object(b"{\"a\":\"x\\u0041\"}", 4).unwrap()["a"], "xA");
        let deep = vec![b'['; 1_000_000];
        let mut d = b"{\"a\":".to_vec();
        d.extend(deep);
        assert!(parse_object(&d, 4).is_err());
    }
}
