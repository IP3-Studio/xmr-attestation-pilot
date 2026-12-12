//! Stage 1 of the addendum's JSON rules (section 7): parse the whole
//! document, refuse duplicate keys at any depth, require exactly the expected
//! keys, and convert each value only after it matches its exact pattern.
//! Every failure is `BadJson`; the caller names the field in its detail.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;
use xmr_attest_protocol::hex;

/// A stage-1 failure, with a short description of what was wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadJson(pub String);

fn bad(what: impl Into<String>) -> BadJson {
    BadJson(what.into())
}

/// JSON value that refuses duplicate object keys (serde_json keeps the last).
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Strict;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E>(self, b: bool) -> Result<Strict, E> {
                Ok(Strict(Value::Bool(b)))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Strict, E> {
                Ok(Strict(Value::from(n)))
            }
            fn visit_str<E>(self, s: &str) -> Result<Strict, E> {
                Ok(Strict(Value::String(s.to_owned())))
            }
            fn visit_string<E>(self, s: String) -> Result<Strict, E> {
                Ok(Strict(Value::String(s)))
            }
            fn visit_unit<E>(self) -> Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(Strict(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
                let mut out = Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    let Strict(v) = map.next_value()?;
                    if out.insert(k.clone(), v).is_some() {
                        return Err(de::Error::custom(format!("duplicate key {k:?}")));
                    }
                }
                Ok(Strict(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}

/// Parse a whole document, refusing duplicate keys at any depth.
pub fn parse(bytes: &[u8]) -> Result<Value, BadJson> {
    serde_json::from_slice::<Strict>(bytes).map(|s| s.0).map_err(|e| bad(format!("invalid JSON: {e}")))
}

/// An object with exactly `keys` (no key missing, none extra).
pub struct Obj<'a> {
    map: &'a Map<String, Value>,
    path: &'a str,
}

pub fn object<'a>(v: &'a Value, keys: &[&str], path: &'a str) -> Result<Obj<'a>, BadJson> {
    let map = v.as_object().ok_or_else(|| bad(format!("{path}: expected an object")))?;
    for k in keys {
        if !map.contains_key(*k) {
            return Err(bad(format!("{path}: missing key {k:?}")));
        }
    }
    if let Some(k) = map.keys().find(|k| !keys.contains(&k.as_str())) {
        return Err(bad(format!("{path}: unknown key {k:?}")));
    }
    Ok(Obj { map, path })
}

impl<'a> Obj<'a> {
    pub fn value(&self, k: &str) -> &'a Value {
        &self.map[k]
    }

    pub fn str(&self, k: &str) -> Result<&'a str, BadJson> {
        self.map[k].as_str().ok_or_else(|| bad(format!("{}.{k}: expected a string", self.path)))
    }

    /// `0|[1-9][0-9]*` in ASCII, at most `u64::MAX`.
    pub fn dec_u64(&self, k: &str) -> Result<u64, BadJson> {
        dec_u64(self.str(k)?).ok_or_else(|| bad(format!("{}.{k}: expected a u64 decimal string", self.path)))
    }

    pub fn dec_u32(&self, k: &str) -> Result<u32, BadJson> {
        self.dec_u64(k)?
            .try_into()
            .map_err(|_| bad(format!("{}.{k}: expected a u32 decimal string", self.path)))
    }

    /// Exactly 64 lowercase hex characters.
    pub fn hex32(&self, k: &str) -> Result<[u8; 32], BadJson> {
        hex::decode32(self.str(k)?).map_err(|_| bad(format!("{}.{k}: expected 64 lowercase hex characters", self.path)))
    }

    /// An even number of lowercase hex characters.
    pub fn hex_bytes(&self, k: &str) -> Result<Vec<u8>, BadJson> {
        hex::decode(self.str(k)?).map_err(|_| bad(format!("{}.{k}: expected lowercase hex", self.path)))
    }

    /// A JSON integer `0|[1-9][0-9]*` that fits in u16 (no sign, fraction,
    /// exponent or boolean; serde_json keeps `1.0` and `1e0` as floats).
    pub fn int_u16(&self, k: &str) -> Result<u16, BadJson> {
        self.map[k]
            .as_u64()
            .filter(|_| self.map[k].is_u64())
            .and_then(|x| u16::try_from(x).ok())
            .ok_or_else(|| bad(format!("{}.{k}: expected an integer 0..65535", self.path)))
    }

    pub fn int_u8(&self, k: &str) -> Result<u8, BadJson> {
        u8::try_from(self.int_u16(k)?).map_err(|_| bad(format!("{}.{k}: expected an integer 0..255", self.path)))
    }

    pub fn bool(&self, k: &str) -> Result<bool, BadJson> {
        self.map[k].as_bool().ok_or_else(|| bad(format!("{}.{k}: expected true or false", self.path)))
    }

    pub fn array(&self, k: &str) -> Result<&'a Vec<Value>, BadJson> {
        self.map[k].as_array().ok_or_else(|| bad(format!("{}.{k}: expected an array", self.path)))
    }
}

/// `0|[1-9][0-9]*` in ASCII, at most `u64::MAX`. Checked before parsing,
/// because `u64::from_str` also accepts `+1` and `01`.
pub fn dec_u64(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let pattern_ok = !b.is_empty() && b.iter().all(u8::is_ascii_digit) && (b == b"0" || b[0] != b'0');
    if !pattern_ok || b.len() > 20 {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_strings() {
        assert_eq!(dec_u64("0"), Some(0));
        assert_eq!(dec_u64("18446744073709551615"), Some(u64::MAX));
        for s in ["", "01", "+1", "-1", " 1", "1 ", "1_000", "18446744073709551616", "١", "1.0", "1e3"] {
            assert_eq!(dec_u64(s), None, "{s:?}");
        }
    }

    #[test]
    fn objects() {
        assert!(parse(br#"{"a":"1","a":"2"}"#).is_err());
        assert!(parse(br#"{"x":{"a":1,"a":1}}"#).is_err());
        assert!(parse(br#"{"a":"1"} x"#).is_err());
        let v = parse(br#"{"a":"1","b":7,"c":1.0}"#).unwrap();
        assert!(object(&v, &["a", "b"], "t").is_err());
        assert!(object(&v, &["a", "b", "c", "d"], "t").is_err());
        let o = object(&v, &["a", "b", "c"], "t").unwrap();
        assert_eq!(o.dec_u64("a"), Ok(1));
        assert_eq!(o.int_u16("b"), Ok(7));
        assert!(o.int_u16("c").is_err());
        assert!(o.dec_u64("b").is_err());
        let arr = parse(br#"["a","b"]"#).unwrap();
        assert!(object(&arr, &[], "t").is_err());
    }
}
