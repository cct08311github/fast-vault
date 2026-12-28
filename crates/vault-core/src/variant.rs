//! The KDBX variant dictionary, kept in file order so it is written back as read.
use std::collections::HashSet;

use crate::error::{Error, Result};

#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    U32(u32),
    U64(u64),
    Bool(bool),
    I32(i32),
    I64(i64),
    String(String),
    Bytes(Vec<u8>),
}

#[derive(Clone, PartialEq, Eq)]
pub struct VariantDict {
    version: u16,
    items: Vec<(String, Value)>,
}

impl Default for VariantDict {
    fn default() -> Self {
        Self {
            version: 0x0100,
            items: Vec::new(),
        }
    }
}

const BAD: Error = Error::Damaged("variant dictionary");

/// Reads fixed and length-prefixed fields; shared with the KDBX headers.
pub(crate) struct Cursor<'a> {
    pub data: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .data
            .split_at_checked(len)
            .ok_or(Error::Damaged("unexpected end"))?;
        self.data = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    /// An `Int32` size followed by that many bytes.
    pub fn sized(&mut self) -> Result<&'a [u8]> {
        let len = i32::from_le_bytes(self.array()?);
        self.take(usize::try_from(len).map_err(|_| Error::Damaged("negative size"))?)
    }
}

pub(crate) fn put_sized(out: &mut Vec<u8>, parts: &[&[u8]]) -> Result<()> {
    let len = parts.iter().map(|p| p.len()).sum::<usize>();
    let len = i32::try_from(len).map_err(|_| Error::TooLarge)?;
    out.extend(len.to_le_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(())
}

fn fixed<const N: usize>(data: &[u8]) -> Result<[u8; N]> {
    data.try_into().map_err(|_| BAD)
}

impl VariantDict {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut c = Cursor { data };
        let version = u16::from_le_bytes(c.array()?);
        if version >> 8 != 1 {
            return Err(Error::Unsupported("variant dictionary version"));
        }
        let mut items = Vec::new();
        let mut names = HashSet::new();
        loop {
            let kind = c.u8()?;
            if kind == 0 {
                break;
            }
            let name = std::str::from_utf8(c.sized()?).map_err(|_| BAD)?;
            let raw = c.sized()?;
            let value = match kind {
                0x04 => Value::U32(u32::from_le_bytes(fixed(raw)?)),
                0x05 => Value::U64(u64::from_le_bytes(fixed(raw)?)),
                0x08 => match raw {
                    [0] => Value::Bool(false),
                    [1] => Value::Bool(true),
                    _ => return Err(BAD),
                },
                0x0C => Value::I32(i32::from_le_bytes(fixed(raw)?)),
                0x0D => Value::I64(i64::from_le_bytes(fixed(raw)?)),
                0x18 => Value::String(std::str::from_utf8(raw).map_err(|_| BAD)?.to_owned()),
                0x42 => Value::Bytes(raw.to_vec()),
                _ => return Err(Error::Unsupported("variant value type")),
            };
            if !names.insert(name) {
                return Err(Error::Damaged("duplicate dictionary name"));
            }
            items.push((name.to_owned(), value));
        }
        if !c.data.is_empty() {
            return Err(BAD);
        }
        Ok(Self { version, items })
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut out = self.version.to_le_bytes().to_vec();
        for (name, value) in &self.items {
            let (kind, raw): (u8, &[u8]) = match value {
                Value::U32(v) => (0x04, &v.to_le_bytes()),
                Value::U64(v) => (0x05, &v.to_le_bytes()),
                Value::Bool(v) => (0x08, &[u8::from(*v)]),
                Value::I32(v) => (0x0C, &v.to_le_bytes()),
                Value::I64(v) => (0x0D, &v.to_le_bytes()),
                Value::String(v) => (0x18, v.as_bytes()),
                Value::Bytes(v) => (0x42, v),
            };
            out.push(kind);
            put_sized(&mut out, &[name.as_bytes()])?;
            put_sized(&mut out, &[raw])?;
        }
        out.push(0);
        Ok(out)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        self.items.iter().find(|i| i.0 == name).map(|i| &i.1)
    }

    /// Replaces in place, otherwise appends.
    pub fn set(&mut self, name: &str, value: Value) {
        match self.items.iter_mut().find(|i| i.0 == name) {
            Some(item) => item.1 = value,
            None => self.items.push((name.to_owned(), value)),
        }
    }

    pub fn remove(&mut self, name: &str) {
        self.items.retain(|i| i.0 != name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_types() -> VariantDict {
        let mut d = VariantDict::default();
        d.set("u32", Value::U32(7));
        d.set("u64", Value::U64(u64::MAX));
        d.set("bool", Value::Bool(true));
        d.set("i32", Value::I32(-1));
        d.set("i64", Value::I64(i64::MIN));
        d.set("string", Value::String("中文".into()));
        d.set("bytes", Value::Bytes(vec![0, 1, 2]));
        d
    }

    fn item(kind: u8, name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend((name.len() as i32).to_le_bytes());
        out.extend(name);
        out.extend((value.len() as i32).to_le_bytes());
        out.extend(value);
        out
    }

    fn dict(version: u16, items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = version.to_le_bytes().to_vec();
        out.extend(items.concat());
        out.push(0);
        out
    }

    #[test]
    fn round_trips_every_type_in_order() {
        let d = all_types();
        let bytes = d.serialize().unwrap();
        let back = VariantDict::parse(&bytes).unwrap();
        assert!(back == d);
        assert_eq!(back.serialize().unwrap(), bytes);
    }

    #[test]
    fn known_layout() {
        let bytes = dict(0x0100, &[item(0x04, b"P", &4u32.to_le_bytes())]);
        let d = VariantDict::parse(&bytes).unwrap();
        assert!(d.get("P") == Some(&Value::U32(4)));
        assert_eq!(d.serialize().unwrap(), bytes);
    }

    #[test]
    fn set_replaces_in_place_and_remove_drops() {
        let mut d = all_types();
        let first = d.serialize().unwrap();
        d.set("u32", Value::U32(7));
        assert_eq!(d.serialize().unwrap(), first);
        d.remove("u32");
        assert!(d.get("u32").is_none());
    }

    #[test]
    fn keeps_a_newer_minor_version() {
        let bytes = dict(0x0105, &[]);
        assert_eq!(
            VariantDict::parse(&bytes).unwrap().serialize().unwrap(),
            bytes
        );
    }

    #[test]
    fn refuses_what_it_cannot_keep() {
        let one = item(0x08, b"a", &[1]);
        let bad: [Vec<u8>; 9] = [
            dict(0x0200, &[]),
            dict(0x0000, &[]),
            dict(0x0100, &[item(0x07, b"a", &[1])]),
            dict(0x0100, &[one.clone(), one.clone()]),
            dict(0x0100, &[item(0x04, b"a", &[1])]),
            dict(0x0100, &[item(0x08, b"a", &[2])]),
            dict(0x0100, &[item(0x18, b"a", &[0xff])]),
            dict(0x0100, &[item(0x18, &[0xff], b"a")]),
            [dict(0x0100, &[]), vec![0]].concat(),
        ];
        for (i, bytes) in bad.iter().enumerate() {
            assert!(VariantDict::parse(bytes).is_err(), "case {i}");
        }
        let good = dict(0x0100, &[one]);
        for len in 0..good.len() {
            assert!(VariantDict::parse(&good[..len]).is_err(), "cut at {len}");
        }
        let mut negative = dict(0x0100, &[]);
        negative.splice(2..2, [0x04, 0xff, 0xff, 0xff, 0xff]);
        assert!(VariantDict::parse(&negative).is_err());
    }
}
