//! Type-directed flat encoding of component values.
//!
//! Both sides know the WIT, so nothing on the wire names a type or a field:
//! integers and floats are little-endian at their own width; `bool` is one
//! byte; `string` and `list<u8>` are a `u32` byte length and the bytes; every
//! other list is a `u32` count and its items; records and tuples are their
//! fields in order; `option` is a presence byte; `result` is `0` (ok) or `1`
//! (err); `enum` and `variant` are a `u32` case index. Resources, futures and
//! streams are refused: no Velvet world has them.

use wasmtime::component::{Type, Val};

pub type Result<T> = std::result::Result<T, String>;

pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.rest.split_at_checked(n).ok_or("frame is truncated")?;
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("{other} is not a flag byte")),
        }
    }

    pub fn bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    pub fn string(&mut self) -> Result<String> {
        String::from_utf8(self.bytes()?).map_err(|_| "string is not UTF-8".to_owned())
    }

    pub fn option<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        if self.flag()? {
            read(self).map(Some)
        } else {
            Ok(None)
        }
    }

    /// The items of a list. Each item takes at least one byte of the frame, so
    /// a count larger than what is left is refused before anything is reserved.
    pub fn list<T>(&mut self, mut read: impl FnMut(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        let count = self.u32()? as usize;
        if count > self.rest.len() {
            return Err(format!("list count {count} exceeds the frame"));
        }
        (0..count).map(|_| read(self)).collect()
    }

    pub fn finish(self) -> Result<()> {
        match self.rest.len() {
            0 => Ok(()),
            n => Err(format!("{n} trailing bytes in frame")),
        }
    }
}

pub fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    // Guest memory is capped at 128 MiB and callers' frames at u32::MAX.
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

pub fn put_option<T>(out: &mut Vec<u8>, value: Option<T>, put: impl FnOnce(&mut Vec<u8>, T)) {
    out.push(value.is_some().into());
    if let Some(value) = value {
        put(out, value);
    }
}

fn case_index<'a>(mut names: impl Iterator<Item = &'a str>, name: &str) -> Result<u32> {
    names
        .position(|n| n == name)
        .map(|i| i as u32)
        .ok_or_else(|| format!("unknown case `{name}`"))
}

pub fn decode(r: &mut Reader<'_>, ty: &Type) -> Result<Val> {
    Ok(match ty {
        Type::Bool => Val::Bool(r.flag()?),
        Type::S8 => Val::S8(i8::from_le_bytes(r.array()?)),
        Type::U8 => Val::U8(r.u8()?),
        Type::S16 => Val::S16(i16::from_le_bytes(r.array()?)),
        Type::U16 => Val::U16(r.u16()?),
        Type::S32 => Val::S32(i32::from_le_bytes(r.array()?)),
        Type::U32 => Val::U32(r.u32()?),
        Type::S64 => Val::S64(i64::from_le_bytes(r.array()?)),
        Type::U64 => Val::U64(u64::from_le_bytes(r.array()?)),
        Type::Float32 => Val::Float32(f32::from_le_bytes(r.array()?)),
        Type::Float64 => Val::Float64(f64::from_le_bytes(r.array()?)),
        Type::Char => Val::Char(char::from_u32(r.u32()?).ok_or("invalid char")?),
        Type::String => Val::String(r.string()?),
        Type::List(list) => {
            let item = list.ty();
            Val::List(r.list(|r| decode(r, &item))?)
        }
        Type::Record(record) => Val::Record(
            record
                .fields()
                .map(|f| Ok((f.name.to_owned(), decode(r, &f.ty)?)))
                .collect::<Result<_>>()?,
        ),
        Type::Tuple(tuple) => Val::Tuple(
            tuple
                .types()
                .map(|t| decode(r, &t))
                .collect::<Result<_>>()?,
        ),
        Type::Variant(variant) => {
            let index = r.u32()? as usize;
            let case = variant
                .cases()
                .nth(index)
                .ok_or("variant case out of range")?;
            let payload = case.ty.map(|t| decode(r, &t)).transpose()?.map(Box::new);
            Val::Variant(case.name.to_owned(), payload)
        }
        Type::Enum(names) => {
            let index = r.u32()? as usize;
            let name = names.names().nth(index).ok_or("enum case out of range")?;
            Val::Enum(name.to_owned())
        }
        Type::Option(option) => Val::Option(r.option(|r| decode(r, &option.ty()))?.map(Box::new)),
        Type::Result(result) => {
            let failed = r.flag()?;
            let side = if failed { result.err() } else { result.ok() };
            let payload = side.map(|t| decode(r, &t)).transpose()?.map(Box::new);
            Val::Result(if failed { Err(payload) } else { Ok(payload) })
        }
        other => return Err(format!("type {other:?} is not supported")),
    })
}

pub fn encode(out: &mut Vec<u8>, ty: &Type, value: &Val) -> Result<()> {
    match (ty, value) {
        (_, Val::Bool(v)) => out.push((*v).into()),
        (_, Val::S8(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::U8(v)) => out.push(*v),
        (_, Val::S16(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::U16(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::S32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::U32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::S64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::U64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::Float32(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::Float64(v)) => out.extend_from_slice(&v.to_le_bytes()),
        (_, Val::Char(v)) => out.extend_from_slice(&u32::from(*v).to_le_bytes()),
        (_, Val::String(v)) => put_bytes(out, v.as_bytes()),
        (Type::List(list), Val::List(items)) => {
            out.extend_from_slice(&(items.len() as u32).to_le_bytes());
            let item = list.ty();
            for value in items {
                encode(out, &item, value)?;
            }
        }
        (Type::Record(record), Val::Record(fields)) => {
            for (field, (_, value)) in record.fields().zip(fields) {
                encode(out, &field.ty, value)?;
            }
        }
        (Type::Tuple(tuple), Val::Tuple(values)) => {
            for (ty, value) in tuple.types().zip(values) {
                encode(out, &ty, value)?;
            }
        }
        (Type::Variant(variant), Val::Variant(name, payload)) => {
            let index = case_index(variant.cases().map(|c| c.name), name)?;
            out.extend_from_slice(&index.to_le_bytes());
            let ty = variant.cases().nth(index as usize).and_then(|c| c.ty);
            if let (Some(ty), Some(value)) = (ty, payload) {
                encode(out, &ty, value)?;
            }
        }
        (Type::Enum(names), Val::Enum(name)) => {
            out.extend_from_slice(&case_index(names.names(), name)?.to_le_bytes());
        }
        (Type::Option(option), Val::Option(value)) => {
            out.push(value.is_some().into());
            if let Some(value) = value {
                encode(out, &option.ty(), value)?;
            }
        }
        (Type::Result(result), Val::Result(value)) => {
            let (tag, ty, payload) = match value {
                Ok(payload) => (0, result.ok(), payload),
                Err(payload) => (1, result.err(), payload),
            };
            out.push(tag);
            if let (Some(ty), Some(value)) = (ty, payload) {
                encode(out, &ty, value)?;
            }
        }
        (ty, _) => return Err(format!("type {ty:?} is not supported")),
    }
    Ok(())
}
