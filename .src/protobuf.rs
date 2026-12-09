//! The Protocol Buffers wire format, walked: a message is a run of fields,
//! each a varint tag — the field number and the wire type — followed by as
//! many bytes as the wire type says; a length-delimited stream is messages
//! each behind a varint length. The walk finds where every top-level field's
//! value lies and what wire type carries it; nothing is decoded.
//!
//! One walk for everything in Xmip that reads the format: the protobuf shape
//! sections by it, and the protobuf contract checks a schema against the
//! fields it finds. Until 2026-09-23 the contract had its own, which refused
//! every group — a proto2 message with one, or an unknown field that was
//! one — and let field numbers past the format's range through
//! (open-problems.md, problem 25, row c).

use codec::varint;

use crate::Stop;
use crate::scan;
use std::ops::Range;

/// The largest field number the format allows.
const LARGEST_FIELD: u32 = (1 << 29) - 1;

/// How a field's value is carried, named as the specification names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireType {
    /// A varint: `int32`, `int64`, `uint`, `sint`, `bool`, an enum.
    Varint,
    /// Eight bytes: `fixed64`, `sfixed64`, `double`.
    I64,
    /// A length then that many bytes: a string, bytes, an embedded message,
    /// a packed repeated field.
    Len,
    /// A start-group tag to its end-group tag; proto2's legacy nesting.
    Group,
    /// Four bytes: `fixed32`, `sfixed32`, `float`.
    I32,
}

impl WireType {
    /// The number the tag carries for this wire type; a group's start tag.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Varint => 0,
            Self::I64 => 1,
            Self::Len => 2,
            Self::Group => 3,
            Self::I32 => 5,
        }
    }

    /// The media type suffix a part of this wire type carries.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Varint => "varint",
            Self::I64 => "i64",
            Self::Len => "len",
            Self::Group => "group",
            Self::I32 => "i32",
        }
    }
}

/// One top-level field: its number, its wire type and where its value lies
/// — the varint's bytes, the eight or four bytes, the bytes behind a
/// length, or the bytes between a group's two tags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub number: u32,
    pub wire: WireType,
    pub value: Range<usize>,
}

/// The top-level fields of the message that is `bytes[range]`.
///
/// # Errors
/// A field number outside the format's range, a wire type the format does
/// not have, a group that never ends or ends without starting, or a message
/// that ends inside a field.
pub fn fields(bytes: &[u8], range: Range<usize>) -> Result<Vec<Field>, Stop> {
    let mut reader = Reader::new(bytes, range);
    let mut fields = Vec::new();
    while let Some(tag) = reader.tag()? {
        let value = reader.value(tag)?;
        fields.push(Field {
            number: tag.number,
            wire: tag.wire,
            value,
        });
    }
    Ok(fields)
}

/// The messages of a length-delimited stream: each behind its varint
/// length, the last ending exactly where the bytes do.
///
/// # Errors
/// The stream ends inside a message's length or inside the message.
pub fn delimited(bytes: &[u8]) -> Result<Vec<Range<usize>>, Stop> {
    let mut at = 0;
    let mut messages = Vec::new();
    while at < bytes.len() {
        let (length, start) = scan::varint(bytes, at)?;
        let end = usize::try_from(length)
            .ok()
            .and_then(|length| start.checked_add(length))
            .filter(|end| *end <= bytes.len())
            .ok_or(("the stream ends inside a message", bytes.len()))?;
        messages.push(start..end);
        at = end;
    }
    Ok(messages)
}

/// The tag of field `number` carried as `wire`.
#[must_use]
pub fn encode_tag(number: u32, wire: WireType) -> Vec<u8> {
    let mut out = Vec::with_capacity(varint::MAX_LENGTH);
    write_tag(&mut out, number, wire);
    out
}

/// Field `number` holding `bytes` behind their length.
#[must_use]
pub fn encode_delimited(number: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 2 * varint::MAX_LENGTH);
    write_delimited(&mut out, number, bytes);
    out
}

/// The tag of field `number` carried as `wire`, appended to `out`: the
/// writing half of [`Reader::tag`], and what every other writer here opens
/// with.
#[inline]
pub fn write_tag(out: &mut Vec<u8>, number: u32, wire: WireType) {
    varint::encode_into(out, (u64::from(number) << 3) | u64::from(wire.number()));
}

/// Field `number` as a varint holding `value`: an `int64` or `uint64`, a
/// `uint32`, a `bool`, an enum. A negative `int64` is its two's-complement
/// bits, ten bytes, as the format writes it.
#[inline]
pub fn write_varint(out: &mut Vec<u8>, number: u32, value: u64) {
    write_tag(out, number, WireType::Varint);
    varint::encode_into(out, value);
}

/// Field `number` as eight bytes, least significant first: a `fixed64`, an
/// `sfixed64` as its bits, a `double` as `f64::to_bits`.
#[inline]
pub fn write_i64(out: &mut Vec<u8>, number: u32, bits: u64) {
    write_tag(out, number, WireType::I64);
    out.extend_from_slice(&bits.to_le_bytes());
}

/// Field `number` holding `bytes` behind their length: a string, bytes, or
/// an embedded message already written.
#[inline]
pub fn write_delimited(out: &mut Vec<u8>, number: u32, bytes: &[u8]) {
    write_tag(out, number, WireType::Len);
    varint::encode_into(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Field `number` holding the embedded message `body` writes, behind its
/// length.
///
/// The length is known only once the body is written. One byte is held
/// for it, which is all a length under 128 takes — most messages' — and a
/// longer one moves the body along once for the bytes it needs. Nothing is
/// written twice or into a buffer of its own.
pub fn write_message(out: &mut Vec<u8>, number: u32, body: impl FnOnce(&mut Vec<u8>)) {
    write_tag(out, number, WireType::Len);
    let head = out.len();
    out.push(0);
    let start = out.len();
    body(out);
    let end = out.len();
    let length = end - start;
    if let Ok(short @ 0..0x80) = u8::try_from(length) {
        out[head] = short;
        return;
    }
    let written = varint::encode(length as u64);
    let extra = written.len() - 1;
    out.resize(end + extra, 0);
    out.copy_within(start..end, start + extra);
    out[head..=head + extra].copy_from_slice(&written);
}

/// A field's tag: its number, its wire type and the byte it starts at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    pub number: u32,
    pub wire: WireType,
    pub at: usize,
}

/// The walk one field at a time: a tag, then its value.
///
/// Split in two so that a reader holding a schema can judge the tag before
/// the value is read. A known field whose wire type is not the schema's is
/// the departure, and it is found at the tag; read the value first and the
/// same bytes read as a length run past the end, and the operator is told
/// the message is cut short instead of which field is wrong.
#[derive(Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    /// At the start of the message that is `bytes[range]`.
    #[must_use]
    pub fn new(bytes: &'a [u8], range: Range<usize>) -> Self {
        Self {
            bytes: &bytes[..range.end],
            at: range.start,
            end: range.end,
        }
    }

    /// The next field's tag, or `None` where the message ends.
    ///
    /// # Errors
    /// A field number outside the format's range, a wire type the format
    /// does not have, or an end-group tag with no group open.
    pub fn tag(&mut self) -> Result<Option<Tag>, Stop> {
        if self.at >= self.end {
            return Ok(None);
        }
        match self.any_tag()? {
            (tag, false) => Ok(Some(tag)),
            (tag, true) => Err(("an end group without its start", tag.at)),
        }
    }

    /// Where the value of the field `tag` lies, and past it.
    ///
    /// # Errors
    /// The message ends inside the value, or a group never ends.
    pub fn value(&mut self, tag: Tag) -> Result<Range<usize>, Stop> {
        self.value_at(tag, 0)
    }

    /// A tag, and whether it closes a group.
    fn any_tag(&mut self) -> Result<(Tag, bool), Stop> {
        let at = self.at;
        let (raw, next) = scan::varint(self.bytes, at)?;
        // A number past u32 is past the format's range too, so both are one
        // refusal.
        let Ok(number @ 1..=LARGEST_FIELD) = u32::try_from(raw >> 3) else {
            return Err(("a field number outside the format's range", at));
        };
        let (wire, closes) = match raw & 7 {
            0 => (WireType::Varint, false),
            1 => (WireType::I64, false),
            2 => (WireType::Len, false),
            3 => (WireType::Group, false),
            4 => (WireType::Group, true),
            5 => (WireType::I32, false),
            _ => return Err(("a wire type the format does not have", at)),
        };
        self.at = next;
        Ok((Tag { number, wire, at }, closes))
    }

    fn value_at(&mut self, tag: Tag, depth: usize) -> Result<Range<usize>, Stop> {
        let at = self.at;
        let value = match tag.wire {
            WireType::Varint => at..scan::varint(self.bytes, at)?.1,
            WireType::I64 => at..at + 8,
            WireType::I32 => at..at + 4,
            WireType::Len => {
                let (length, start) = scan::varint(self.bytes, at)?;
                let Ok(length) = usize::try_from(length) else {
                    return Err(("a length too large", at));
                };
                start..start.saturating_add(length)
            }
            WireType::Group => return self.group(tag, depth),
        };
        if value.end > self.end {
            return Err(("the message ends inside a field", self.end));
        }
        self.at = value.end;
        Ok(value)
    }

    /// A group's fields, to the end tag that carries its number; the value
    /// is the bytes between the two tags. A group `depth` groups down is
    /// level `depth + 1`, read to [`codec::depth::MAX_DEPTH`] and refused
    /// past it rather than the stack.
    fn group(&mut self, open: Tag, depth: usize) -> Result<Range<usize>, Stop> {
        if codec::depth::within(depth + 1, "a Protocol Buffers group").is_err() {
            return Err(("groups nest past the levels Xmip reads", open.at));
        }
        let start = self.at;
        while self.at < self.end {
            match self.any_tag()? {
                (tag, true) if tag.number == open.number => return Ok(start..tag.at),
                (tag, true) => return Err(("an end group without its start", tag.at)),
                (tag, false) => {
                    self.value_at(tag, depth + 1)?;
                }
            }
        }
        Err(("a group never ends", self.end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn what_is_written_walks_back_as_the_fields_it_wrote() {
        // The specification's own example: field 1 varint 150 is 08 96 01.
        let mut out = Vec::new();
        write_varint(&mut out, 1, 150);
        assert_eq!(out, [0x08, 0x96, 0x01]);

        write_i64(&mut out, 2, 7.5f64.to_bits());
        write_message(&mut out, 3, |inner| {
            write_delimited(inner, 1, b"testing");
            write_message(inner, 2, |_| {});
        });
        let walked = fields(&out, 0..out.len()).expect("walks");
        let shape: Vec<(u32, WireType)> = walked.iter().map(|f| (f.number, f.wire)).collect();
        assert_eq!(
            shape,
            [
                (1, WireType::Varint),
                (2, WireType::I64),
                (3, WireType::Len)
            ]
        );
        let bits = u64::from_le_bytes(*out[walked[1].value.clone()].as_array().expect("eight"));
        assert!((f64::from_bits(bits) - 7.5).abs() < f64::EPSILON);
        let inner = fields(&out, walked[2].value.clone()).expect("walks");
        assert_eq!(&out[inner[0].value.clone()], b"testing");
        assert!(
            inner[1].value.is_empty(),
            "an empty message is a zero length"
        );
        assert_eq!(encode_delimited(1, b"ab"), [0x0a, 0x02, b'a', b'b']);
    }

    #[test]
    fn a_cut_varint_stops_the_walk_where_the_bytes_end() {
        assert_eq!(
            fields(b"\x08\x80", 0..2),
            Err(("the bytes end inside a varint", 2))
        );
        assert_eq!(
            delimited(b"\x02\x08\x01\x80"),
            Err(("the bytes end inside a varint", 4))
        );
    }

    #[test]
    fn a_group_is_walked_to_its_end_tag_and_nesting_is_bounded() {
        let bytes = b"\x0b\x08\x01\x13\x10\x02\x14\x0c\x18\x03";
        let fields = fields(bytes, 0..bytes.len()).expect("walks");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].wire, WireType::Group);
        assert_eq!(fields[0].value, 1..7);
        assert_eq!(fields[1].number, 3);
        assert_eq!(fields[1].value, 9..10);

        // Groups of field 1, nested `levels` deep, each closed.
        let nested = |levels: usize| [vec![0x0b; levels], vec![0x0c; levels]].concat();
        let most = codec::depth::MAX_DEPTH;
        assert_matches!(
            super::fields(&nested(most), 0..2 * most),
            Ok(_),
            "the last level"
        );
        assert_eq!(
            super::fields(&nested(most + 1), 0..2 * (most + 1)),
            Err(("groups nest past the levels Xmip reads", most))
        );
        assert_eq!(
            super::fields(b"\x0b\x08\x01", 0..3),
            Err(("a group never ends", 3))
        );
        assert_eq!(
            super::fields(b"\x0b\x14", 0..2),
            Err(("an end group without its start", 1))
        );
    }
}
