//! Context properties in a Message's record: a value by its kind, and what a
//! Xmip Stream has of its Message's Context by its place there.

use codec::CodecError;
use codec::cursor::Cursor;
use codec::field::{counted, read_counted, text};
use codec::writer::ByteWriter;
use context::Context;
use context::property::word;
use xcore::ScalarValue;

/// A Stream's context properties, `own`, each as where it stands in its
/// Message's Context, `held`, from one, where that has it as it is, else
/// nought and the property whole.
pub(crate) fn kept(out: &mut Vec<u8>, own: &Context, held: &Context) {
    out.varint(own.iter().len() as u64);
    for (name, value) in own.iter() {
        let place = held
            .position(name)
            .filter(|_| held.get(name) == Some(value));
        if let Some(place) = place {
            out.varint(place as u64 + 1);
        } else {
            out.varint(0);
            text(out, name);
            scalar(out, value);
        }
    }
}

pub(crate) fn read_kept(cursor: &mut Cursor<'_>, held: &Context) -> codec::Result<Context> {
    let count = cursor.varint()?;
    let room = usize::try_from(count).unwrap_or(usize::MAX);
    let mut own = Context::with_room(room.min(cursor.remaining().len()));
    for _ in 0..count {
        let (name, value) = match cursor.varint()? {
            0 => (word(borrowed_text(cursor)?), read_scalar(cursor)?),
            place => usize::try_from(place - 1)
                .ok()
                .and_then(|place| held.at(place))
                .ok_or_else(|| {
                    CodecError::new(format!("the Message has no {place} context properties"))
                })?,
        };
        own = own.with_value(name, value);
    }
    Ok(own)
}

pub(crate) fn borrowed_text<'a>(cursor: &mut Cursor<'a>) -> codec::Result<&'a str> {
    std::str::from_utf8(read_counted(cursor)?)
        .map_err(|_utf8| CodecError::new("text that is not UTF-8"))
}

/// A Context value: its kind's number, then the value.
pub(crate) fn scalar(out: &mut Vec<u8>, value: &ScalarValue) {
    match value {
        ScalarValue::Null => {
            out.byte(0);
        }
        ScalarValue::Bool(yes) => {
            out.byte(1).byte(u8::from(*yes));
        }
        ScalarValue::Integer(integer) => {
            out.byte(2).i64_be(*integer);
        }
        ScalarValue::Decimal(decimal) => {
            out.byte(3).u64_be(decimal.to_bits());
        }
        ScalarValue::Text(value) => {
            out.byte(4);
            text(out, value);
        }
        ScalarValue::Binary(bytes) => {
            counted(out.byte(5), bytes);
        }
    }
}

pub(crate) fn read_scalar(cursor: &mut Cursor<'_>) -> Result<ScalarValue, CodecError> {
    Ok(match cursor.byte()? {
        0 => ScalarValue::Null,
        1 => ScalarValue::Bool(cursor.byte()? != 0),
        2 => ScalarValue::Integer(cursor.i64_be()?),
        3 => ScalarValue::Decimal(f64::from_bits(cursor.u64_be()?)),
        4 => ScalarValue::Text(word(borrowed_text(cursor)?)),
        5 => ScalarValue::Binary(read_counted(cursor)?.to_vec()),
        other => {
            return Err(CodecError::new(format!(
                "no Context value kind is numbered {other}"
            )));
        }
    })
}
