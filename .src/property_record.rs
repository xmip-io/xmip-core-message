//! What a Xmip Stream has of its Message's Context, in the Message's record: each
//! property by its place there.

use codec::CodecError;
use codec::cursor::Cursor;
use codec::field::text;
use codec::writer::ByteWriter;
use context::Context;
use context::property::word;
use context::record::{borrowed_text, read_scalar, scalar};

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
