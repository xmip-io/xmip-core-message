//! A Message's one binary form: what the Ledger keeps of it, as the body of
//! Xmip Storage's Message record (`runtime-model.md` section 3, *The
//! Ledger*: *Stream written to the Ledger, in chunks; Message record
//! created, referencing that Stream*), and the Message read back from it.
//!
//! **The Message, not its content.** A Section's Stream is in the Ledger
//! already, in chunks, under its own identifier, and a Stream is never
//! copied: the record keeps the Stream's identifier and its media type, and
//! a record read back holds each Stream kept where its caller reads it
//! from — the Ledger's chunks, at the length the Stream's own record keeps
//! — never whole. What the Message accumulates — its lineage, its treatment, its
//! Context — is written whole.
//!
//! **Binary, not JSON.** The record is written for every Message and read
//! by the next step's thread, so the fields are written in their order — no
//! names, no padding: identifiers as 16 bytes big-endian, a count, a length
//! or a generation as a varint, text as its length and its UTF-8 bytes, an
//! absent value as one byte saying so, each enumeration as its number in the
//! form (its word, [`MessagePriority::word`] and its siblings, is what Xmip
//! Storage's columns keep). JSON
//! would spend bytes on names and time on a text parser at every hand-on,
//! and the estate keeps no JSON at rest (ADR-0031 clause 3). The first byte
//! is the form's number, [`FORM`], so a form that follows can still read
//! what this one wrote. A Context value is its kind's number and the value:
//! a boolean as a byte, an integer as 8 bytes big-endian, a decimal as its
//! IEEE 754 bits, text and bytes counted.
//!
//! One form, here, with the type it writes: Xmip Storage keeps the body as
//! it is given, byte for byte, and nothing else writes a Message's. What
//! the bytes hold is [`Recorded`], a [`Form`] (`xmip-core-library-codec`'s
//! one binary form): the Message with each Stream named, not kept, because
//! only the reader knows where a Stream is kept. [`Message::record`] puts
//! the form's number before it (`codec::form::numbered`), and
//! [`Message::from_record`] keeps each Stream where its caller says.

use codec::CodecError;
use codec::cursor::Cursor;
use codec::field::{
    counted, many, optional, place, placed, read_counted, read_many, read_optional, read_text, text,
};
use codec::form::{Form, from_numbered, numbered};
use codec::writer::ByteWriter;
use context::MessageContext;
use std::borrow::Cow;
use std::sync::Arc;
use stream::{Content, Stream};
use xcore::{MessageId, ScalarValue, SectionId, StreamId};

use crate::{
    ExecutionProfile, Message, MessageCreationSource, MessageDurability, MessagePriority,
    MessageSection, MessageTreatment,
};

/// The form's number, the first byte of every record written in it.
pub const FORM: u8 = 2;

/// An enumeration's word, as the enum names its variant: what Xmip
/// Storage's `message` columns keep, and what a search asks them by, with
/// the variant a word names, from the same table.
macro_rules! worded {
    ($kind:ty, $all:expr, $column:literal, { $($variant:ident),+ $(,)? }) => {
        impl $kind {
            #[doc = concat!("Its word, as the enum names it: what Xmip Storage's `message.",
                $column, "` column keeps.")]
            #[must_use]
            pub const fn word(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($variant),)+
                }
            }

            /// The variant `word` names, as `word` writes it.
            #[must_use]
            pub fn worded(word: &str) -> Option<Self> {
                $all.into_iter().find(|variant| variant.word() == word)
            }
        }
    };
}

worded!(MessageCreationSource, SOURCES, "created_by", {
    Receive,
    Assignment,
    Transformation,
    Batch,
    Debatch,
});
worded!(MessagePriority, PRIORITIES, "priority", {
    Immediate,
    High,
    Normal,
    Low,
    Background,
});
worded!(ExecutionProfile, PROFILES, "execution_profile", {
    Conversation,
    Business,
    PassThrough,
});
worded!(MessageDurability, DURABILITIES, "durability", {
    Ephemeral,
    Durable,
    Recoverable,
});

// Every value of each kind, in the order the form numbers them, which only
// grows at its end.
const SOURCES: [MessageCreationSource; 5] = [
    MessageCreationSource::Receive,
    MessageCreationSource::Assignment,
    MessageCreationSource::Transformation,
    MessageCreationSource::Batch,
    MessageCreationSource::Debatch,
];
const PRIORITIES: [MessagePriority; 5] = [
    MessagePriority::Immediate,
    MessagePriority::High,
    MessagePriority::Normal,
    MessagePriority::Low,
    MessagePriority::Background,
];
const PROFILES: [ExecutionProfile; 3] = [
    ExecutionProfile::Conversation,
    ExecutionProfile::Business,
    ExecutionProfile::PassThrough,
];
const DURABILITIES: [MessageDurability; 3] = [
    MessageDurability::Ephemeral,
    MessageDurability::Durable,
    MessageDurability::Recoverable,
];

impl Message {
    /// The Message in its one binary form, after the form's number:
    /// everything but its Sections' content, which each Section names by
    /// its Stream's identifier.
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + 48 * self.context.iter().count());
        numbered(&mut out, FORM, &Recorded::of(self));
        out
    }

    /// The Message `bytes` hold in its one binary form, and nothing after
    /// it, each Section's Stream kept ([`Stream::kept`]) where `content`
    /// says its identifier's bytes are read from — the Ledger's chunks,
    /// which this crate does not reach — and how long the Stream is: its
    /// length has one home, the Stream's own record beside its chunks, not
    /// the Message (the owner, 2026-10-09: *a Message refers to a stream, a
    /// stream is stored in chunks*).
    ///
    /// # Errors
    ///
    /// Where the bytes are not one — another form, a field cut short, a
    /// number naming nothing, text that is not UTF-8, bytes after it — or
    /// `content` failed.
    pub fn from_record(
        bytes: &[u8],
        mut content: impl FnMut(StreamId) -> Result<(u64, Arc<dyn Content>), CodecError>,
    ) -> Result<Self, CodecError> {
        let recorded: Recorded<'_> = from_numbered(bytes, FORM, "a Message record")?;
        let Sections::Decoded(decoded) = recorded.sections else {
            return Err(CodecError::new("expected decoded Message Sections"));
        };
        let sections = decoded
            .into_iter()
            .map(|section| {
                let (length, kept) = content(section.stream)?;
                let media_type = section.media_type.map(Cow::into_owned);
                Ok(MessageSection {
                    section_id: section.section_id,
                    name: section.name.map(Cow::into_owned),
                    stream: Stream::kept(section.stream, length, media_type, kept),
                    contract: section.contract.map(Cow::into_owned),
                })
            })
            .collect::<Result<Vec<_>, CodecError>>()?;
        Ok(Self {
            id: recorded.message_id,
            previous_message_id: recorded.previous_message_id,
            generation: recorded.generation,
            created_by: recorded.created_by,
            treatment: recorded.treatment,
            sections: Arc::from(sections),
            context: recorded.context,
        })
    }
}

/// A Message as its record holds it: everything but its Sections' content,
/// each Section's Stream named by its identifier and its media type. It
/// borrows from the Message it is written from; one read is owned until
/// [`Message::from_record`] keeps each Stream where its caller says.
struct Recorded<'a> {
    message_id: MessageId,
    previous_message_id: Option<MessageId>,
    generation: u32,
    created_by: MessageCreationSource,
    treatment: MessageTreatment,
    sections: Sections<'a>,
    context: Arc<MessageContext>,
}

/// Writing borrows the ordered slice. Only decoding owns a list of descriptors.
enum Sections<'a> {
    Borrowed(&'a [MessageSection]),
    Decoded(Vec<RecordedSection<'a>>),
}

/// A Section as its Message's record holds it: its Stream by identifier.
struct RecordedSection<'a> {
    section_id: SectionId,
    name: Option<Cow<'a, str>>,
    stream: StreamId,
    media_type: Option<Cow<'a, str>>,
    contract: Option<Cow<'a, str>>,
}

impl<'a> Recorded<'a> {
    fn of(message: &'a Message) -> Self {
        Self {
            message_id: message.id,
            previous_message_id: message.previous_message_id,
            generation: message.generation,
            created_by: message.created_by,
            treatment: message.treatment,
            sections: Sections::Borrowed(&message.sections),
            context: Arc::clone(&message.context),
        }
    }
}

impl Form for Recorded<'_> {
    fn write(&self, out: &mut Vec<u8>) {
        out.u128_be(self.message_id.value());
        optional(out, self.previous_message_id, |out, id| {
            out.u128_be(id.value());
        });
        out.varint(u64::from(self.generation));
        out.byte(place(&SOURCES, &self.created_by))
            .byte(place(&PRIORITIES, &self.treatment.priority))
            .byte(place(&PROFILES, &self.treatment.execution_profile))
            .byte(place(&DURABILITIES, &self.treatment.durability));
        match &self.sections {
            Sections::Borrowed(sections) => many(out, sections, |out, section| {
                RecordedSection {
                    section_id: section.section_id,
                    name: section.name.as_deref().map(Cow::Borrowed),
                    stream: section.stream.id(),
                    media_type: section.stream.media_type().map(Cow::Borrowed),
                    contract: section.contract.as_deref().map(Cow::Borrowed),
                }
                .write(out);
            }),
            Sections::Decoded(sections) => many(out, sections, |out, section| section.write(out)),
        }
        let context: Vec<(&str, &ScalarValue)> = self.context.iter().collect();
        many(out, &context, |out, (name, value)| {
            text(out, name);
            scalar(out, value);
        });
    }

    fn read(cursor: &mut Cursor<'_>) -> codec::Result<Self> {
        let message_id = MessageId::new(cursor.u128_be()?);
        let previous_message_id = read_optional(cursor, |c| Ok(MessageId::new(c.u128_be()?)))?;
        let Ok(generation) = u32::try_from(cursor.varint()?) else {
            return Err(CodecError::new("a Message's generation past u32"));
        };
        let created_by = placed(&SOURCES, cursor.byte()?, "Message creation source")?;
        let treatment = MessageTreatment {
            priority: placed(&PRIORITIES, cursor.byte()?, "Message priority")?,
            execution_profile: placed(&PROFILES, cursor.byte()?, "execution profile")?,
            durability: placed(&DURABILITIES, cursor.byte()?, "Message durability")?,
        };
        let sections = Sections::Decoded(read_many(cursor, RecordedSection::read)?);
        let context = read_many(cursor, |c| Ok((read_text(c)?, read_scalar(c)?)))?
            .into_iter()
            .fold(MessageContext::new(), |context, (name, value)| {
                context.with_value(name, value)
            });
        Ok(Self {
            message_id,
            previous_message_id,
            generation,
            created_by,
            treatment,
            sections,
            context: Arc::new(context),
        })
    }
}

impl Form for RecordedSection<'_> {
    fn write(&self, out: &mut Vec<u8>) {
        out.u128_be(self.section_id.value());
        optional(out, self.name.as_deref(), text);
        out.u128_be(self.stream.value());
        optional(out, self.media_type.as_deref(), text);
        optional(out, self.contract.as_deref(), text);
    }

    fn read(cursor: &mut Cursor<'_>) -> codec::Result<Self> {
        Ok(Self {
            section_id: SectionId::new(cursor.u128_be()?),
            name: read_optional(cursor, read_text)?.map(Cow::Owned),
            stream: StreamId::new(cursor.u128_be()?),
            media_type: read_optional(cursor, read_text)?.map(Cow::Owned),
            contract: read_optional(cursor, read_text)?.map(Cow::Owned),
        })
    }
}

/// A Context value: its kind's number, then the value.
fn scalar(out: &mut Vec<u8>, value: &ScalarValue) {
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

fn read_scalar(cursor: &mut Cursor<'_>) -> Result<ScalarValue, CodecError> {
    Ok(match cursor.byte()? {
        0 => ScalarValue::Null,
        1 => ScalarValue::Bool(cursor.byte()? != 0),
        2 => ScalarValue::Integer(cursor.i64_be()?),
        3 => ScalarValue::Decimal(f64::from_bits(cursor.u64_be()?)),
        4 => ScalarValue::Text(read_text(cursor)?),
        5 => ScalarValue::Binary(read_counted(cursor)?.to_vec()),
        other => {
            return Err(CodecError::new(format!(
                "no Context value kind is numbered {other}"
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn context() -> MessageContext {
        MessageContext::new()
            .with_value(
                "xmip.transport.mechanism",
                ScalarValue::Text("circumstance".into()),
            )
            .with_value("xmip.transport.proven", ScalarValue::Bool(false))
            .with_value("Amount", ScalarValue::Integer(-1200))
            .with_value("Rate", ScalarValue::Decimal(0.25))
            .with_value("Nothing", ScalarValue::Null)
            .with_value("Raw", ScalarValue::Binary(vec![0, 255]))
    }

    fn received() -> Message {
        let section = MessageSection {
            section_id: SectionId::new(2),
            name: Some("body".to_string()),
            stream: Stream::new(
                StreamId::new(3),
                b"<Order/>".to_vec(),
                Some("application/xml".into()),
            ),
            contract: Some("xmip-core-contract-xml".to_string()),
        };
        Message::received(
            MessageId::new(1),
            vec![section],
            context(),
            MessageTreatment::PASS_THROUGH,
        )
    }

    /// Content in memory, as the Ledger would read it back.
    struct Kept(&'static [u8]);

    impl Content for Kept {
        fn reader(&self) -> std::io::Result<Box<dyn std::io::Read + Send + '_>> {
            Ok(Box::new(self.0))
        }
    }

    /// Where the one Stream the tests keep is read from; any other is not
    /// kept.
    fn ledger(stream: StreamId) -> Result<(u64, Arc<dyn Content>), CodecError> {
        if stream != StreamId::new(3) {
            return Err(CodecError::new(format!(
                "the Ledger keeps no Stream {stream:?}"
            )));
        }
        Ok((8, Arc::new(Kept(b"<Order/>"))))
    }

    /// The bytes `received()` and its assigned copy are written as, taken
    /// from the encoder that wrote them before the form was a `Form`
    /// (2026-11-13): the form may not change.
    const RECEIVED: &str = concat!(
        "02000000000000000000000000000000010000000402010100000000000000000000000000000002",
        "0104626f647900000000000000000000000000000003010f6170706c69636174696f6e2f786d6c01",
        "16786d69702d636f72652d636f6e74726163742d786d6c0606416d6f756e7402fffffffffffffb50",
        "074e6f7468696e67000452617465033fd000000000000003526177050200ff18786d69702e747261",
        "6e73706f72742e6d656368616e69736d040c63697263756d7374616e636515786d69702e7472616e",
        "73706f72742e70726f76656e0100",
    );
    const ASSIGNED: &str = concat!(
        "02000000000000000000000000000000040100000000000000000000000000000001010104020101",
        "000000000000000000000000000000020104626f647900000000000000000000000000000003010f",
        "6170706c69636174696f6e2f786d6c0116786d69702d636f72652d636f6e74726163742d786d6c06",
        "06416d6f756e7402fffffffffffffb50074e6f7468696e67000452617465033fd000000000000003",
        "526177050200ff18786d69702e7472616e73706f72742e6d656368616e69736d040c63697263756d",
        "7374616e636515786d69702e7472616e73706f72742e70726f76656e0100",
    );

    #[test]
    fn a_message_is_written_byte_for_byte_as_its_form_was() {
        let first = received();
        let assigned = first.assigned(MessageId::new(4), context());
        for (message, golden) in [(first, RECEIVED), (assigned, ASSIGNED)] {
            assert_eq!(codec::hex::encode(&message.record()), golden);
            let bytes = codec::hex::decode(golden).expect("hex");
            assert_eq!(Message::from_record(&bytes, ledger).expect("read"), message);
        }
    }

    #[test]
    fn a_message_comes_back_from_its_record_as_it_was() {
        let first = received();
        let assigned = first.assigned(MessageId::new(4), context());
        for message in [first, assigned] {
            let record = message.record();
            assert_eq!(record[0], FORM);
            assert_eq!(
                Message::from_record(&record, ledger).expect("read"),
                message
            );
        }
    }

    #[test]
    fn a_large_borrowed_batch_matches_the_owned_encoding() {
        let template = received().sections()[0].clone();
        let sections: Vec<MessageSection> = (1..=4096)
            .map(|id| MessageSection {
                section_id: SectionId::new(id),
                name: Some(format!("record {id}")),
                ..template.clone()
            })
            .collect();
        let message = received().transformed(
            MessageId::new(700),
            sections,
            context(),
            MessageCreationSource::Batch,
        );
        let bytes = message.record();
        let decoded: Recorded<'_> = from_numbered(&bytes, FORM, "a Message record").expect("read");
        let mut owned = Vec::new();
        numbered(&mut owned, FORM, &decoded);
        assert_eq!(owned, bytes);
    }

    #[test]
    fn the_record_keeps_the_stream_by_its_identifier_not_its_bytes() {
        let section = MessageSection {
            stream: Stream::new(StreamId::new(3), vec![b'x'; 100_000], None),
            ..received().sections()[0].clone()
        };
        let large = Message::received(
            MessageId::new(1),
            vec![section],
            context(),
            MessageTreatment::BUSINESS,
        );
        assert!(large.record().len() < 400, "{}", large.record().len());
        let read = Message::from_record(&large.record(), |_| {
            Ok((100_000, Arc::new(Kept(b"xxxxxxxxx")) as Arc<dyn Content>))
        })
        .expect("a record keeps no content to check");
        let stream = &read.sections()[0].stream;
        assert_eq!(
            stream.len(),
            100_000,
            "the length its caller keeps, nothing read"
        );
        let refused = stream.load().expect_err("a Stream of another length");
        assert!(
            refused.to_string().contains("100000 were kept"),
            "{refused}"
        );
    }

    #[test]
    fn bytes_that_are_not_a_record_are_refused() {
        let record = received().record();
        for cut in [0, 1, 17, record.len() - 1] {
            assert_matches!(
                Message::from_record(&record[..cut], ledger),
                Err(_),
                "{cut}"
            );
        }
        let longer = [record.as_slice(), &[0]].concat();
        assert_matches!(Message::from_record(&longer, ledger), Err(_));
        let mut other_form = record;
        other_form[0] = FORM + 1;
        assert_matches!(Message::from_record(&other_form, ledger), Err(_));
    }

    #[test]
    fn every_enumeration_s_word_is_its_variant_s_name_and_names_it_back() {
        for source in SOURCES {
            assert_eq!(MessageCreationSource::worded(source.word()), Some(source));
        }
        for priority in PRIORITIES {
            assert_eq!(MessagePriority::worded(priority.word()), Some(priority));
        }
        for profile in PROFILES {
            assert_eq!(ExecutionProfile::worded(profile.word()), Some(profile));
        }
        for durability in DURABILITIES {
            assert_eq!(
                MessageDurability::worded(durability.word()),
                Some(durability)
            );
        }
        assert_eq!(
            MessageCreationSource::Transformation.word(),
            "Transformation"
        );
        assert_eq!(MessagePriority::worded("immediate"), None);
    }
}
