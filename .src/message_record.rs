//! A Message's one binary form: what the Ledger keeps of it, as the body of
//! Xmip Storage's Message record (`runtime-model.md` section 3, *The
//! Ledger*: *Stream written to the Ledger, in chunks; Message record
//! created, referencing that Stream*), and the Message read back from it.
//!
//! **The Message, not its content.** A Section's Stream is in the Ledger
//! already, in chunks, under its own identifier, and a Stream is never
//! copied: the record keeps the Stream's identifier, its media type and the
//! encoding its text is in, and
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
//! it is given, byte for byte, and nothing else writes a Message's.
//! The numbered header uses [`Form`]. Ordered Sections and Context fields
//! follow it. Validate the entire record before asking the Ledger for a
//! Stream, then bind Sections in order from the original bytes.

use codec::CodecError;
use codec::cursor::Cursor;
use codec::encoding::Encoding;
use codec::field::{counted, many, optional, place, placed, read_counted, read_optional, text};
use codec::form::{Form, numbered, opened};
use codec::writer::ByteWriter;
use context::MessageContext;
use context::property::word;
use std::sync::Arc;
use stream::{Content, Stream};
use xcore::{MessageId, ScalarValue, SectionId, StreamId};

use crate::{
    ExecutionProfile, Message, MessageCreationSource, MessageDurability, MessagePriority,
    MessageSection, MessageTreatment,
};

/// The form's number, the first byte of every record written in it.
pub const FORM: u8 = 3;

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
        let fields = self.context.iter().count();
        let mut out = Vec::with_capacity(128 + 48 * fields);
        numbered(&mut out, FORM, &Header::of(self));
        many(&mut out, self.sections(), |out, section| {
            out.u128_be(section.section_id.value());
            optional(out, section.name.as_deref(), text);
            out.u128_be(section.stream.id().value());
            optional(out, section.stream.media_type(), text);
            optional(out, section.stream.encoding().map(Encoding::name), text);
            optional(out, section.contract.as_deref(), text);
        });
        out.varint(fields as u64);
        for (name, value) in self.context.iter() {
            text(&mut out, name);
            scalar(&mut out, value);
        }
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
        let mut cursor = Cursor::new(bytes);
        opened(&mut cursor, FORM, "a Message record")?;
        let recorded = Header::read(&mut cursor)?;
        let count = usize::try_from(cursor.varint()?)
            .map_err(|_size| CodecError::new("too many Message Sections"))?;
        // Keep the common single Section on the stack. For a Batch, save
        // a cursor into the input and validate the rest without allocating.
        let first = (count != 0)
            .then(|| RecordedSection::read(&mut cursor))
            .transpose()?;
        let mut tail = cursor.clone();
        for _ in 1..count {
            RecordedSection::read(&mut cursor)?;
        }
        let values = cursor.varint()?;
        // Room for what the bytes can hold, whatever the count says.
        let room = usize::try_from(values).unwrap_or(usize::MAX);
        let mut fields = MessageContext::with_room(room.min(cursor.remaining().len() / 2));
        for _ in 0..values {
            let name = word(borrowed_text(&mut cursor)?);
            fields = fields.with_value(name, read_scalar(&mut cursor)?);
        }
        if !cursor.is_empty() {
            return Err(CodecError::new(format!(
                "{} bytes left after the value",
                cursor.remaining().len()
            )));
        }

        let mut sections = Vec::with_capacity(count);
        if let Some(first) = first {
            sections.push(first.bind(&mut content)?);
            for _ in 1..count {
                sections.push(RecordedSection::read(&mut tail)?.bind(&mut content)?);
            }
        }
        Ok(Self {
            id: recorded.message_id,
            previous_message_id: recorded.previous_message_id,
            generation: recorded.generation,
            created_by: recorded.created_by,
            treatment: recorded.treatment,
            sections: if recorded.created_by == MessageCreationSource::Batch {
                crate::Sections::Batch(Arc::new(sections))
            } else {
                crate::Sections::Shared(Arc::from(sections))
            },
            context: Arc::new(fields),
        })
    }
}

/// The fields before the ordered Sections.
struct Header {
    message_id: MessageId,
    previous_message_id: Option<MessageId>,
    generation: u32,
    created_by: MessageCreationSource,
    treatment: MessageTreatment,
}

impl Header {
    fn of(message: &Message) -> Self {
        Self {
            message_id: message.id,
            previous_message_id: message.previous_message_id,
            generation: message.generation,
            created_by: message.created_by,
            treatment: message.treatment,
        }
    }
}

impl Form for Header {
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
        Ok(Self {
            message_id,
            previous_message_id,
            generation,
            created_by,
            treatment,
        })
    }
}

/// A single borrowed descriptor. Its text becomes owned only when
/// resolving that Section's Stream.
struct RecordedSection<'a> {
    section_id: SectionId,
    name: Option<&'a str>,
    stream: StreamId,
    media_type: Option<&'a str>,
    encoding: Option<Encoding>,
    contract: Option<&'a str>,
}

fn borrowed_text<'a>(cursor: &mut Cursor<'a>) -> codec::Result<&'a str> {
    std::str::from_utf8(read_counted(cursor)?)
        .map_err(|_utf8| CodecError::new("text that is not UTF-8"))
}

impl<'a> RecordedSection<'a> {
    fn read(cursor: &mut Cursor<'a>) -> codec::Result<Self> {
        Ok(Self {
            section_id: SectionId::new(cursor.u128_be()?),
            name: read_optional(cursor, borrowed_text)?,
            stream: StreamId::new(cursor.u128_be()?),
            media_type: read_optional(cursor, borrowed_text)?,
            encoding: read_optional(cursor, |c| Encoding::named(borrowed_text(c)?))?,
            contract: read_optional(cursor, borrowed_text)?,
        })
    }

    fn bind(
        self,
        content: &mut impl FnMut(StreamId) -> Result<(u64, Arc<dyn Content>), CodecError>,
    ) -> codec::Result<MessageSection> {
        let (length, kept) = content(self.stream)?;
        Ok(MessageSection {
            section_id: self.section_id,
            name: self.name.map(str::to_owned),
            stream: Stream::kept(
                self.stream,
                length,
                self.media_type.map(str::to_owned),
                kept,
            )
            .written_in(self.encoding),
            contract: self.contract.map(str::to_owned),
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
        4 => ScalarValue::Text(word(borrowed_text(cursor)?)),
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
    use context::property::claim;
    use std::assert_matches;
    use xcore::Layer;

    fn context() -> MessageContext {
        MessageContext::new()
            .with_value(
                claim(Layer::Transport).mechanism,
                ScalarValue::Text("circumstance".into()),
            )
            .with_value(claim(Layer::Transport).proven, ScalarValue::Bool(false))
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
        "03000000000000000000000000000000010000000402010100000000000000000000000000000002",
        "0104626f647900000000000000000000000000000003010f6170706c69636174696f6e2f786d6c0001",
        "16786d69702d636f72652d636f6e74726163742d786d6c0606416d6f756e7402fffffffffffffb50",
        "074e6f7468696e67000452617465033fd000000000000003526177050200ff18786d69702e747261",
        "6e73706f72742e6d656368616e69736d040c63697263756d7374616e636515786d69702e7472616e",
        "73706f72742e70726f76656e0100",
    );
    const ASSIGNED: &str = concat!(
        "03000000000000000000000000000000040100000000000000000000000000000001010104020101",
        "000000000000000000000000000000020104626f647900000000000000000000000000000003010f",
        "6170706c69636174696f6e2f786d6c000116786d69702d636f72652d636f6e74726163742d786d6c06",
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
    fn a_section_comes_back_in_the_encoding_it_is_in() {
        for encoding in [Encoding::UTF_8, Encoding::UTF_16BE] {
            let mut section = received().sections()[0].clone();
            section.stream = section.stream.written_in(Some(encoding));
            let message = Message::received(
                MessageId::new(1),
                vec![section],
                context(),
                MessageTreatment::PASS_THROUGH,
            );
            let read = Message::from_record(&message.record(), ledger).expect("read");
            assert_eq!(read.sections()[0].stream.encoding(), Some(encoding));
            assert_eq!(read, message);
        }
    }

    #[test]
    fn a_large_batch_binds_each_section_in_order_and_keeps_its_encoding() {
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
        let mut lookups = 0;
        let decoded = Message::from_record(&bytes, |stream| {
            lookups += 1;
            ledger(stream)
        })
        .expect("read");
        assert_eq!(lookups, 4096);
        assert_eq!(decoded.record(), bytes);
        assert_eq!(decoded, message);
    }

    #[test]
    fn a_bad_tail_never_reaches_the_ledger_and_a_missing_stream_stops_the_walk() {
        let sections: Vec<_> = (1..=4)
            .map(|id| MessageSection {
                section_id: SectionId::new(id),
                name: None,
                stream: Stream::new(StreamId::new(id), vec![], None),
                contract: None,
            })
            .collect();
        let bytes = received()
            .transformed(
                MessageId::new(700),
                sections,
                context(),
                MessageCreationSource::Batch,
            )
            .record();
        let mut lookups = Vec::new();
        let mut resolve = |stream| {
            lookups.push(stream);
            if stream == StreamId::new(3) {
                return Err(CodecError::new("missing"));
            }
            ledger(StreamId::new(3))
        };
        assert!(Message::from_record(&bytes[..bytes.len() - 1], &mut resolve).is_err());
        assert!(Message::from_record(&bytes, resolve).is_err());
        assert_eq!(
            lookups,
            vec![StreamId::new(1), StreamId::new(2), StreamId::new(3)]
        );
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
