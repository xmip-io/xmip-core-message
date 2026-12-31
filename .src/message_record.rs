//! A Message's one binary form: what the Ledger keeps of it, as the body of
//! Xmip Storage's Message record (`runtime-model.md` section 3, *The
//! Ledger*: *Stream written to the Ledger, in chunks; Message record
//! created, referencing that Stream*), and the Message read back from it.
//!
//! **The Message, not its content.** A Section's Stream is in the Ledger
//! already, in chunks, under its own identifier, and a Stream is never
//! copied: the record keeps the Stream's identifier, its predecessor's, its media type, the
//! encoding its text is in and its context properties, and
//! a record read back holds each Stream kept where its caller reads it
//! from — the Ledger's chunks, at the length the Stream's own record keeps
//! — never whole. What the Message was made with — its lineage, its treatment, its
//! Context — is written whole.
//!
//! **Binary, not JSON.** The record is written for every Message and read
//! by the next step's thread, so the fields are written in their order — no
//! names, no padding: identifiers as 16 bytes big-endian, a count, a length
//! or a generation as a varint, text as its length and its UTF-8 bytes, an
//! absent value as one byte saying so, each enumeration as its number in the
//! form (its word, [`XmipMessagePriority::word`] and its siblings, is what Xmip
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
//! The numbered header uses [`Form`]. The Context's fields and the ordered
//! Sections follow it. A Stream's context property the Message's Context
//! holds as it is, and it holds them all as the Message is made of the Stream,
//! is written as where it stands there: a byte, and no value twice. Validate the entire record before asking the Ledger for a
//! Stream, then bind Sections in order from the original bytes.

use codec::CodecError;
use codec::cursor::Cursor;
use codec::encoding::Encoding;
use codec::field::{many, optional, place, placed, read_optional, text};
use codec::form::{Form, numbered, opened};
use codec::writer::ByteWriter;
use context::Context;
use context::property::word;
use std::sync::Arc;
use stream::{BaseStream, Content, XmipStream};
use xcore::{SectionId, Word, XmipMessageId, XmipStreamId};

use crate::property_record::{borrowed_text, kept, read_kept, read_scalar, scalar};
use crate::{
    ExecutionProfile, XmipMessage, XmipMessageCreationSource, XmipMessageDurability,
    XmipMessagePriority, XmipMessageSection, XmipMessageTreatment,
};

/// The form's number, the first byte of every record written in it.
pub const FORM: u8 = 5;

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

worded!(XmipMessageCreationSource, SOURCES, "created_by", {
    Receive,
    Assignment,
    Transformation,
    Batch,
    Debatch,
});
worded!(XmipMessagePriority, PRIORITIES, "priority", {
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
worded!(XmipMessageDurability, DURABILITIES, "durability", {
    Ephemeral,
    Durable,
    Recoverable,
});

// Every value of each kind, in the order the form numbers them, which only
// grows at its end.
const SOURCES: [XmipMessageCreationSource; 5] = [
    XmipMessageCreationSource::Receive,
    XmipMessageCreationSource::Assignment,
    XmipMessageCreationSource::Transformation,
    XmipMessageCreationSource::Batch,
    XmipMessageCreationSource::Debatch,
];
const PRIORITIES: [XmipMessagePriority; 5] = [
    XmipMessagePriority::Immediate,
    XmipMessagePriority::High,
    XmipMessagePriority::Normal,
    XmipMessagePriority::Low,
    XmipMessagePriority::Background,
];
const PROFILES: [ExecutionProfile; 3] = [
    ExecutionProfile::Conversation,
    ExecutionProfile::Business,
    ExecutionProfile::PassThrough,
];
const DURABILITIES: [XmipMessageDurability; 3] = [
    XmipMessageDurability::Ephemeral,
    XmipMessageDurability::Durable,
    XmipMessageDurability::Recoverable,
];

impl XmipMessage {
    /// The Message in its one binary form, after the form's number:
    /// everything but its Sections' content, which each Section names by
    /// its Stream's identifier.
    #[must_use]
    pub fn record(&self) -> Vec<u8> {
        let fields = self.context.iter().count();
        let mut out = Vec::with_capacity(128 + 48 * fields);
        numbered(&mut out, FORM, &Header::of(self));
        out.varint(fields as u64);
        for (name, value) in self.context.iter() {
            text(&mut out, name);
            scalar(&mut out, value);
        }
        many(&mut out, self.sections(), |out, section| {
            out.u128_be(section.section_id.value());
            optional(out, section.name.as_deref(), text);
            out.u128_be(section.stream.id().value());
            optional(out, section.stream.previous_stream_id(), |out, id| {
                out.u128_be(id.value());
            });
            optional(out, section.stream.media_type(), text);
            optional(out, section.stream.encoding().map(Encoding::name), text);
            optional(out, section.contract.as_deref(), text);
            kept(out, section.stream.context(), &self.context);
        });
        out
    }

    /// The Message `bytes` hold in its one binary form, and nothing after
    /// it, each Section's Stream kept ([`BaseStream::kept`]) where `content`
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
        mut content: impl FnMut(XmipStreamId) -> Result<(u64, Arc<dyn Content>), CodecError>,
    ) -> Result<Self, CodecError> {
        let mut cursor = Cursor::new(bytes);
        opened(&mut cursor, FORM, "a Message record")?;
        let recorded = Header::read(&mut cursor)?;
        let values = cursor.varint()?;
        // Room for what the bytes can hold, whatever the count says.
        let room = usize::try_from(values).unwrap_or(usize::MAX);
        let mut fields = Context::with_room(room.min(cursor.remaining().len() / 2));
        for _ in 0..values {
            let name = word(borrowed_text(&mut cursor)?);
            fields = fields.with_value(name, read_scalar(&mut cursor)?);
        }
        let count = usize::try_from(cursor.varint()?)
            .map_err(|_size| CodecError::new("too many Message Sections"))?;
        // Keep the common single Section on the stack. For a Batch, save
        // a cursor into the input and validate the rest without allocating.
        let first = (count != 0)
            .then(|| RecordedSection::read(&mut cursor, &fields))
            .transpose()?;
        let mut tail = cursor.clone();
        for _ in 1..count {
            RecordedSection::read(&mut cursor, &fields)?;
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
                sections.push(RecordedSection::read(&mut tail, &fields)?.bind(&mut content)?);
            }
        }
        Ok(Self {
            id: recorded.message_id,
            previous_message_id: recorded.previous_message_id,
            generation: recorded.generation,
            created_by: recorded.created_by,
            treatment: recorded.treatment,
            sections: if recorded.created_by == XmipMessageCreationSource::Batch {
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
    message_id: XmipMessageId,
    previous_message_id: Option<XmipMessageId>,
    generation: u32,
    created_by: XmipMessageCreationSource,
    treatment: XmipMessageTreatment,
}

impl Header {
    fn of(message: &XmipMessage) -> Self {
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
        let message_id = XmipMessageId::new(cursor.u128_be()?);
        let previous_message_id = read_optional(cursor, |c| Ok(XmipMessageId::new(c.u128_be()?)))?;
        let Ok(generation) = u32::try_from(cursor.varint()?) else {
            return Err(CodecError::new("a Message's generation past u32"));
        };
        let created_by = placed(&SOURCES, cursor.byte()?, "Message creation source")?;
        let treatment = XmipMessageTreatment {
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
    stream: XmipStreamId,
    previous_stream: Option<XmipStreamId>,
    media_type: Option<&'a str>,
    encoding: Option<Encoding>,
    contract: Option<&'a str>,
    context: Context,
}

/// A media type read from a record: the program's own text where it is one
/// the program names, else copied once.
fn media_word(text: &str) -> Word {
    codec::mime::known(text).map_or_else(|| Word::given(text), Word::known)
}

impl<'a> RecordedSection<'a> {
    fn read(cursor: &mut Cursor<'a>, held: &Context) -> codec::Result<Self> {
        Ok(Self {
            section_id: SectionId::new(cursor.u128_be()?),
            name: read_optional(cursor, borrowed_text)?,
            stream: XmipStreamId::new(cursor.u128_be()?),
            previous_stream: read_optional(cursor, |c| Ok(XmipStreamId::new(c.u128_be()?)))?,
            media_type: read_optional(cursor, borrowed_text)?,
            encoding: read_optional(cursor, |c| Encoding::named(borrowed_text(c)?))?,
            contract: read_optional(cursor, borrowed_text)?,
            context: read_kept(cursor, held)?,
        })
    }

    fn bind(
        self,
        content: &mut impl FnMut(XmipStreamId) -> Result<(u64, Arc<dyn Content>), CodecError>,
    ) -> codec::Result<XmipMessageSection> {
        let (length, kept) = content(self.stream)?;
        let base = BaseStream::kept(length, self.media_type.map(media_word), kept)
            .written_in(self.encoding)
            .with_context(self.context);
        Ok(XmipMessageSection::new(
            self.section_id,
            self.name.map(str::to_owned),
            XmipStream::of(self.stream, self.previous_stream, base),
            self.contract.map(str::to_owned),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use context::property::{SOURCE_URI, claim};
    use std::assert_matches;
    use xcore::Layer;
    use xcore::ScalarValue;

    fn context() -> Context {
        Context::new()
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

    fn received() -> XmipMessage {
        let section = XmipMessageSection::new(
            SectionId::new(2),
            Some("body".to_string()),
            XmipStream::of(
                XmipStreamId::new(3),
                Some(XmipStreamId::new(9)),
                BaseStream::new(b"<Order/>".to_vec(), Some(codec::mime::XML.into())).with_context(
                    Context::new()
                        .with_value("Amount", ScalarValue::Integer(-1200))
                        .with_value(SOURCE_URI, ScalarValue::Text("file:///in/a.xml".into())),
                ),
            ),
            Some("xmip-core-contract-xml".to_string()),
        );
        XmipMessage::received(
            XmipMessageId::new(1),
            vec![section],
            context(),
            XmipMessageTreatment::PASS_THROUGH,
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
    fn ledger(stream: XmipStreamId) -> Result<(u64, Arc<dyn Content>), CodecError> {
        if stream != XmipStreamId::new(3) {
            return Err(CodecError::new(format!(
                "the Ledger keeps no Stream {stream:?}"
            )));
        }
        Ok((8, Arc::new(Kept(b"<Order/>"))))
    }

    /// The bytes `received()` and its assigned copy are written as, taken
    /// from the encoder that wrote them before the form was a `Form`
    /// (2026-11-13), and from form 4 since, each Section's Stream with its own
    /// context (2026-12-29): the form may not change.
    const RECEIVED: &str = concat!(
        "05000000000000000000000000000000010000000402010606416d6f756e7402fffffffffffffb50",
        "074e6f7468696e67000452617465033fd000000000000003526177050200ff18786d69702e747261",
        "6e73706f72742e6d656368616e69736d040c63697263756d7374616e636515786d69702e7472616e",
        "73706f72742e70726f76656e010001000000000000000000000000000000020104626f6479000000",
        "00000000000000000000000003010000000000000000000000000000000901",
        "0f6170706c69636174696f6e2f786d6c000116786d69702d636f",
        "72652d636f6e74726163742d786d6c0201000a736f757263652e757269041066696c653a2f2f2f69",
        "6e2f612e786d6c",
    );
    const ASSIGNED: &str = concat!(
        "05000000000000000000000000000000040100000000000000000000000000000001010104020106",
        "06416d6f756e7402fffffffffffffb50074e6f7468696e67000452617465033fd000000000000003",
        "526177050200ff18786d69702e7472616e73706f72742e6d656368616e69736d040c63697263756d",
        "7374616e636515786d69702e7472616e73706f72742e70726f76656e010001000000000000000000",
        "000000000000020104626f64790000000000000000000000000000000301000000000000000000000000000000090",
        "10f6170706c6963617469",
        "6f6e2f786d6c000116786d69702d636f72652d636f6e74726163742d786d6c0201000a736f757263",
        "652e757269041066696c653a2f2f2f696e2f612e786d6c",
    );

    #[test]
    fn a_message_is_written_byte_for_byte_as_its_form_was() {
        let first = received();
        let assigned = first.assigned(XmipMessageId::new(4), context());
        for (message, golden) in [(first, RECEIVED), (assigned, ASSIGNED)] {
            assert_eq!(codec::hex::encode(&message.record()), golden);
            let bytes = codec::hex::decode(golden).expect("hex");
            assert_eq!(
                XmipMessage::from_record(&bytes, ledger).expect("read"),
                message
            );
        }
    }

    #[test]
    fn a_message_comes_back_from_its_record_as_it_was() {
        let first = received();
        let assigned = first.assigned(XmipMessageId::new(4), context());
        for message in [first, assigned] {
            let record = message.record();
            assert_eq!(record[0], FORM);
            assert_eq!(
                XmipMessage::from_record(&record, ledger).expect("read"),
                message
            );
        }
    }

    #[test]
    fn a_section_comes_back_in_the_encoding_it_is_in() {
        for encoding in [Encoding::UTF_8, Encoding::UTF_16BE] {
            let kept = received().sections()[0].clone();
            let base = kept.stream().base().clone().written_in(Some(encoding));
            let stream = XmipStream::of(kept.stream().id(), None, base);
            let section = XmipMessageSection::new(kept.section_id(), None, stream, None);
            let message = XmipMessage::received(
                XmipMessageId::new(1),
                vec![section],
                context(),
                XmipMessageTreatment::PASS_THROUGH,
            );
            let read = XmipMessage::from_record(&message.record(), ledger).expect("read");
            assert_eq!(read.sections()[0].stream.encoding(), Some(encoding));
            assert_eq!(read, message);
        }
    }

    #[test]
    fn a_large_batch_binds_each_section_in_order_and_keeps_its_encoding() {
        let template = received().sections()[0].clone();
        let sections: Vec<XmipMessageSection> = (1..=4096)
            .map(|id| {
                XmipMessageSection::new(
                    SectionId::new(id),
                    Some(format!("record {id}")),
                    template.stream().clone(),
                    template.contract().map(str::to_owned),
                )
            })
            .collect();
        let message = received().transformed(
            XmipMessageId::new(700),
            sections,
            context(),
            XmipMessageCreationSource::Batch,
        );
        let bytes = message.record();
        let mut lookups = 0;
        let decoded = XmipMessage::from_record(&bytes, |stream| {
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
            .map(|id| {
                XmipMessageSection::new(
                    SectionId::new(id),
                    None,
                    XmipStream::new(XmipStreamId::new(id), vec![], None),
                    None,
                )
            })
            .collect();
        let bytes = received()
            .transformed(
                XmipMessageId::new(700),
                sections,
                context(),
                XmipMessageCreationSource::Batch,
            )
            .record();
        let mut lookups = Vec::new();
        let mut resolve = |stream| {
            lookups.push(stream);
            if stream == XmipStreamId::new(3) {
                return Err(CodecError::new("missing"));
            }
            ledger(XmipStreamId::new(3))
        };
        assert!(XmipMessage::from_record(&bytes[..bytes.len() - 1], &mut resolve).is_err());
        assert!(XmipMessage::from_record(&bytes, resolve).is_err());
        assert_eq!(
            lookups,
            vec![
                XmipStreamId::new(1),
                XmipStreamId::new(2),
                XmipStreamId::new(3)
            ]
        );
    }

    #[test]

    fn the_record_keeps_the_stream_by_its_identifier_not_its_bytes() {
        let section = XmipMessageSection::new(
            SectionId::new(2),
            None,
            XmipStream::new(XmipStreamId::new(3), vec![b'x'; 100_000], None),
            None,
        );
        let large = XmipMessage::received(
            XmipMessageId::new(1),
            vec![section],
            context(),
            XmipMessageTreatment::BUSINESS,
        );
        assert!(large.record().len() < 400, "{}", large.record().len());
        let read = XmipMessage::from_record(&large.record(), |_| {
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
                XmipMessage::from_record(&record[..cut], ledger),
                Err(_),
                "{cut}"
            );
        }
        let longer = [record.as_slice(), &[0]].concat();
        assert_matches!(XmipMessage::from_record(&longer, ledger), Err(_));
        let mut other_form = record;
        other_form[0] = FORM + 1;
        assert_matches!(XmipMessage::from_record(&other_form, ledger), Err(_));
    }

    #[test]
    fn every_enumeration_s_word_is_its_variant_s_name_and_names_it_back() {
        for source in SOURCES {
            assert_eq!(
                XmipMessageCreationSource::worded(source.word()),
                Some(source)
            );
        }
        for priority in PRIORITIES {
            assert_eq!(XmipMessagePriority::worded(priority.word()), Some(priority));
        }
        for profile in PROFILES {
            assert_eq!(ExecutionProfile::worded(profile.word()), Some(profile));
        }
        for durability in DURABILITIES {
            assert_eq!(
                XmipMessageDurability::worded(durability.word()),
                Some(durability)
            );
        }
        assert_eq!(
            XmipMessageCreationSource::Transformation.word(),
            "Transformation"
        );
        assert_eq!(XmipMessagePriority::worded("immediate"), None);
    }
}
