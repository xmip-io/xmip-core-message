# xmip-core-message

The Message: a processing unit over immutable content. A Message has an
identity, metadata, and one or more Sections, each pointing at a Stream; it
carries its generation, its creation source and its treatment — the three
presets a Message declares, `XmipMessageTreatment::CONVERSATION`, `BUSINESS` (the
default) and `PASS_THROUGH`, are written here beside the type — and the shape
readers and records the content technologies share (ADR-0044).

A shape says what received content is before any Contract judges it or any
Path selects in it (ADR-0047): `Shape` turns a Stream into the parts that
become a Message's Sections and names the message type the content
announces, where it announces one. This crate owns the trait and the choice
(`choose`); each technology mounted under it owns one shape, and `binary`,
which takes everything, is asked last.

The record walk the delimited and the positioned shapes share is here once
(`record`): a comma-separated values (CSV) file's records of fields, a field
quoted where it carries the separator, a line break or the quote, and a
fixed-width file's lines cut at the positions a caller names; and
delimited records read a piece of a Stream at a time (`record::Walked`),
never cutting a record between two pieces.

The Protocol Buffers wire format is here once, both halves (`protobuf`):
the walk the protobuf shape sections by and the protobuf contract checks a
schema against, and the writer — a tag, a varint, eight bytes, a
length-delimited field, and an embedded message written in place with its
length put before it afterwards (`write_message`). What writes protobuf in
the estate writes it with these, the observe capability's OTLP exporter
first; nothing carries prost.

The scanning shapes — JSON, XML, an Avro schema — walk `codec::cursor::Cursor`,
the estate's one byte cursor; what they share over it is here in `scan`: a
quoted string as JSON writes one, and where a varint lies in the bytes.

The segment syntaxes are walked here once (`segment`): a UN/EDIFACT, ASC X12
or TRADACOMS interchange and an HL7 v2 message in ER7, each a run of
segments ended by a terminator, a release character making the next byte
literal where the syntax has one. Each syntax hands the walk only what
differs — its `Delimiters`: the terminator, the element and component
separators, the release character, whether every line break ends a segment
(ER7) and whether the last may end with the text (the HL7 v2 contract). The
walk yields a segment at a time, its tag read at once and its pieces cut only
when asked, and stops where the text is malformed, with the reason and the
byte. The `edi-edifact`, `edi-x12`, `edi-tradacoms` and `hl7-er7` shapes
section by it, and the EDIFACT, X12 and HL7 v2 contracts read by it, so the
`edi` and `hl7-v2` paths answer from one segment and never build a tree.
The terminator is found eight bytes at a time.

A Message's one binary form, what the Ledger keeps as the body of Xmip
Storage's Message record, is here with the type (`message_record`):
`XmipMessage::record` writes it — the form's number, the identifiers, lineage,
treatment and Context in their order, and each Section's Stream by its
identifier, media type, encoding and context properties — each of those as
where it stands in the Context, where that has it — never its bytes, which the
Ledger keeps in chunks, nor its length, which the Stream's own record keeps — and
`XmipMessage::from_record` reads it back, each Stream kept (`XmipStream::kept`)
where its caller reads it from, never whole. What the bytes hold is a
`codec::form::Form`, `xmip-core-library-codec`'s one binary form: the
Message with each Stream named, which only its reader can keep, and a test
holds the bytes written to the ones the form has always written. Binary,
not JSON: the estate keeps no JSON at rest (ADR-0031 clause 3), and the
record is written for every Message.

The Stream is immutable and the Message is not: context, promoted properties
and execution history accumulate as it is handled, while the content it refers
to never changes. Content changes only through Assignment or Transformation,
which create a new Stream and a new generation. A Message does not know its
Journey — Journeys reference Messages, never the reverse (ADR-0013 clause 4b) —
and routing alone creates no new Message.

`doc/terminology.md`, *Message and Section*, and
`doc/architecture/runtime-model.md` sections 2 and 3 govern it; each
representation is a technology mounted under this repository, and
`architecture.toml` names them.
