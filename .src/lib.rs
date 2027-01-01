#![forbid(unsafe_code)]

//! The Message: a processing unit over immutable content.
//!
//! **The Message is immutable, as its Stream is** (the owner, 2026-12-29). It is
//! made with its context. An Assignment makes the next Message, with other
//! context over the same Streams, and a Transformation the next one with a new
//! Stream; neither edits anything.
//!
//! Merged with the platform repository's `src/journey_model.rs` on 2026-08-26.
//! Sections and Context came from here; generation, creation source and
//! treatment came from there. Two things did not survive the merge:
//!
//! - `journey_id`, per ADR-0013 clause 4b. A Message is published and *then*
//!   routing creates a Journey for each Subscription that matches it, so one Message may belong to several. A
//!   single journey identity could not express that. Journeys reference
//!   Messages, never the reverse.
//! - `StreamRef.immutable`, a flag that was always true. It read as though a
//!   mutable Stream were possible; nothing in Xmip permits one. Sections carry
//!   the Stream directly.

pub mod message_record;
mod property_record;
pub mod protobuf;
pub mod record;
pub mod scan;
pub mod segment;
mod shape;

pub use shape::{Part, Shape, ShapeError, Shaped, Stop, choose, loaded, media_type_of};

use context::Context;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use stream::XmipStream;
use xcore::{SectionId, XmipMessageId};

/// What produced this Message.
///
/// `Assignment` and `Transformation` are the two that end a generation.
/// Assignment changes metadata and keeps the content; Transformation produces
/// new content and therefore a new Stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XmipMessageCreationSource {
    Receive,
    Assignment,
    Transformation,
    /// Messages of one key collected by a Work Process and made one, their
    /// Sections in the order received.
    Batch,
    /// A part a Work Process split a Message into.
    Debatch,
}

/// How urgently this Message should be picked up relative to others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XmipMessagePriority {
    Immediate,
    High,
    Normal,
    Low,
    Background,
}

/// What kind of work this is, which decides how much ceremony it earns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionProfile {
    /// A caller is waiting. Latency matters more than history.
    Conversation,
    /// The default. Full history, full recovery.
    Business,
    /// Moved, not understood. No content handling on the way through.
    PassThrough,
}

/// What survives a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XmipMessageDurability {
    /// Lost on restart, and that is acceptable for this Message.
    Ephemeral,
    /// Written down, but not resumed automatically.
    Durable,
    /// Written down and resumed from where it stopped.
    Recoverable,
}

/// How a Message is to be handled, independent of its format or its size.
///
/// A two-kilobyte order and a two-gigabyte export can both be `Immediate` and
/// `Recoverable`. Treatment is a declaration about the work, not a measurement
/// of the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmipMessageTreatment {
    pub priority: XmipMessagePriority,
    pub execution_profile: ExecutionProfile,
    pub durability: XmipMessageDurability,
}

impl XmipMessageTreatment {
    /// A caller is waiting. Latency over history.
    pub const CONVERSATION: Self = Self {
        priority: XmipMessagePriority::Immediate,
        execution_profile: ExecutionProfile::Conversation,
        durability: XmipMessageDurability::Ephemeral,
    };

    /// The default. Full history, full recovery.
    pub const BUSINESS: Self = Self {
        priority: XmipMessagePriority::Normal,
        execution_profile: ExecutionProfile::Business,
        durability: XmipMessageDurability::Recoverable,
    };

    /// Moved, not understood.
    pub const PASS_THROUGH: Self = Self {
        priority: XmipMessagePriority::Background,
        execution_profile: ExecutionProfile::PassThrough,
        durability: XmipMessageDurability::Durable,
    };
}

/// [`XmipMessageTreatment::BUSINESS`]: a Message that declares nothing gets full
/// history and full recovery.
impl Default for XmipMessageTreatment {
    fn default() -> Self {
        Self::BUSINESS
    }
}

/// One addressable part of a Message, over one Stream: immutable, as the
/// Message it is part of. Everything is given as it is made.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmipMessageSection {
    section_id: SectionId,
    name: Option<String>,
    stream: XmipStream,
    contract: Option<String>,
}

impl XmipMessageSection {
    #[must_use]
    pub const fn new(
        section_id: SectionId,
        name: Option<String>,
        stream: XmipStream,
        contract: Option<String>,
    ) -> Self {
        Self {
            section_id,
            name,
            stream,
            contract,
        }
    }

    #[must_use]
    pub const fn section_id(&self) -> SectionId {
        self.section_id
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    #[must_use]
    pub const fn stream(&self) -> &XmipStream {
        &self.stream
    }

    #[must_use]
    pub fn contract(&self) -> Option<&str> {
        self.contract.as_deref()
    }
}

/// Keep already shared slices as they are. A large assembled Batch can
/// share its existing allocation without copying it into a new Arc slice.
#[derive(Clone, Debug)]
enum Sections {
    Shared(Arc<[XmipMessageSection]>),
    #[expect(
        clippy::rc_buffer,
        reason = "an Arc slice would allocate and copy the entire assembled Batch"
    )]
    Batch(Arc<Vec<XmipMessageSection>>),
}

impl Sections {
    fn as_slice(&self) -> &[XmipMessageSection] {
        match self {
            Self::Shared(sections) => sections,
            Self::Batch(sections) => sections,
        }
    }
}

impl PartialEq for Sections {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct XmipMessage {
    id: XmipMessageId,
    previous_message_id: Option<XmipMessageId>,
    generation: u32,
    created_by: XmipMessageCreationSource,
    treatment: XmipMessageTreatment,
    sections: Sections,
    context: Arc<Context>,
}

impl XmipMessage {
    /// A Message that starts a lineage. Generation zero, no predecessor.
    pub fn received(
        message_id: XmipMessageId,
        sections: impl Into<Arc<[XmipMessageSection]>>,
        context: impl Into<Arc<Context>>,
        treatment: XmipMessageTreatment,
    ) -> Self {
        Self {
            id: message_id,
            previous_message_id: None,
            generation: 0,
            created_by: XmipMessageCreationSource::Receive,
            treatment,
            sections: Sections::Shared(sections.into()),
            context: context.into(),
        }
    }

    #[must_use]
    pub const fn message_id(&self) -> XmipMessageId {
        self.id
    }

    /// The Message this one was derived from, if any.
    ///
    /// This is generation lineage within one publication, not the Journey
    /// chain. `previous_journey_id` on the Journey is the separate question of
    /// which Journey a split came out of.
    #[must_use]
    pub const fn previous_message_id(&self) -> Option<XmipMessageId> {
        self.previous_message_id
    }

    /// How many times content or metadata has changed since Receive.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    #[must_use]
    pub const fn created_by(&self) -> XmipMessageCreationSource {
        self.created_by
    }

    /// Its treatment: declared once, as the first of its lineage is made, and
    /// carried by every one made from it, not re-decided per generation.
    #[must_use]
    pub const fn treatment(&self) -> XmipMessageTreatment {
        self.treatment
    }

    #[must_use]
    pub fn sections(&self) -> &[XmipMessageSection] {
        self.sections.as_slice()
    }

    /// Its size: the bytes of every Section's Stream, read from nothing —
    /// what `message.size` routes on, and what a node weighs against its
    /// ceiling to know a large Message (open problem 256).
    #[must_use]
    pub fn length(&self) -> u64 {
        self.sections()
            .iter()
            .map(|section| section.stream.length())
            .sum()
    }

    #[must_use]
    pub fn context(&self) -> &Context {
        &self.context
    }

    /// Its Context, for a next Message that has the same one: referred to,
    /// never copied.
    #[must_use]
    pub fn shared_context(&self) -> Arc<Context> {
        Arc::clone(&self.context)
    }

    /// New content: a Transformation. Preparation makes no Message: it works on
    /// a Stream's bytes, before a Message exists on receive and after it is
    /// serialized on send (the owner, 2026-10-22: *A transformation is not a
    /// prepare*).
    ///
    /// The Sections are new because their Streams are new. Nothing was edited —
    /// the previous generation is still exactly as it was.
    #[must_use]
    pub fn transformed(
        &self,
        message_id: XmipMessageId,
        sections: impl Into<Arc<[XmipMessageSection]>>,
        context: impl Into<Arc<Context>>,
        created_by: XmipMessageCreationSource,
    ) -> Self {
        Self {
            id: message_id,
            previous_message_id: Some(self.id),
            generation: self.generation + 1,
            created_by,
            treatment: self.treatment,
            sections: Sections::Shared(sections.into()),
            context: context.into(),
        }
    }

    /// Take the ordered Sections assembled by Combine. The first member
    /// provides the lineage, treatment and immutable Context.
    #[must_use]
    pub fn batched(&self, message_id: XmipMessageId, sections: Vec<XmipMessageSection>) -> Self {
        Self {
            id: message_id,
            previous_message_id: Some(self.id),
            generation: self.generation + 1,
            created_by: XmipMessageCreationSource::Batch,
            treatment: self.treatment,
            sections: Sections::Batch(Arc::new(sections)),
            context: Arc::clone(&self.context),
        }
    }

    /// New metadata over the same content: an Assignment.
    ///
    /// The Sections are shared with the previous generation rather than copied,
    /// which is the payoff for the Stream being immutable.
    #[must_use]
    pub fn assigned(&self, message_id: XmipMessageId, context: impl Into<Arc<Context>>) -> Self {
        Self {
            id: message_id,
            previous_message_id: Some(self.id),
            generation: self.generation + 1,
            created_by: XmipMessageCreationSource::Assignment,
            treatment: self.treatment,
            sections: self.sections.clone(),
            context: context.into(),
        }
    }

    /// One part a Debatch split this Message into: the next generation,
    /// its own content, whether split in a Work Process or as the Stream was
    /// received (ADR-0031, amendment 2026-10-22: *One splitting
    /// implementation, placed once, is called from both*).
    #[must_use]
    pub fn debatched(
        &self,
        message_id: XmipMessageId,
        sections: impl Into<Arc<[XmipMessageSection]>>,
        context: impl Into<Arc<Context>>,
    ) -> Self {
        self.transformed(
            message_id,
            sections,
            context,
            XmipMessageCreationSource::Debatch,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::XmipStreamId;

    fn section(stream_id: u128, bytes: &[u8]) -> XmipMessageSection {
        XmipMessageSection::new(
            SectionId::new(stream_id),
            Some("body".to_string()),
            XmipStream::new(XmipStreamId::new(stream_id), bytes.to_vec(), None),
            None,
        )
    }

    fn received() -> XmipMessage {
        XmipMessage::received(
            XmipMessageId::new(1),
            vec![section(10, b"<order/>")],
            Context::new(),
            XmipMessageTreatment::default(),
        )
    }

    #[test]
    fn combine_keeps_the_assembled_allocation_and_the_first_context() {
        let first = received();
        let sections = vec![section(10, b"one"), section(11, b"two")];
        let id = XmipMessageId::new(2);
        let expected = first.transformed(
            id,
            sections.clone(),
            first.shared_context(),
            XmipMessageCreationSource::Batch,
        );
        let address = sections.as_ptr();
        let batch = first.batched(id, sections);
        assert_eq!(batch.sections().as_ptr(), address);
        assert!(Arc::ptr_eq(&batch.context, &first.context));
        assert_eq!(batch, expected);
        assert_eq!(batch.record(), expected.record());
        let next = batch.assigned(XmipMessageId::new(3), Context::new());
        assert_eq!(next.sections().as_ptr(), address);
    }

    #[test]
    fn an_assignment_keeps_the_stream_and_advances_the_generation() {
        let first = received();
        let assigned = first.assigned(
            XmipMessageId::new(2),
            Context::new().with_value("order.id", xcore::ScalarValue::Text("A-1".into())),
        );

        assert_eq!(assigned.generation(), 1);
        assert_eq!(assigned.created_by(), XmipMessageCreationSource::Assignment);
        assert_eq!(
            first.sections()[0].stream.id(),
            assigned.sections()[0].stream.id(),
            "assignment must not produce a new Stream"
        );
    }

    #[test]
    fn a_transformation_produces_a_new_stream() {
        let first = received();
        let transformed = first.transformed(
            XmipMessageId::new(2),
            vec![section(11, b"<Order/>")],
            Context::new(),
            XmipMessageCreationSource::Transformation,
        );

        assert_ne!(
            first.sections()[0].stream.id(),
            transformed.sections()[0].stream.id()
        );
        assert_eq!(transformed.generation(), 1);
    }

    #[test]
    fn a_debatched_part_is_the_next_generation_with_its_own_stream() {
        let first = received();
        let part = first.debatched(
            XmipMessageId::new(2),
            vec![section(12, b"<line/>")],
            first.shared_context(),
        );

        assert_eq!(part.created_by(), XmipMessageCreationSource::Debatch);
        assert_eq!(part.previous_message_id(), Some(first.message_id()));
        assert_eq!(part.generation(), 1);
        assert_ne!(
            first.sections()[0].stream.id(),
            part.sections()[0].stream.id()
        );
    }

    #[test]
    fn the_previous_generation_is_untouched() {
        let first = received();
        let second = first.assigned(XmipMessageId::new(2), Context::new());

        assert_eq!(second.generation(), 1);
        assert_eq!(first.generation(), 0);
        assert_eq!(first.previous_message_id(), None);
        assert_eq!(first.created_by(), XmipMessageCreationSource::Receive);
    }

    #[test]
    fn lineage_points_backwards_one_generation_at_a_time() {
        let first = received();
        let second = first.assigned(XmipMessageId::new(2), Context::new());
        let third = second.assigned(XmipMessageId::new(3), Context::new());

        assert_eq!(third.previous_message_id(), Some(second.message_id()));
        assert_eq!(second.previous_message_id(), Some(first.message_id()));
        assert_eq!(third.generation(), 2);
    }

    #[test]
    fn treatment_survives_derivation() {
        let treatment = XmipMessageTreatment::PASS_THROUGH;
        let first = XmipMessage::received(
            XmipMessageId::new(1),
            vec![section(10, b"<order/>")],
            Context::new(),
            treatment,
        );
        let second = first.assigned(XmipMessageId::new(2), Context::new());

        assert_eq!(second.treatment(), treatment);
    }

    #[test]
    fn the_three_treatments_differ_in_what_survives_a_restart() {
        // A declaration about the work, not a measurement of the payload.
        assert_eq!(
            XmipMessageTreatment::CONVERSATION.priority,
            XmipMessagePriority::Immediate
        );
        assert_eq!(
            XmipMessageTreatment::PASS_THROUGH.priority,
            XmipMessagePriority::Background
        );
        assert_eq!(
            XmipMessageTreatment::CONVERSATION.durability,
            XmipMessageDurability::Ephemeral
        );
        assert_eq!(
            XmipMessageTreatment::BUSINESS.durability,
            XmipMessageDurability::Recoverable
        );
        assert_eq!(
            XmipMessageTreatment::PASS_THROUGH.durability,
            XmipMessageDurability::Durable
        );
        assert_eq!(
            XmipMessageTreatment::default(),
            XmipMessageTreatment::BUSINESS
        );
    }

    #[test]
    fn a_message_does_not_know_its_journey() {
        // ADR-0013 clause 4b. One Message may be picked up by several
        // Subscriptions, each opening its own Journey. If this compiles with a
        // journey accessor again, that decision has been undone by accident.
        let message = received();
        assert_eq!(message.message_id(), XmipMessageId::new(1));
    }
}
