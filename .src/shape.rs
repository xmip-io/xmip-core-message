//! The shape of received content — the message technologies. ADR-0047.
//!
//! A transport delivers bytes. Before any contract validates them or any path
//! selects inside them, something has to say what they are: one JSON
//! document, a multipart body of three parts, an EDI interchange of segments,
//! a CSV of rows, or bytes that are nothing more than bytes. That is a shape.
//! A shape turns a Stream into the parts that become a Message's Sections and
//! names the message type the content announces — the root element, the
//! top-level type, the interchange kind — when it announces one. A shape
//! sections content; it does not validate it, which is a contract's work.
//!
//! The Foundation owns the trait and the choice; a technology owns one shape.
//! Ids are the runtime's to mint, so a shape hands back parts, not Sections.

use stream::XmipStream;

/// One part of shaped content, before it has an id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// What the shape calls this part: a multipart name, a segment tag, a
    /// row number. `None` for the one part of a single-document shape.
    pub name: Option<String>,
    pub bytes: Vec<u8>,
    pub media_type: Option<String>,
}

impl Part {
    #[must_use]
    pub fn new(
        name: Option<String>,
        bytes: impl Into<Vec<u8>>,
        media_type: Option<String>,
    ) -> Self {
        Self {
            name,
            bytes: bytes.into(),
            media_type,
        }
    }

    /// The whole content as one nameless part with the media type it came
    /// with: what `binary` and `text` answer, and the fallback for the rest.
    ///
    /// # Errors
    /// The content could not be read, as `technology` reports it.
    pub fn whole(technology: &str, stream: &XmipStream) -> Result<Self, ShapeError> {
        Ok(Self::new(
            None,
            loaded(technology, stream)?,
            stream.media_type().map(str::to_string),
        ))
    }
}

/// The content whole, as [`XmipStream::load`] reads it, for a shape that reads it
/// whole: content that could not be read is `technology`'s error, never
/// empty content.
///
/// # Errors
/// The content could not be read; the reason is what the read met.
pub fn loaded<'a>(technology: &str, stream: &'a XmipStream) -> Result<&'a [u8], ShapeError> {
    stream
        .load()
        .map_err(|unread| ShapeError::unread(technology, &unread))
}

/// What a shape made of a Stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shaped {
    pub parts: Vec<Part>,
    /// The type the content announces, in the shape's own terms, when it
    /// announces one. Routing promotes it as `MessageType`.
    pub message_type: Option<String>,
}

/// A message technology: how bytes become the parts of a Message.
pub trait Shape: Send + Sync {
    /// The manifest leaf: `json`, `xml`, `multipart`, `edi-x12`, `binary`.
    fn technology(&self) -> &'static str;

    /// The media types this shape claims, lower-case, without parameters.
    fn media_types(&self) -> &'static [&'static str];

    /// Whether the bytes look like this shape, asked only when no media type
    /// says. `binary` says yes to everything and is asked last.
    fn recognizes(&self, bytes: &[u8]) -> bool;

    /// The parts and the announced type.
    ///
    /// # Errors
    /// The content is not well-formed for this shape; the reason says where.
    fn shape(&self, stream: &XmipStream) -> Result<Shaped, ShapeError>;
}

/// Where a walk stopped and why: the reason, and the byte it stopped at.
/// Every walk in this crate and in the technologies stops this way, and a
/// technology reports a stop through [`ShapeError::refused`].
pub type Stop = (&'static str, usize);

/// Why content could not take a shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapeError {
    pub technology: String,
    pub reason: String,
    /// Where in the bytes the reason was found, when it was found somewhere.
    pub offset: Option<usize>,
}

impl ShapeError {
    #[must_use]
    pub fn new(technology: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            technology: technology.into(),
            reason: reason.into(),
            offset: None,
        }
    }

    #[must_use]
    pub fn at(mut self, offset: usize) -> Self {
        self.offset = Some(offset);
        self
    }

    /// The error `technology` reports a [`Stop`] as: its reason, at its
    /// byte. Written here once rather than by every technology (ADR-0044).
    #[must_use]
    pub fn refused(technology: impl Into<String>, (reason, at): Stop) -> Self {
        Self::new(technology, reason).at(at)
    }

    /// The error `technology` reports content that could not be read as:
    /// what the read met, at no byte, since nothing was read to have one.
    #[must_use]
    pub fn unread(technology: impl Into<String>, unread: &stream::Unread) -> Self {
        Self::new(technology, unread.to_string())
    }
}

impl std::fmt::Display for ShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.offset {
            Some(offset) => write!(f, "{}: {} at byte {offset}", self.technology, self.reason),
            None => write!(f, "{}: {}", self.technology, self.reason),
        }
    }
}

impl std::error::Error for ShapeError {}

/// The media type of a Stream without its parameters, lower-case, as
/// `codec::mime` reads a media type — where a shape also finds a
/// parameter, `charset` or `boundary`.
#[must_use]
pub fn media_type_of(stream: &XmipStream) -> Option<String> {
    stream
        .media_type()
        .map(codec::mime::media_type)
        .filter(|media| !media.is_empty())
}

/// The shape for a Stream: the one that claims its media type, else the first
/// that recognizes the bytes, in the order given. `None` when nothing does,
/// which a caller resolves with `binary` if it has one. The content is read
/// only where no media type chooses.
///
/// # Errors
/// The content had to be read to recognize it and could not be.
pub fn choose<'a>(
    shapes: &[&'a dyn Shape],
    stream: &XmipStream,
) -> Result<Option<&'a dyn Shape>, stream::Unread> {
    if let Some(media) = media_type_of(stream) {
        let claimed = shapes
            .iter()
            .find(|shape| shape.media_types().contains(&media.as_str()));
        if let Some(shape) = claimed {
            return Ok(Some(*shape));
        }
    }

    let bytes = stream.load()?;
    Ok(shapes.iter().find(|shape| shape.recognizes(bytes)).copied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::XmipStreamId;

    struct Lines;

    impl Shape for Lines {
        fn technology(&self) -> &'static str {
            "lines"
        }

        fn media_types(&self) -> &'static [&'static str] {
            &["text/lines"]
        }

        fn recognizes(&self, bytes: &[u8]) -> bool {
            bytes.contains(&b'\n')
        }

        fn shape(&self, stream: &XmipStream) -> Result<Shaped, ShapeError> {
            if stream.is_empty() {
                return Err(ShapeError::new("lines", "no lines at all").at(0));
            }
            let parts = loaded("lines", stream)?
                .split(|byte| *byte == b'\n')
                .enumerate()
                .map(|(n, line)| Part::new(Some(n.to_string()), line, None))
                .collect();
            Ok(Shaped {
                parts,
                message_type: Some("lines".into()),
            })
        }
    }

    struct Whole;

    impl Shape for Whole {
        fn technology(&self) -> &'static str {
            "binary"
        }

        fn media_types(&self) -> &'static [&'static str] {
            &[codec::mime::OCTET_STREAM]
        }

        fn recognizes(&self, _: &[u8]) -> bool {
            true
        }

        fn shape(&self, stream: &XmipStream) -> Result<Shaped, ShapeError> {
            Ok(Shaped {
                parts: vec![Part::whole("binary", stream)?],
                message_type: None,
            })
        }
    }

    fn stream(bytes: &[u8], media: Option<&str>) -> XmipStream {
        XmipStream::new(
            XmipStreamId::new(7),
            bytes.to_vec(),
            media.map(xcore::Word::given),
        )
    }

    #[test]
    fn a_media_type_chooses_first_and_recognition_second_in_order() {
        let shapes: [&dyn Shape; 2] = [&Lines, &Whole];
        let by_media = choose(&shapes, &stream(b"x", Some("Text/Lines; charset=utf-8")))
            .expect("chosen by its media type, nothing read");
        assert_eq!(by_media.map(Shape::technology), Some("lines"));

        let by_look = choose(&shapes, &stream(b"a\nb", None)).expect("held");
        assert_eq!(by_look.map(Shape::technology), Some("lines"));

        let fallback = choose(&shapes, &stream(b"ab", Some(codec::mime::PNG))).expect("held");
        assert_eq!(fallback.map(Shape::technology), Some("binary"));

        let nothing = choose(&[&Lines], &stream(b"ab", None)).expect("held");
        assert_eq!(nothing.map(Shape::technology), None);
    }

    #[test]
    fn shaping_yields_parts_and_a_type_and_says_where_it_failed() {
        let shaped = Lines.shape(&stream(b"a\nb", None)).expect("well-formed");
        assert_eq!(shaped.parts.len(), 2);
        assert_eq!(shaped.parts[1].name.as_deref(), Some("1"));
        assert_eq!(shaped.parts[1].bytes, b"b");
        assert_eq!(shaped.message_type.as_deref(), Some("lines"));

        let failed = Lines.shape(&stream(b"", None)).expect_err("empty");
        assert_eq!(failed.offset, Some(0));
        assert_eq!(failed.to_string(), "lines: no lines at all at byte 0");

        let stopped: Stop = ("no lines at all", 3);
        let refused = ShapeError::refused("lines", stopped);
        assert_eq!(refused.technology, "lines");
        assert_eq!(refused.reason, "no lines at all");
        assert_eq!(refused.offset, Some(3));
        assert_eq!(refused.to_string(), "lines: no lines at all at byte 3");
    }

    #[test]
    fn the_whole_part_keeps_the_media_type_and_parameters_are_dropped_for_choosing() {
        let source = stream(b"\x00\x01", Some("application/octet-stream; x=1"));
        let whole = Part::whole("binary", &source).expect("held");
        assert_eq!(
            whole.media_type.as_deref(),
            Some("application/octet-stream; x=1")
        );
        assert_eq!(
            media_type_of(&source).as_deref(),
            Some(codec::mime::OCTET_STREAM)
        );
        assert_eq!(media_type_of(&stream(b"", Some(" ; "))), None);
    }

    /// Kept content that cannot be reached.
    struct Gone;

    impl stream::Content for Gone {
        fn reader(&self) -> std::io::Result<Box<dyn std::io::Read + Send + '_>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no chunk",
            ))
        }
    }

    #[test]
    fn content_that_cannot_be_read_is_the_shapes_error_never_empty() {
        let gone = XmipStream::kept(XmipStreamId::new(8), 4, None, std::sync::Arc::new(Gone));
        let refused = Part::whole("binary", &gone).expect_err("not read");
        assert_eq!(refused.technology, "binary");
        assert!(refused.reason.contains("no chunk"), "{refused}");
        let Err(unread) = choose(&[&Lines, &Whole], &gone) else {
            panic!("recognition reads, and could not");
        };
        assert_eq!(unread.kind(), std::io::ErrorKind::NotFound);
    }
}
