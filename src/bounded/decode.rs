//! Strict bounded decoding into a flat, borrowed document. The input owns text
//! and byte payloads; the document owns admitted node storage. Parsing and drop
//! are iterative, so nesting never consumes the native call stack. The caller
//! supplies a maximum nesting depth as well as work and live-storage policy.
//!
//! ```
//! use dcbor::{CBOR, bounded::{Limits, decode::{decode, Kind}}};
//! let input = [0x82, 0x01, 0x62, b'o', b'k'];
//! // Before: owned symbolic tree, followed by allocating typed extraction.
//! let before = CBOR::try_from_data(input).unwrap();
//! assert_eq!(before.diagnostic(), "[1, \"ok\"]");
//! // After: validated borrowed payloads and an admitted flat node arena.
//! let mut limits = Limits::new(100, 10_000, 10_000);
//! let document = decode(&input, 8, &mut limits).unwrap();
//! let mut children = document.root().children();
//! assert_eq!(children.next().unwrap().kind(), Kind::Unsigned(1));
//! assert_eq!(children.next().unwrap().kind(), Kind::Text("ok"));
//! drop(document);
//! assert_eq!(limits.live_bytes(), 0);
//! ```
use super::*;
pub mod comparison;
pub mod construction;
pub mod cursor;
/// Kani harness of the decode's whole-operation bound (register item 4):
/// compiled only by `cargo kani`.
#[cfg(kani)]
mod decode_proofs;
pub mod header;
pub(crate) mod initialization;
pub mod storage;
pub mod string_cursor;
mod utf8;
use crate::{
    Error,
    float::{validate_canonical_f16, validate_canonical_f32, validate_canonical_f64},
};

/// Resource refusal is distinct from malformed input and nesting refusal.
#[derive(Debug)]
pub enum DecodeError<R> {
    Resource(BoundedError<R>),
    Invalid(Error),
    DepthLimit {
        limit: usize,
    },
    /// A text the NFC quick check does not prove normal, refused under
    /// [`TextPolicy::QuickOnly`] before any normalization runs. The text may
    /// be canonical; the decoding's policy admits no text whose proof needs
    /// normalization.
    UnprovenText,
}

/// How [`decode_with`] validates a text's Unicode normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextPolicy {
    /// Strict NFC validation: text the quick check cannot prove normal is
    /// normalized and compared by the shared retained text engine.
    Normalize,
    /// Only text the quick check proves normal is admitted; any other text is
    /// refused as [`DecodeError::UnprovenText`] at one value and its bytes.
    /// For schemas whose every text is ASCII or otherwise always proven by
    /// the quick check: such a schema refuses nothing it accepts under
    /// [`TextPolicy::Normalize`], and its decoding's work no longer scales
    /// with normalization.
    QuickOnly,
}

impl TextPolicy {
    /// The policy of a value holding parts under `self` and `other`: quick
    /// checks alone only when both parts admit only quick-proven text, so a
    /// part that accepts any NFC text keeps strict validation.
    pub const fn either(self, other: Self) -> Self {
        match (self, other) {
            (Self::QuickOnly, Self::QuickOnly) => Self::QuickOnly,
            _ => Self::Normalize,
        }
    }
}

/// What [`decode_with`] admits: the nesting limit, counting array, map and
/// tag ancestors, and the text policy.
///
/// It is also a typed binding's wire profile
/// ([`construction::in_place::InPlace::WIRE`]): the deepest nesting of any
/// value the binding accepts and whether every text it accepts is proven by
/// the quick check, which the typed decodes read from the type, never from
/// the caller. Profiles compose by [`Self::nested`] and [`Self::either`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub max_depth: usize,
    pub text: TextPolicy,
}

impl Options {
    /// Every well-formed value at any nesting the input holds, its text
    /// validated strictly: the profile of a binding that accepts arbitrary
    /// content (a record that ignores unknown keys), and the default of a
    /// binding that declares none. An input of `n` bytes nests at most `n`
    /// levels, so the decode's stack and its bound stay within the input's
    /// length ([`decode_bound_with`]).
    pub const UNRESTRICTED: Self = Self {
        max_depth: usize::MAX,
        text: TextPolicy::Normalize,
    };

    /// A scalar that is no text: no nesting, and no text accepted, so the
    /// quick checks refuse nothing it accepts.
    pub const SCALAR: Self = Self {
        max_depth: 0,
        text: TextPolicy::QuickOnly,
    };

    /// A text that is any NFC string: no nesting, strict validation.
    pub const TEXT: Self = Self {
        max_depth: 0,
        text: TextPolicy::Normalize,
    };

    /// The profile of a container (an array, a map, a tag) of values of
    /// this profile: one level deeper, the same text policy. Saturating, so
    /// [`Self::UNRESTRICTED`] stays unrestricted.
    pub const fn nested(self) -> Self {
        Self {
            max_depth: self.max_depth.saturating_add(1),
            text: self.text,
        }
    }

    /// The profile of a value holding parts of `self` and of `other` at one
    /// level: the deeper nesting and the stricter text policy
    /// ([`TextPolicy::either`]).
    pub const fn either(self, other: Self) -> Self {
        Self {
            max_depth: if self.max_depth > other.max_depth {
                self.max_depth
            } else {
                other.max_depth
            },
            text: self.text.either(other.text),
        }
    }

    /// Strict NFC validation under `max_depth`: what [`decode()`] admits.
    pub const fn normalizing(max_depth: usize) -> Self {
        Self {
            max_depth,
            text: TextPolicy::Normalize,
        }
    }

    /// Quick-check-proven text only under `max_depth`
    /// ([`TextPolicy::QuickOnly`]).
    pub const fn quick_only(max_depth: usize) -> Self {
        Self {
            max_depth,
            text: TextPolicy::QuickOnly,
        }
    }
}
impl<R> From<BoundedError<R>> for DecodeError<R> {
    fn from(error: BoundedError<R>) -> Self {
        Self::Resource(error)
    }
}

impl<R> Failure for DecodeError<R> {
    type Refusal = R;

    fn class(&self) -> Class<&R> {
        match self {
            Self::Resource(error) => error.class(),
            Self::Invalid(_) | Self::DepthLimit { .. } | Self::UnprovenText => Class::Invalid,
        }
    }
}
impl<R> From<Error> for DecodeError<R> {
    fn from(error: Error) -> Self {
        Self::Invalid(error)
    }
}

impl<R: fmt::Display> fmt::Display for DecodeError<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resource(error) => fmt::Display::fmt(error, f),
            Self::Invalid(error) => fmt::Display::fmt(error, f),
            Self::DepthLimit { limit } => write!(f, "decoding exceeds nesting limit {limit}"),
            Self::UnprovenText => {
                f.write_str("text not proven NFC by the quick check is refused by this decoding")
            }
        }
    }
}
impl<R: fmt::Debug + fmt::Display> core::error::Error for DecodeError<R> {}

/// Immediate value, with array/map/tag children available through [`Node::children`].
/// Map children alternate keys and values in validated canonical key order.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind<'a> {
    Unsigned(u64),
    Negative(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(u64),
    Map(u64),
    Tagged(u64),
    Bool(bool),
    Null,
    Float(f64),
}

// Payload ranges are private to the document that owns the matching input.
// Keeping the arena borrow-free also lets owned operations retain it between
// turns without manufacturing references into their own input storage.
#[derive(Clone, Copy)]
enum StoredKind {
    Unsigned(u64),
    Negative(i64),
    Bytes { start: usize, end: usize },
    Text { start: usize, end: usize },
    Array(u64),
    Map(u64),
    Tagged(u64),
    Bool(bool),
    Null,
    Float(f64),
}

impl StoredKind {
    // The parser supplies the position immediately following the payload.
    fn retain(kind: Kind<'_>, end: usize) -> Self {
        match kind {
            Kind::Unsigned(n) => Self::Unsigned(n),
            Kind::Negative(n) => Self::Negative(n),
            Kind::Bytes(bytes) => Self::Bytes {
                start: end - bytes.len(),
                end,
            },
            Kind::Text(text) => Self::Text {
                start: end - text.len(),
                end,
            },
            Kind::Array(n) => Self::Array(n),
            Kind::Map(n) => Self::Map(n),
            Kind::Tagged(n) => Self::Tagged(n),
            Kind::Bool(value) => Self::Bool(value),
            Kind::Null => Self::Null,
            Kind::Float(value) => Self::Float(value),
        }
    }

    fn borrow(self, input: &[u8]) -> Kind<'_> {
        match self {
            Self::Unsigned(n) => Kind::Unsigned(n),
            Self::Negative(n) => Kind::Negative(n),
            Self::Bytes { start, end } => Kind::Bytes(&input[start..end]),
            Self::Text { start, end } => {
                // SAFETY: the parser validates UTF-8 before creating a text
                // entry. Entries and their immutable input remain paired.
                Kind::Text(unsafe { core::str::from_utf8_unchecked(&input[start..end]) })
            }
            Self::Array(n) => Kind::Array(n),
            Self::Map(n) => Kind::Map(n),
            Self::Tagged(n) => Kind::Tagged(n),
            Self::Bool(value) => Kind::Bool(value),
            Self::Null => Kind::Null,
            Self::Float(value) => Kind::Float(value),
        }
    }
}

/// One node of a document's arena: plain data, so an arena of them is
/// discarded in one admitted unit (`Storage::reclaim_copy_step`).
#[derive(Clone, Copy)]
struct Entry {
    kind: StoredKind,
    start: usize,
    end: usize,
    next: usize,
}

/// Owns the node arena and its reservations, while borrowing the original input.
///
/// The document outlives the decode that produced it, so it carries the
/// identity of the owner whose acquisition granted its arena's permit: fixed
/// when the decode publishes it, from that decode's stored owner, never
/// changed, `None` exactly when the arena never allocated. Observational
/// identity only: no capability, no settlement authority.
pub struct Document<'a, P> {
    input: &'a [u8],
    entries: Owned<Entry, P>,
    owner: Option<Identity>,
}

/// Borrow-free arena retained by an owned decoding record, with the owner
/// its permit was granted under, as [`Document`] carries it: written by the
/// transfer's last unit. A record-held arena may be partly transferred, so
/// its one traversal reads its prefix (`DocumentArena::observe_prefix`,
/// `cursor/publication.rs`), never the whole arena.
pub(crate) struct DocumentArena<P> {
    entries: Owned<Entry, P>,
    owner: Option<Identity>,
}

impl<P> DocumentArena<P> {
    /// The root value of this arena over its own input.
    pub(crate) fn root<'d, 'a>(&'d self, input: &'a [u8]) -> Node<'d, 'a> {
        Node {
            input,
            entries: self.entries.as_slice(),
            index: 0,
        }
    }

    pub(crate) fn with_document<R>(
        &self,
        input: &[u8],
        f: impl FnOnce(&Document<'_, P>) -> R,
    ) -> R {
        // SAFETY: this read creates a temporary shared view of the ownership
        // header, not a second owner. ManuallyDrop prevents releasing the arena
        // or permit, including during unwinding. Only &Document escapes into f;
        // its borrow cannot escape this call through R.
        let view = core::mem::ManuallyDrop::new(Document {
            input,
            entries: unsafe { core::ptr::read(&self.entries) },
            owner: self.owner,
        });
        f(&view)
    }
}
impl<P> Custodial<P> for Document<'_, P> {
    fn observe_custody(&mut self, sink: &mut dyn CustodySink<P>) -> PermitsObserved {
        <&Self as Custodial<P>>::observe_custody(&mut &*self, sink)
    }
}

impl<P> Custodial<P> for &Document<'_, P> {
    /// The document's custody ([`CustodySink`]): its arena's permit, if it
    /// allocated, under the owner it was granted under, one group; nothing
    /// otherwise. It owns no shared queue, so the observation is whole.
    fn observe_custody(&mut self, sink: &mut dyn CustodySink<P>) -> PermitsObserved {
        if let Some(permit) = self.entries.permit() {
            sink.begin(self.owner);
            sink.permit(permit, None);
            sink.end();
        }
        PermitsObserved::Complete
    }
}

impl<'a, P> Document<'a, P> {
    /// The single validated top-level value.
    pub fn root(&self) -> Node<'_, 'a> {
        Node {
            input: self.input,
            entries: self.entries.as_slice(),
            index: 0,
        }
    }
    /// Number of values in the flat arena, including keys and container nodes.
    pub fn node_count(&self) -> usize {
        self.entries.len()
    }
}

/// A constant-size view into the document; copying a view does not copy payloads.
#[derive(Clone, Copy)]
pub struct Node<'d, 'a> {
    input: &'a [u8],
    entries: &'d [Entry],
    index: usize,
}
impl<'d, 'a> Node<'d, 'a> {
    /// Value kind and borrowed payload, without walking descendants.
    pub fn kind(self) -> Kind<'a> {
        self.entries[self.index].kind.borrow(self.input)
    }
    /// Original canonical wire bytes for this value and all its descendants.
    pub fn encoded(self) -> &'a [u8] {
        let entry = &self.entries[self.index];
        &self.input[entry.start..entry.end]
    }
    /// Immediate children; each iterator step skips a whole subtree in O(1).
    pub fn children(self) -> Children<'d, 'a> {
        Children {
            input: self.input,
            entries: self.entries,
            next: self.index + 1,
            end: self.entries[self.index].next,
        }
    }
}

/// Non-allocating iterator over immediate children in wire order.
pub struct Children<'d, 'a> {
    input: &'a [u8],
    entries: &'d [Entry],
    next: usize,
    end: usize,
}
impl<'d, 'a> Iterator for Children<'d, 'a> {
    type Item = Node<'d, 'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.next >= self.end {
            return None;
        }
        let index = self.next;
        self.next = self.entries[index].next;
        Some(Node {
            input: self.input,
            entries: self.entries,
            index,
        })
    }
}

/// One open container of a parse: plain data, so a stack of them is
/// discarded in one admitted unit (`Storage::reclaim_copy_step`).
#[derive(Clone, Copy)]
struct Frame {
    node: usize,
    remaining: u64,
    map: bool,
    key: bool,
    previous_key: Option<(usize, usize)>,
}

/// Decode exactly one canonical item. No symbolic CBOR nodes, strings, or map
/// keys are allocated. All arena/stack/normalization allocations are fallible
/// and admitted. `max_depth` counts array/map/tag ancestors; a scalar has depth
/// zero. Traversing the returned immutable view is a separate caller operation.
/// Tags are structurally decoded; application-specific tag semantics, including
/// bignum magnitude rules and date interpretation, are not validated here.
/// Text is validated strictly ([`TextPolicy::Normalize`]).
pub fn decode<'a, A: Allocator>(
    input: &'a [u8],
    max_depth: usize,
    allocator: &mut A,
) -> Result<Document<'a, A::Permit>, DecodeError<A::Refusal>> {
    decode_with(input, Options::normalizing(max_depth), allocator)
}

/// Decode through the retained parser under `options`.
///
/// The synchronous and stepped entry points run the same parser, admission
/// rules and cleanup. A refusal ends this call without restarting admitted work.
/// Cleanup is attempted under the same policy; dropping the continuation releases
/// anything a refused cleanup leaves, including an initialized normalizer.
pub fn decode_with<'a, A: Allocator>(
    input: &'a [u8],
    options: Options,
    allocator: &mut A,
) -> Result<Document<'a, A::Permit>, DecodeError<A::Refusal>> {
    let mut steps = decode_bound_with::<A, A::Refusal>(widen(input.len())?, options)?.steps()?;
    let mut parser = cursor::Decoder::new(input, options);
    let result = loop {
        let Some(left) = steps.checked_sub(1) else {
            break Err(BoundedError::PlanMismatch.into());
        };
        steps = left;
        match parser.step(allocator) {
            Ok(Step::Complete(document)) => return Ok(document),
            Ok(Step::Progress) => {}
            Ok(Step::Finished) => break Err(BoundedError::PlanMismatch.into()),
            Err(error) => break Err(error),
        }
    };
    while let Some(left) = steps.checked_sub(1) {
        steps = left;
        if !matches!(parser.reclaim_step(allocator), Ok(false)) {
            break;
        }
    }
    result
}

/// Bound the shared parser under strict normalization and `max_depth`.
///
/// `A` selects the actual permit and credit-origin layout. No consumer composes
/// parser costs; synchronous, stepped and owned parsing use the same bound.
pub fn decode_bound<A: Allocator, R>(
    input: u64,
    max_depth: usize,
) -> Result<ResourceBound, BoundedError<R>> {
    decode_bound_with::<A, R>(input, Options::normalizing(max_depth))
}

/// Bound synchronous or stepped parsing under `options`, including cleanup.
pub fn decode_bound_with<A: Allocator, R>(
    input: u64,
    options: Options,
) -> Result<ResourceBound, BoundedError<R>> {
    cursor::retained_decode_bound::<A::Permit, A::Origin, R>(input, options)
}

/// The result of constructing a typed value from a decoded document.
pub type ConstructResult<T, A> = Result<T, DecodeError<<A as Budget>::Refusal>>;

/// A node of an unexpected kind: the error the symbolic conversion gives.
pub fn wrong_type<R>() -> DecodeError<R> {
    DecodeError::Invalid(Error::WrongType)
}

/// The [`ResourceBound`] of [`decode_typed`] of an input of at most `len`
/// bytes: the one scope's own lifecycle ([`construction::scope_bound`]), the
/// input copied into it ([`construction::copy_bound`]), and the typed decode
/// of the copy under `T`'s wire profile
/// ([`construction::typed_decode_bound`], [`InPlace::WIRE`]), each with its
/// operation's places and its own cleanup. Its [`ResourceBound::steps`] are
/// the most steps the call takes. Refused, never saturated, when a quantity
/// does not fit in `u64`.
///
/// [`InPlace::WIRE`]: construction::in_place::InPlace::WIRE
pub fn decode_typed_bound<T, A, R>(len: u64) -> Result<ResourceBound, BoundedError<R>>
where
    T: construction::in_place::InPlace<A>,
    A: Allocator,
    A::Permit: Send,
{
    let scope = construction::scope_bound::<A, R>()?;
    let copy = construction::copy_bound::<A, R>(len)?;
    let typed = construction::typed_decode_bound::<ByteString, T, A, R>(len)?;
    scope
        .checked_then(copy)
        .and_then(|acquired| acquired.checked_then(typed))
        .ok_or(BoundedError::Overflow)
}

/// Decode `input` under `T`'s wire profile ([`InPlace::WIRE`]: the deepest
/// nesting and the text policy of every value `T` accepts) and construct `T`
/// from its root in one call: the retained construction
/// (`construction::TypedDecoder`, the one typed-construction engine) driven
/// to completion within the steps its bound allows ([`decode_typed_bound`]),
/// as [`crate::bounded::prepare`] drives the retained preparation. A
/// document nested past the profile is refused as
/// [`DecodeError::DepthLimit`]; under [`TextPolicy::QuickOnly`] a text the
/// quick check does not prove NFC is refused as
/// [`DecodeError::UnprovenText`], which `T` would refuse in construction
/// anyway. A scope of its own holds the copied
/// input, the document and the value; the value is returned in its record
/// with the input it was decoded from, so it outlives `input`. Dropping the
/// returned value releases its record, the input and the scope through the
/// scope's terminal drain ([`TerminalAllocator`]).
///
/// Every admission and request is made to `allocator`. A refusal or an
/// error ends the call: the operation in progress is cancelled and its
/// cleanup stepped under `allocator`, then the scope shut down, so what was
/// admitted is spent or forfeited before the error returns; whatever a
/// refused cleanup unit leaves is released by the terminal drain when the
/// scope is dropped. A run that does not complete within its steps has
/// diverged from its plan ([`BoundedError::PlanMismatch`]).
///
/// [`InPlace::WIRE`]: construction::in_place::InPlace::WIRE
pub fn decode_typed<T, A>(
    input: &[u8],
    allocator: &mut A,
) -> ConstructResult<construction::TypedValue<'static, ByteString, T, A>, A>
where
    T: construction::in_place::Transferable<A> + 'static,
    A: TerminalAllocator + 'static,
    A::Permit: Send,
{
    let len = widen(input.len())?;
    let mut steps = decode_typed_bound::<T, A, A::Refusal>(len)?.steps()?;
    let mut owner = construction::DecodeOwner::<'static, A>::new();
    if let Err(error) = owner.initialize_step(allocator) {
        shut_down(&mut owner, &mut steps, allocator);
        return Err(error.into());
    }
    let mut copy = owner.copy_input(input);
    let copied = match complete(&mut copy, |copy| copy.cancel(), &mut steps, allocator) {
        Ok(copied) => copied,
        Err(error) => {
            drop(copy);
            shut_down(&mut owner, &mut steps, allocator);
            return Err(error);
        }
    };
    drop(copy);
    let mut decoder = construction::TypedDecoder::<'static, ByteString, T, A>::new(copied);
    let value = match complete(
        &mut decoder,
        |decoder| decoder.cancel(),
        &mut steps,
        allocator,
    ) {
        Ok(value) => value,
        Err(error) => {
            drop(decoder);
            shut_down(&mut owner, &mut steps, allocator);
            return Err(error);
        }
    };
    drop(decoder);
    // The document's record, retired at the value's detachment, is removed
    // and reclaimed under `allocator`; the value's record stays, holding the
    // scope after the owner is dropped.
    while let Some(left) = steps.checked_sub(1) {
        steps = left;
        if !matches!(owner.step(allocator), Ok(construction::Reclaimed::Progress)) {
            break;
        }
    }
    Ok(value)
}

/// `operation` stepped to its output within `steps`, each step counted. On
/// an error, refusals included, it is cancelled (`cancel`) and its own
/// cleanup stepped under `a` until it finishes, a unit is refused or the
/// steps are spent, then the error returned: what a refused unit leaves is
/// the scope's terminal drain's. Finishing without an output, or the steps
/// spent first, is a divergence from the plan.
fn complete<R, A>(
    operation: &mut R,
    cancel: fn(&mut R),
    steps: &mut u64,
    a: &mut A,
) -> ConstructResult<R::Output, A>
where
    R: Resumable<A>,
    A: Allocator,
    DecodeError<A::Refusal>: From<R::Error>,
{
    loop {
        *steps = steps.checked_sub(1).ok_or(BoundedError::PlanMismatch)?;
        match operation.step(a) {
            Ok(Step::Complete(output)) => return Ok(output),
            Ok(Step::Progress) => {}
            Ok(Step::Finished) => return Err(BoundedError::PlanMismatch.into()),
            Err(error) => {
                cancel(operation);
                while let Some(left) = steps.checked_sub(1) {
                    *steps = left;
                    if !matches!(operation.step(a), Ok(Step::Progress)) {
                        break;
                    }
                }
                return Err(error.into());
            }
        }
    }
}

/// The scope shut down under `a` within `steps`: its queue drained and its
/// block released, or, an uninitialized scope's, the admissions its
/// acquisition held forfeited. A refused unit, or the steps spent, leaves
/// the rest to the terminal drain when the owner is dropped.
fn shut_down<A: TerminalAllocator>(
    owner: &mut construction::DecodeOwner<'static, A>,
    steps: &mut u64,
    a: &mut A,
) {
    while let Some(left) = steps.checked_sub(1) {
        *steps = left;
        if !matches!(
            owner.shutdown_step(a),
            Ok(construction::Reclaimed::Progress)
        ) {
            break;
        }
    }
}

/// The one typed-construction engine's obligations carried from the
/// synchronous engine it replaced: a sequence built from array nodes built
/// directly, so a node can disagree with its own count, which no decoded
/// document does (V3); the one-call decode's credit settled at every
/// refused request; its error custody; and its options.
#[cfg(test)]
mod construction_tests {
    use super::construction::Standalone;
    use super::construction::in_place::{
        Built, SequenceCustody, SequenceObservation, SessionObservation,
    };
    use super::*;
    use crate::CBOR;
    use core::mem::MaybeUninit;

    /// A document of one array node claiming `claimed` elements over `held`
    /// unsigned children `1..=held`, each a leaf, over no input bytes.
    fn array(claimed: u64, held: usize) -> Document<'static, Reservation> {
        let leaf = |kind, next| Entry {
            kind,
            start: 0,
            end: 0,
            next,
        };
        let mut items = Vec::from([leaf(StoredKind::Array(claimed), held + 1)]);
        for index in 1..=held {
            items.push(leaf(StoredKind::Unsigned(index as u64), index + 1));
        }
        let capacity = items.len();
        Document {
            input: &[],
            entries: Owned {
                items,
                capacity,
                permit: None,
            },
            // No permit, so no owner it was granted under.
            owner: None,
        }
    }

    /// `Vec<u64>` built from `document`'s root by the retained engine to
    /// `Done` or its first error, then cleaned up to `Done`: the build's
    /// result, the elements committed and the element records held when it
    /// ended, and the policy, every credit settled and nothing held.
    fn build(document: &Document<'_, Reservation>) -> (ConstructResult<(), Limits>, usize, usize) {
        let mut limits = Limits::unlimited();
        let mut value = MaybeUninit::<Vec<u64>>::uninit();
        let mut driver = Standalone::<Vec<u64>, Limits>::new(document, &mut value);
        let mut built = Err(BoundedError::PlanMismatch.into());
        for _ in 0..64 {
            match driver.build_step(&mut limits) {
                Ok(Built::Progress) => {}
                Ok(Built::Done) => {
                    built = Ok(());
                    break;
                }
                Err(error) => {
                    built = Err(error);
                    break;
                }
            }
        }
        let (committed, records) = match driver.observe() {
            SessionObservation {
                inner:
                    SequenceObservation::Held(SequenceCustody {
                        committed, records, ..
                    }),
                ..
            } => (committed, records),
            other => panic!("the sequence holds no metadata: {other:?}"),
        };
        let declared = driver.remaining().expect("the cleanup count fits in u64");
        let mut done = false;
        for _ in 0..declared {
            if driver.reclaim_step(&mut limits).unwrap() == construction::Reclaimed::Done {
                done = true;
                break;
            }
        }
        assert!(done, "cleanup exceeded its declared {declared} calls");
        assert_eq!(driver.held_credit(), Some(WriteWork::default()));
        assert_eq!(
            limits.credits().conserved_with(WriteWork::default()),
            Some(true)
        );
        assert_eq!(limits.live_bytes(), 0);
        (built, committed, records)
    }

    /// A node holding exactly its count builds, the control both refusals
    /// below are measured against.
    #[test]
    fn a_vector_of_exactly_its_count_builds() {
        let (built, committed, records) = build(&array(2, 2));
        assert!(built.is_ok(), "{built:?}");
        assert_eq!((committed, records), (2, 2));
    }

    /// A node holding more children than its count is refused once the
    /// count is reached, before the child beyond it is built: no record is
    /// pushed for it.
    #[test]
    fn a_child_beyond_the_count_is_refused() {
        let (built, committed, records) = build(&array(2, 3));
        assert!(
            matches!(
                built,
                Err(DecodeError::Resource(BoundedError::PlanMismatch))
            ),
            "{built:?}"
        );
        assert_eq!((committed, records), (2, 2), "the extra child was built");
    }

    /// A node holding fewer children than its count is refused once they
    /// end, before a record is pushed for a child that does not exist: never
    /// published shorter than its count.
    #[test]
    fn fewer_children_than_the_count_are_refused() {
        let (built, committed, records) = build(&array(2, 1));
        assert!(
            matches!(
                built,
                Err(DecodeError::Resource(BoundedError::PlanMismatch))
            ),
            "{built:?}"
        );
        assert_eq!((committed, records), (1, 1), "a missing child was started");
    }

    /// The one-call decode's credit: unrefused, the published value holds
    /// none and the ledgers conserve; with each of its allocation requests
    /// refused in turn, the refusal ends the call, the operation in
    /// progress is cleaned up under the same policy, and every credit is
    /// spent or forfeited, the refused request's release among the
    /// forfeits, with nothing held and nothing kept.
    #[test]
    fn a_refused_request_ends_the_call_with_every_credit_settled() {
        let wire = [0x63, b'a', b'b', b'c'];
        let mut limits = Limits::unlimited();
        let value = decode_typed::<String, _>(&wire, &mut limits).unwrap();
        assert_eq!(value.value(), "abc");
        assert_eq!(
            limits.credits().conserved_with(WriteWork::default()),
            Some(true)
        );
        let requests = limits.requests();
        drop(value);
        assert_eq!(limits.live_bytes(), 0, "the value's drop kept storage");
        assert!(requests > 0);
        for at in 0..requests {
            let mut limits = Limits::unlimited().refusing_request(Some(at));
            let refused = decode_typed::<String, _>(&wire, &mut limits);
            assert!(
                matches!(
                    refused,
                    Err(DecodeError::Resource(BoundedError::Refused(_)))
                ),
                "request {at}: {:?}",
                refused.map(|value| value.value().clone())
            );
            let credits = limits.credits();
            assert_eq!(
                credits.conserved_with(WriteWork::default()),
                Some(true),
                "request {at}: {credits:?}"
            );
            assert_ne!(
                credits.forfeited,
                WriteWork::default(),
                "request {at}: the refused request's release was not forfeited"
            );
            assert_eq!(limits.live_bytes(), 0, "request {at}: storage kept");
        }
    }

    /// The one-call decode's error custody: an input of the wrong type is
    /// refused as invalid, and everything the call acquired is released
    /// under its policy before the error returns, every credit settled.
    #[test]
    fn an_invalid_input_releases_everything_before_its_error_returns() {
        let mut limits = Limits::unlimited();
        let refused = decode_typed::<Vec<u64>, _>(&[0x61, b'x'], &mut limits);
        assert!(
            matches!(refused, Err(DecodeError::Invalid(Error::WrongType))),
            "{:?}",
            refused.map(|value| value.value().clone())
        );
        assert_eq!(
            limits.credits().conserved_with(WriteWork::default()),
            Some(true)
        );
        assert_eq!(limits.live_bytes(), 0);
    }

    /// The built-in bindings' wire profiles, each composed from its parts:
    /// scalars and byte strings, fixed-length ones included, no nesting and
    /// no text, texts strict but an ASCII text quick-only, a
    /// sequence one level over its element, an option its payload's, a
    /// minimal big integer one tag level.
    #[test]
    fn every_built_in_binding_declares_its_wire_profile() {
        use super::construction::in_place::InPlace;
        fn wire<T: InPlace<Limits>>() -> Options {
            T::WIRE
        }
        assert_eq!(wire::<u64>(), Options::quick_only(0));
        assert_eq!(wire::<bool>(), Options::quick_only(0));
        assert_eq!(wire::<f64>(), Options::quick_only(0));
        assert_eq!(wire::<ByteString>(), Options::quick_only(0));
        assert_eq!(wire::<crate::FixedBytes<32>>(), Options::quick_only(0));
        assert_eq!(wire::<String>(), Options::normalizing(0));
        assert_eq!(wire::<crate::StabilizedText>(), Options::normalizing(0));
        assert_eq!(wire::<crate::AsciiText>(), Options::quick_only(0));
        assert_eq!(wire::<Vec<crate::AsciiText>>(), Options::quick_only(1));
        assert_eq!(
            wire::<Option<crate::AsciiText>>(),
            Options::quick_only(0),
            "an option of an ASCII text is its payload's profile"
        );
        assert_eq!(wire::<crate::MinimalBigInt>(), Options::quick_only(1));
        assert_eq!(wire::<Vec<u64>>(), Options::quick_only(1));
        assert_eq!(wire::<[u64; 2]>(), Options::quick_only(1));
        assert_eq!(wire::<Vec<Vec<String>>>(), Options::normalizing(2));
        assert_eq!(wire::<Option<Vec<u64>>>(), Options::quick_only(1));
        assert_eq!(
            wire::<construction::in_place::StableOption<String, Limits>>(),
            Options::normalizing(0)
        );
        assert_eq!(
            Options::UNRESTRICTED.nested(),
            Options::UNRESTRICTED,
            "an unrestricted profile stays unrestricted under nesting"
        );
        assert_eq!(
            Options::quick_only(3).either(Options::normalizing(1)),
            Options::normalizing(3)
        );
    }

    /// The one-call decode under its type's wire profile: a text the quick
    /// check leaves unproven, canonical NFC, is refused by the parse of a
    /// type that accepts no such text, as unproven, everything released and
    /// every credit settled, and decoded by a type that accepts any NFC
    /// text; a document nested past the type's profile is refused at the
    /// profile's depth, and one within it decodes; and the call's work
    /// stays within the bound of the profile it ran under.
    #[test]
    fn the_typed_decode_runs_under_its_types_wire_profile() {
        let unproven = CBOR::from(vec![CBOR::from("q\u{301}")]).to_cbor_data();
        let mut limits = Limits::unlimited();
        let refused = decode_typed::<Vec<u64>, _>(&unproven, &mut limits);
        assert!(
            matches!(refused, Err(DecodeError::UnprovenText)),
            "the parse of a type without text admitted unproven text: {:?}",
            refused.map(|value| value.value().clone())
        );
        assert_eq!(
            limits.credits().conserved_with(WriteWork::default()),
            Some(true)
        );
        assert_eq!(limits.live_bytes(), 0);
        let mut limits = Limits::unlimited();
        let strict = decode_typed::<Vec<String>, _>(&unproven, &mut limits).unwrap();
        assert_eq!(strict.value().as_slice(), ["q\u{301}"]);
        let nested = CBOR::from(vec![vec![1u64]]).to_cbor_data();
        let mut limits = Limits::unlimited();
        let deep = decode_typed::<Vec<u64>, _>(&nested, &mut limits);
        assert!(
            matches!(deep, Err(DecodeError::DepthLimit { limit: 1 })),
            "the parse admitted a document nested past its type's profile: {:?}",
            deep.map(|value| value.value().clone())
        );
        assert_eq!(limits.live_bytes(), 0);
        let mut limits = Limits::unlimited();
        let within = decode_typed::<Vec<Vec<u64>>, _>(&nested, &mut limits).unwrap();
        assert_eq!(within.value().as_slice(), [vec![1u64]]);
        let used = limits.used();
        let bound =
            decode_typed_bound::<Vec<Vec<u64>>, Limits, LimitRefusal>(nested.len() as u64).unwrap();
        assert!(
            used.values <= bound.values && used.bytes <= bound.bytes,
            "{used:?} beyond {bound:?}"
        );
    }

    /// An ASCII text's profile is quick-only: a canonical NFC text the quick
    /// check leaves unproven is refused by the parse, as unproven, before
    /// any normalization runs or the type's rule sees it, everything
    /// released; a quick-proven text that is not ASCII reaches the rule and
    /// is refused by it, naming its first code point; an ASCII text decodes.
    #[test]
    fn an_ascii_text_is_decoded_under_quick_checks_alone() {
        let unproven = CBOR::from("q\u{301}").to_cbor_data();
        let mut limits = Limits::unlimited();
        let refused = decode_typed::<crate::AsciiText, _>(&unproven, &mut limits);
        assert!(
            matches!(refused, Err(DecodeError::UnprovenText)),
            "an ASCII text's parse normalized an unproven text: {:?}",
            refused.map(|value| value.value().clone())
        );
        assert_eq!(limits.live_bytes(), 0);
        let mut limits = Limits::unlimited();
        let proven = CBOR::from("caf\u{e9}").to_cbor_data();
        let refused = decode_typed::<crate::AsciiText, _>(&proven, &mut limits);
        assert!(
            matches!(
                refused,
                Err(DecodeError::Invalid(Error::NonAsciiText(0xE9)))
            ),
            "a non-ASCII text was not refused by the rule: {:?}",
            refused.map(|value| value.value().clone())
        );
        assert_eq!(limits.live_bytes(), 0);
        let mut limits = Limits::unlimited();
        let ascii =
            decode_typed::<crate::AsciiText, _>(&CBOR::from("id").to_cbor_data(), &mut limits)
                .unwrap();
        assert_eq!(ascii.value().as_str(), "id");
    }
}
